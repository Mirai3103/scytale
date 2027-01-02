package audit

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"
)

// EventType is an Audit Event name in "resource.action" form. Names never
// change meaning once released.
type EventType string

// The milestone 1 event catalog (#35, #28).
const (
	// TypeInstanceBootstrapped records claiming the Instance: success, or
	// failure with a bad bootstrap token.
	TypeInstanceBootstrapped EventType = "instance.bootstrapped"
	// TypeOrganizationCreated records the first Organization being created
	// during bootstrap.
	TypeOrganizationCreated EventType = "organization.created"
	// TypeUserLogin records a sign-in: success or failure.
	TypeUserLogin EventType = "user.login"
	// TypeUserLockedOut records that repeated wrong passwords locked sign-in
	// for a while.
	TypeUserLockedOut EventType = "user.locked_out"
	// TypeUserLogout records a User ending their User Session.
	TypeUserLogout EventType = "user.logout"
	// TypeUserPasswordChanged records a password change by the User: success
	// or failure with a wrong current password.
	TypeUserPasswordChanged EventType = "user.password_changed"
	// TypeUserPasswordReset records a password reset from the host.
	TypeUserPasswordReset EventType = "user.password_reset"
	// TypeAuditPartitionDropped records retention dropping an expired Audit
	// Log month partition.
	TypeAuditPartitionDropped EventType = "audit_log.partition_dropped"
)

// FailureBadToken is the recorded FailureReason for a refused setup with a
// missing or wrong bootstrap token.
const FailureBadToken = "bad_token"

// TargetUnknownAccount is the target name recorded for a failed login when no
// User matches. The typed email is never recorded.
const TargetUnknownAccount = "unknown account"

// Event is a catalog Audit Event. The interface is sealed: only the fixed
// event structs in this package implement it, so an arbitrary map, request
// body or unknown event name cannot be written through the typed API.
type Event interface {
	eventType() EventType
	snapshot() Snapshot
	validate() error
	payload() ([]byte, error)
	// collapsePart returns the stable event-specific fields that distinguish
	// two failures of the same event type for per-minute collapse (for
	// example the failure reason). It never contains secret material.
	collapsePart() string
}

// catalogEntry is the fixed metadata every event type declares: its allowed
// scope, outcomes and actor kinds.
type catalogEntry struct {
	eventType EventType
	scope     ScopeKind
	outcomes  []Outcome
	actors    []ActorKind
}

// catalog is the ordered milestone 1 event catalog. Later tickets append new
// event types here and register their audited-change failure cases
// (internal/auditest).
var catalog = []catalogEntry{
	{
		eventType: TypeInstanceBootstrapped,
		scope:     ScopeInstance,
		outcomes:  []Outcome{OutcomeSuccess, OutcomeFailure},
		actors:    []ActorKind{ActorUnauthenticated, ActorServerOperator},
	},
	{
		eventType: TypeOrganizationCreated,
		scope:     ScopeInstance,
		outcomes:  []Outcome{OutcomeSuccess},
		actors:    []ActorKind{ActorUnauthenticated, ActorServerOperator, ActorUser},
	},
	{
		eventType: TypeUserLogin,
		scope:     ScopeInstance,
		outcomes:  []Outcome{OutcomeSuccess, OutcomeFailure},
		actors:    []ActorKind{ActorUser, ActorUnauthenticated},
	},
	{
		eventType: TypeUserLockedOut,
		scope:     ScopeInstance,
		outcomes:  []Outcome{OutcomeSuccess},
		actors:    []ActorKind{ActorUnauthenticated, ActorSystem},
	},
	{
		eventType: TypeUserLogout,
		scope:     ScopeInstance,
		outcomes:  []Outcome{OutcomeSuccess},
		actors:    []ActorKind{ActorUser},
	},
	{
		eventType: TypeUserPasswordChanged,
		scope:     ScopeInstance,
		outcomes:  []Outcome{OutcomeSuccess, OutcomeFailure},
		actors:    []ActorKind{ActorUser},
	},
	{
		eventType: TypeUserPasswordReset,
		scope:     ScopeInstance,
		outcomes:  []Outcome{OutcomeSuccess},
		actors:    []ActorKind{ActorServerOperator},
	},
	{
		eventType: TypeAuditPartitionDropped,
		scope:     ScopeInstance,
		outcomes:  []Outcome{OutcomeSuccess},
		actors:    []ActorKind{ActorSystem},
	},
}

var catalogByType = func() map[EventType]catalogEntry {
	entries := make(map[EventType]catalogEntry, len(catalog))
	for _, entry := range catalog {
		entries[entry.eventType] = entry
	}
	return entries
}()

func entryFor(eventType EventType) catalogEntry {
	return catalogByType[eventType]
}

// EventTypes returns every catalog event type name in definition order.
func EventTypes() []EventType {
	types := make([]EventType, 0, len(catalog))
	for _, entry := range catalog {
		types = append(types, entry.eventType)
	}
	return types
}

// ChangeEventTypes returns the catalog event types that have a success
// outcome, so they are written inside the caller's transaction as audited
// changes. Every one of them must have a case in the audited-change failure
// suite (internal/auditest).
func ChangeEventTypes() []EventType {
	types := make([]EventType, 0, len(catalog))
	for _, entry := range catalog {
		if slices.Contains(entry.outcomes, OutcomeSuccess) {
			types = append(types, entry.eventType)
		}
	}
	return types
}

// Validate reports whether event matches its catalog definition without
// writing anything. Producers may call it before starting a transaction; the
// write methods validate again.
func Validate(event Event) error {
	if event == nil {
		return fmt.Errorf("%w: nil event", ErrInvalidEvent)
	}
	if err := event.validate(); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrInvalidEvent, event.eventType(), err)
	}
	return nil
}

var periodPattern = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])$`)

func validUUID(raw string) bool {
	if len(raw) != 36 {
		return false
	}
	_, err := uuid.Parse(raw)
	return err == nil
}

// validateSnapshot checks the common snapshot against an event type's catalog
// entry. Error text names fields and rules only.
func (s Snapshot) validateSnapshot(entry catalogEntry) error {
	if s.Scope.Kind != entry.scope {
		return fmt.Errorf("scope must be %s", entry.scope)
	}
	switch s.Scope.Kind {
	case ScopeInstance:
		if s.Scope.OrganizationID != "" || s.Scope.ProjectID != "" {
			return fmt.Errorf("instance scope must not carry organization or project IDs")
		}
	case ScopeOrganization:
		if !validUUID(s.Scope.OrganizationID) {
			return fmt.Errorf("organization scope requires a valid organization ID")
		}
		if s.Scope.ProjectID != "" {
			return fmt.Errorf("organization scope must not carry a project ID")
		}
	case ScopeProject:
		if !validUUID(s.Scope.OrganizationID) || !validUUID(s.Scope.ProjectID) {
			return fmt.Errorf("project scope requires valid organization and project IDs")
		}
	default:
		return fmt.Errorf("unknown scope")
	}
	if !slices.Contains(entry.outcomes, s.Outcome) {
		return fmt.Errorf("outcome is not allowed for %s", entry.eventType)
	}
	if !slices.Contains(entry.actors, s.Actor.Kind) {
		return fmt.Errorf("actor kind is not allowed for %s", entry.eventType)
	}
	switch s.Actor.Kind {
	case ActorUser, ActorMachineIdentity:
		if !validUUID(s.Actor.ID) {
			return fmt.Errorf("actor requires a valid UUID ID")
		}
		if s.Actor.Name == "" {
			return fmt.Errorf("actor requires a name")
		}
	case ActorServerOperator, ActorSystem, ActorUnauthenticated:
		if s.Actor.ID != "" || s.Actor.Name != "" {
			return fmt.Errorf("actor kind must not carry an ID or name")
		}
		if s.Credential != "" {
			return fmt.Errorf("actor kind must not carry a credential")
		}
	}
	if s.Target.ID != "" && !validUUID(s.Target.ID) {
		return fmt.Errorf("target ID must be a UUID")
	}
	switch s.Credential {
	case "", CredentialWebSession, CredentialCLISession, CredentialAccessToken:
	default:
		return fmt.Errorf("unknown credential type")
	}
	if s.ClientIP != "" {
		addr, err := netip.ParseAddr(s.ClientIP)
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("client IP is not a valid address")
		}
	}
	return nil
}

func marshalPayload(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode audit event payload: %w", err)
	}
	return data, nil
}

// InstanceBootstrapped records a setup claim of the Instance (success) or a
// refused setup with a missing or wrong bootstrap token (failure, reason
// bad_token). There are no target or payload fields beyond FailureReason.
type InstanceBootstrapped struct {
	Snapshot
	FailureReason string
}

// OrganizationCreated records the first Organization created during
// bootstrap. The Organization is the Target; Slug is its non-sensitive slug.
type OrganizationCreated struct {
	Snapshot
	Slug string
}

// UserLogin records a sign-in attempt. Success names the User as Actor with a
// session credential; failure is Unauthenticated, and an unknown email uses
// TargetUnknownAccount as the target name, never the typed text.
type UserLogin struct {
	Snapshot
}

// UserLockedOut records a lockout caused by repeated wrong passwords. The
// User is the Target; FailedAttempts and LockedUntil are the lockout state.
type UserLockedOut struct {
	Snapshot
	FailedAttempts int
	LockedUntil    time.Time
}

// UserLogout records a User ending their User Session.
type UserLogout struct {
	Snapshot
}

// UserPasswordChanged records a User changing their own password: success, or
// failure when the current password did not match.
type UserPasswordChanged struct {
	Snapshot
}

// UserPasswordReset records a password reset run from the host. The reset
// User is the Target; the Actor is the Server Operator.
type UserPasswordReset struct {
	Snapshot
}

// AuditPartitionDropped records retention dropping an expired month partition.
// PartitionName is the dropped partition and Period is its UTC month
// ("YYYY-MM"). The Target name is PartitionName. The Actor is System.
type AuditPartitionDropped struct {
	Snapshot
	PartitionName string
	Period        string
}

func (InstanceBootstrapped) eventType() EventType { return TypeInstanceBootstrapped }
func (OrganizationCreated) eventType() EventType  { return TypeOrganizationCreated }
func (UserLogin) eventType() EventType            { return TypeUserLogin }
func (UserLockedOut) eventType() EventType        { return TypeUserLockedOut }
func (UserLogout) eventType() EventType           { return TypeUserLogout }
func (UserPasswordChanged) eventType() EventType  { return TypeUserPasswordChanged }
func (UserPasswordReset) eventType() EventType    { return TypeUserPasswordReset }
func (AuditPartitionDropped) eventType() EventType {
	return TypeAuditPartitionDropped
}

func (e InstanceBootstrapped) snapshot() Snapshot  { return e.Snapshot }
func (e OrganizationCreated) snapshot() Snapshot   { return e.Snapshot }
func (e UserLogin) snapshot() Snapshot             { return e.Snapshot }
func (e UserLockedOut) snapshot() Snapshot         { return e.Snapshot }
func (e UserLogout) snapshot() Snapshot            { return e.Snapshot }
func (e UserPasswordChanged) snapshot() Snapshot   { return e.Snapshot }
func (e UserPasswordReset) snapshot() Snapshot     { return e.Snapshot }
func (e AuditPartitionDropped) snapshot() Snapshot { return e.Snapshot }

func (e InstanceBootstrapped) validate() error {
	if err := e.validateSnapshot(entryFor(TypeInstanceBootstrapped)); err != nil {
		return err
	}
	switch e.Outcome {
	case OutcomeFailure:
		if e.FailureReason != FailureBadToken {
			return fmt.Errorf("failure must name reason %s", FailureBadToken)
		}
	case OutcomeSuccess:
		if e.FailureReason != "" {
			return fmt.Errorf("failure reason is only allowed on failure")
		}
	}
	return nil
}

func (e InstanceBootstrapped) payload() ([]byte, error) {
	return marshalPayload(struct {
		FailureReason string `json:"failure_reason,omitempty"`
	}{FailureReason: e.FailureReason})
}

func (e OrganizationCreated) validate() error {
	if err := e.validateSnapshot(entryFor(TypeOrganizationCreated)); err != nil {
		return err
	}
	if e.Outcome != OutcomeSuccess {
		return fmt.Errorf("outcome must be success")
	}
	return nil
}

func (e OrganizationCreated) payload() ([]byte, error) {
	return marshalPayload(struct {
		Slug string `json:"organization_slug,omitempty"`
	}{Slug: e.Slug})
}

func (e UserLogin) validate() error {
	if err := e.validateSnapshot(entryFor(TypeUserLogin)); err != nil {
		return err
	}
	switch e.Outcome {
	case OutcomeSuccess:
		if e.Actor.Kind != ActorUser {
			return fmt.Errorf("successful login actor must be a user")
		}
		if e.Credential != CredentialWebSession && e.Credential != CredentialCLISession {
			return fmt.Errorf("successful login requires a session credential")
		}
	case OutcomeFailure:
		if e.Actor.Kind != ActorUnauthenticated {
			return fmt.Errorf("failed login actor must be unauthenticated")
		}
		if e.Target.ID != "" {
			if e.Target.Name == "" {
				return fmt.Errorf("failed login for a known User requires a target name")
			}
		} else if e.Target.Name != TargetUnknownAccount {
			return fmt.Errorf("failed login for an unknown User must use target name %q", TargetUnknownAccount)
		}
	}
	return nil
}

func (e InstanceBootstrapped) collapsePart() string { return e.FailureReason }
func (OrganizationCreated) collapsePart() string    { return "" }
func (UserLogin) collapsePart() string              { return "" }
func (UserLockedOut) collapsePart() string          { return "" }
func (UserLogout) collapsePart() string             { return "" }
func (UserPasswordChanged) collapsePart() string    { return "" }
func (UserPasswordReset) collapsePart() string      { return "" }
func (AuditPartitionDropped) collapsePart() string  { return "" }

func (UserLogin) payload() ([]byte, error) { return marshalPayload(struct{}{}) }

func (e UserLockedOut) validate() error {
	if err := e.validateSnapshot(entryFor(TypeUserLockedOut)); err != nil {
		return err
	}
	if e.Outcome != OutcomeSuccess {
		return fmt.Errorf("outcome must be success")
	}
	if e.FailedAttempts <= 0 {
		return fmt.Errorf("failed attempts must be positive")
	}
	if e.LockedUntil.IsZero() {
		return fmt.Errorf("lockout expiry is required")
	}
	return nil
}

func (e UserLockedOut) payload() ([]byte, error) {
	return marshalPayload(struct {
		FailedAttempts int       `json:"failed_attempts"`
		LockedUntil    time.Time `json:"locked_until"`
	}{FailedAttempts: e.FailedAttempts, LockedUntil: e.LockedUntil.UTC()})
}

func (e UserLogout) validate() error {
	if err := e.validateSnapshot(entryFor(TypeUserLogout)); err != nil {
		return err
	}
	if e.Actor.Kind != ActorUser {
		return fmt.Errorf("logout actor must be a user")
	}
	if e.Credential != CredentialWebSession && e.Credential != CredentialCLISession {
		return fmt.Errorf("logout requires a session credential")
	}
	return nil
}

func (UserLogout) payload() ([]byte, error) { return marshalPayload(struct{}{}) }

func (e UserPasswordChanged) validate() error {
	if err := e.validateSnapshot(entryFor(TypeUserPasswordChanged)); err != nil {
		return err
	}
	if e.Actor.Kind != ActorUser {
		return fmt.Errorf("password change actor must be a user")
	}
	if e.Credential != CredentialWebSession && e.Credential != CredentialCLISession {
		return fmt.Errorf("password change requires a session credential")
	}
	return nil
}

func (UserPasswordChanged) payload() ([]byte, error) { return marshalPayload(struct{}{}) }

func (e UserPasswordReset) validate() error {
	if err := e.validateSnapshot(entryFor(TypeUserPasswordReset)); err != nil {
		return err
	}
	if e.Actor.Kind != ActorServerOperator {
		return fmt.Errorf("password reset actor must be a server operator")
	}
	if !validUUID(e.Target.ID) {
		return fmt.Errorf("password reset requires a target user ID")
	}
	if e.Target.Name == "" {
		return fmt.Errorf("password reset requires a target user name")
	}
	return nil
}

func (UserPasswordReset) payload() ([]byte, error) { return marshalPayload(struct{}{}) }

func (e AuditPartitionDropped) validate() error {
	if err := e.validateSnapshot(entryFor(TypeAuditPartitionDropped)); err != nil {
		return err
	}
	if e.Actor.Kind != ActorSystem {
		return fmt.Errorf("partition drop actor must be system")
	}
	if e.PartitionName == "" {
		return fmt.Errorf("partition name is required")
	}
	if e.Target.ID != "" || e.Target.Name != e.PartitionName {
		return fmt.Errorf("target must name the dropped partition without an ID")
	}
	if !periodPattern.MatchString(e.Period) {
		return fmt.Errorf("period must be YYYY-MM")
	}
	m, ok := parsePartitionName(e.PartitionName)
	if !ok {
		return fmt.Errorf("partition name must follow the audit_log_YYYY_MM naming scheme")
	}
	if m.String() != e.Period {
		return fmt.Errorf("period must match the partition month")
	}
	return nil
}

func (e AuditPartitionDropped) payload() ([]byte, error) {
	return marshalPayload(struct {
		PartitionName string `json:"partition_name"`
		Period        string `json:"period"`
	}{PartitionName: e.PartitionName, Period: e.Period})
}
