package audit_test

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
)

func TestEventInterfaceIsSealed(t *testing.T) {
	eventInterface := reflect.TypeOf((*audit.Event)(nil)).Elem()
	if eventInterface.Kind() != reflect.Interface {
		t.Fatalf("audit.Event kind = %s, want interface", eventInterface.Kind())
	}
	if eventInterface.NumMethod() == 0 {
		t.Fatal("audit.Event has no methods; arbitrary event types could be written")
	}
	for i := 0; i < eventInterface.NumMethod(); i++ {
		method := eventInterface.Method(i)
		if method.PkgPath == "" {
			t.Errorf("audit.Event exposes exported method %s; other packages could implement arbitrary events", method.Name)
		}
	}
}

func TestCatalogNamesFollowResourceAction(t *testing.T) {
	want := []audit.EventType{
		audit.TypeInstanceBootstrapped,
		audit.TypeOrganizationCreated,
		audit.TypeUserLogin,
		audit.TypeUserLockedOut,
		audit.TypeUserLogout,
		audit.TypeUserPasswordChanged,
		audit.TypeUserPasswordReset,
		audit.TypeAuditPartitionDropped,
	}
	got := audit.EventTypes()
	if !slices.Equal(got, want) {
		t.Fatalf("EventTypes() = %v, want %v", got, want)
	}
	pattern := regexp.MustCompile(`^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`)
	for _, eventType := range got {
		if !pattern.MatchString(string(eventType)) {
			t.Errorf("event type %q does not follow resource.action", eventType)
		}
	}
	changes := audit.ChangeEventTypes()
	if !slices.Equal(changes, want) {
		t.Errorf("ChangeEventTypes() = %v, want every event with a success outcome", changes)
	}
}

func validInstanceBootstrapped() audit.InstanceBootstrapped {
	return audit.InstanceBootstrapped{
		Snapshot: audit.Snapshot{
			Outcome:  audit.OutcomeSuccess,
			Scope:    audit.Scope{Kind: audit.ScopeInstance},
			Actor:    audit.Actor{Kind: audit.ActorUnauthenticated},
			ClientIP: "203.0.113.10",
		},
	}
}

func TestCatalogValidationRejectsEventsOutsideTheirDefinition(t *testing.T) {
	valid := []audit.Event{
		validInstanceBootstrapped(),
		audit.InstanceBootstrapped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeFailure,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorServerOperator},
			},
			FailureReason: audit.FailureBadToken,
		},
		audit.OrganizationCreated{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:  audit.Target{ID: testOrgID, Name: "Acme"},
			},
			Slug: "acme",
		},
		audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
				Target:     audit.Target{ID: testUserID, Name: "ada@example.com"},
				Credential: audit.CredentialWebSession,
			},
		},
		audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:  audit.OutcomeFailure,
				Scope:    audit.Scope{Kind: audit.ScopeInstance},
				Actor:    audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:   audit.Target{Name: audit.TargetUnknownAccount},
				ClientIP: "203.0.113.10",
			},
		},
		audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:  audit.OutcomeFailure,
				Scope:    audit.Scope{Kind: audit.ScopeInstance},
				Actor:    audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:   audit.Target{ID: testUserID, Name: "ada@example.com"},
				ClientIP: "203.0.113.10",
			},
		},
		audit.UserLockedOut{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:  audit.Target{ID: testUserID, Name: "ada@example.com"},
			},
			FailedAttempts: 5,
			LockedUntil:    time.Date(2026, 1, 15, 12, 5, 0, 0, time.UTC),
		},
		audit.UserLogout{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
				Credential: audit.CredentialWebSession,
			},
		},
		audit.UserPasswordChanged{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeFailure,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
				Credential: audit.CredentialWebSession,
			},
		},
		audit.UserPasswordReset{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorServerOperator},
				Target:  audit.Target{ID: testUserID, Name: "ada@example.com"},
			},
		},
		audit.AuditPartitionDropped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorSystem},
				Target:  audit.Target{Name: "audit_log_2026_01"},
			},
			PartitionName: "audit_log_2026_01",
			Period:        "2026-01",
		},
	}
	for _, event := range valid {
		if err := audit.Validate(event); err != nil {
			t.Errorf("Validate(%T) error = %v, want nil", event, err)
		}
	}

	invalid := []struct {
		name  string
		event audit.Event
	}{
		{"zero instance bootstrapped", audit.InstanceBootstrapped{}},
		{"instance bootstrapped failure without reason", audit.InstanceBootstrapped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeFailure,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
			},
		}},
		{"instance bootstrapped failure with wrong reason", audit.InstanceBootstrapped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeFailure,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
			},
			FailureReason: "other",
		}},
		{"instance bootstrapped success with failure reason", audit.InstanceBootstrapped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
			},
			FailureReason: audit.FailureBadToken,
		}},
		{"instance bootstrapped user actor not allowed", audit.InstanceBootstrapped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
			},
		}},
		{"organization scope on instance event", audit.InstanceBootstrapped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeOrganization, OrganizationID: testOrgID},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
			},
		}},
		{"instance scope carrying organization id", audit.UserLogout{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance, OrganizationID: testOrgID},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
				Credential: audit.CredentialWebSession,
			},
		}},
		{"organization created failure outcome", audit.OrganizationCreated{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeFailure,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
			},
		}},
		{"user login success with unauthenticated actor", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUnauthenticated},
				Credential: audit.CredentialWebSession,
			},
		}},
		{"user login success without credential", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
			},
		}},
		{"user login failure with user actor", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeFailure,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
			},
		}},
		{"user login failure unknown email with typed target name", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:  audit.OutcomeFailure,
				Scope:    audit.Scope{Kind: audit.ScopeInstance},
				Actor:    audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:   audit.Target{Name: "ada@example.com"},
				ClientIP: "203.0.113.10",
			},
		}},
		{"user login failure unknown email with empty target name", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeFailure,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
			},
		}},
		{"user login failure known user without target name", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeFailure,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:  audit.Target{ID: testUserID},
			},
		}},
		{"unauthenticated actor with credential", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeFailure,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:     audit.Target{Name: audit.TargetUnknownAccount},
				Credential: audit.CredentialWebSession,
			},
		}},
		{"system actor with credential", audit.AuditPartitionDropped{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorSystem},
				Target:     audit.Target{Name: "audit_log_2026_01"},
				Credential: audit.CredentialAccessToken,
			},
			PartitionName: "audit_log_2026_01",
			Period:        "2026-01",
		}},
		{"user locked out non-positive attempts", audit.UserLockedOut{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
			},
			LockedUntil: time.Now().UTC(),
		}},
		{"user locked out zero expiry", audit.UserLockedOut{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUnauthenticated},
			},
			FailedAttempts: 5,
		}},
		{"user logout system actor", audit.UserLogout{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorSystem},
				Credential: audit.CredentialWebSession,
			},
		}},
		{"user logout missing credential", audit.UserLogout{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
			},
		}},
		{"user actor missing name", audit.UserPasswordChanged{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: testUserID},
				Credential: audit.CredentialWebSession,
			},
		}},
		{"user actor invalid id", audit.UserPasswordChanged{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: "not-a-uuid", Name: "ada@example.com"},
				Credential: audit.CredentialWebSession,
			},
		}},
		{"system actor carrying id", audit.AuditPartitionDropped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorSystem, ID: testUserID},
				Target:  audit.Target{Name: "audit_log_2026_01"},
			},
			PartitionName: "audit_log_2026_01",
			Period:        "2026-01",
		}},
		{"password reset user actor", audit.UserPasswordReset{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
				Target:  audit.Target{ID: testUserID, Name: "ada@example.com"},
			},
		}},
		{"password reset missing target", audit.UserPasswordReset{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorServerOperator},
			},
		}},
		{"partition dropped user actor", audit.AuditPartitionDropped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
				Target:  audit.Target{Name: "audit_log_2026_01"},
			},
			PartitionName: "audit_log_2026_01",
			Period:        "2026-01",
		}},
		{"partition dropped target mismatch", audit.AuditPartitionDropped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorSystem},
				Target:  audit.Target{Name: "audit_log_2026_02"},
			},
			PartitionName: "audit_log_2026_01",
			Period:        "2026-01",
		}},
		{"partition dropped bad period", audit.AuditPartitionDropped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorSystem},
				Target:  audit.Target{Name: "audit_log_2026_01"},
			},
			PartitionName: "audit_log_2026_01",
			Period:        "2026-1",
		}},
		{"partition dropped bad name", audit.AuditPartitionDropped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorSystem},
				Target:  audit.Target{Name: "other_table"},
			},
			PartitionName: "other_table",
			Period:        "2026-01",
		}},
		{"partition dropped period does not match partition name", audit.AuditPartitionDropped{
			Snapshot: audit.Snapshot{
				Outcome: audit.OutcomeSuccess,
				Scope:   audit.Scope{Kind: audit.ScopeInstance},
				Actor:   audit.Actor{Kind: audit.ActorSystem},
				Target:  audit.Target{Name: "audit_log_2026_01"},
			},
			PartitionName: "audit_log_2026_01",
			Period:        "2026-02",
		}},
		{"invalid client ip", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:  audit.OutcomeFailure,
				Scope:    audit.Scope{Kind: audit.ScopeInstance},
				Actor:    audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:   audit.Target{Name: audit.TargetUnknownAccount},
				ClientIP: "not-an-ip",
			},
		}},
		{"zoned ipv6 client ip", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:  audit.OutcomeFailure,
				Scope:    audit.Scope{Kind: audit.ScopeInstance},
				Actor:    audit.Actor{Kind: audit.ActorUnauthenticated},
				Target:   audit.Target{Name: audit.TargetUnknownAccount},
				ClientIP: "fe80::1%eth0",
			},
		}},
		{"unknown credential", audit.UserLogin{
			Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
				Credential: "password",
			},
		}},
	}
	for _, tc := range invalid {
		err := audit.Validate(tc.event)
		if err == nil {
			t.Errorf("%s: Validate() error = nil, want rejection", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), "invalid audit event") {
			t.Errorf("%s: error %q is not an ErrInvalidEvent", tc.name, err)
		}
	}
	if err := audit.Validate(nil); err == nil {
		t.Error("Validate(nil) error = nil, want rejection")
	}
}
