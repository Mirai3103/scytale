// Package authz owns the Principal type: any authenticated User or Machine
// Identity evaluated uniformly by authorization (ADR-0005, ADR-0006).
//
// The Permission Rule evaluator arrives complete in milestone 2. Until then
// this package deliberately contains only the Principal type and imports no
// other module.
package authz

// Kind identifies what authenticated a Principal.
type Kind string

const (
	// KindUser is a human account scoped to the Instance.
	KindUser Kind = "user"
	// KindMachineIdentity is a non-human workload credential holder owned by an
	// Organization.
	KindMachineIdentity Kind = "machine_identity"
)

// Principal is any authenticated User or Machine Identity. ID is the User or
// Machine Identity ID. OrganizationID is set only for a Machine Identity,
// which is owned by exactly one Organization; a User is Instance-scoped and
// belongs to Organizations through Organization Memberships.
type Principal struct {
	Kind           Kind
	ID             string
	OrganizationID string
}
