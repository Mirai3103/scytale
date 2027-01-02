package httpapi_test

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/danielgtaylor/huma/v2"
	"github.com/jackc/pgx/v5/pgxpool"
)

// tenantIDNames are the request path or body field names that identify an
// Organization or Project tenant. Adding a new tenant-scoped entity adds its
// ID field name here so the tenant isolation suite covers it.
var tenantIDNames = map[string]bool{
	"organization_id": true,
	"project_id":      true,
}

// tenantSnapshot returns the contents of every table a tenant isolation test
// could change. Reads must leave all of them unchanged.
func tenantSnapshot(t *testing.T, pool *pgxpool.Pool) map[string]string {
	t.Helper()
	tables := []string{
		"organizations",
		"organization_memberships",
		"organization_membership_roles",
		"organization_roles",
		"audit_log",
		"users",
		"user_sessions",
	}
	snapshot := make(map[string]string, len(tables))
	for _, table := range tables {
		var content string
		if err := pool.QueryRow(context.Background(),
			`SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text), '[]'::jsonb)::text FROM `+table+` t`,
		).Scan(&content); err != nil {
			t.Fatalf("snapshot %s: %v", table, err)
		}
		snapshot[table] = content
	}
	return snapshot
}

func operationFromItem(item *huma.PathItem, method string) *huma.Operation {
	if item == nil {
		return nil
	}
	switch method {
	case http.MethodGet:
		return item.Get
	case http.MethodPost:
		return item.Post
	case http.MethodPut:
		return item.Put
	case http.MethodPatch:
		return item.Patch
	case http.MethodDelete:
		return item.Delete
	default:
		return nil
	}
}

// schemaTakesTenantID reports whether a request body schema has a tenant ID
// property at the top level or inside a nested object or array item.
func schemaTakesTenantID(spec *huma.OpenAPI, schema *huma.Schema, depth int) bool {
	if schema == nil || depth > 4 {
		return false
	}
	if schema.Ref != "" {
		schema = spec.Components.Schemas.SchemaFromRef(schema.Ref)
		if schema == nil {
			return false
		}
	}
	for name, property := range schema.Properties {
		if tenantIDNames[name] || schemaTakesTenantID(spec, property, depth+1) {
			return true
		}
	}
	if schema.Items != nil && schemaTakesTenantID(spec, schema.Items, depth+1) {
		return true
	}
	for _, variant := range schema.OneOf {
		if schemaTakesTenantID(spec, variant, depth+1) {
			return true
		}
	}
	for _, variant := range schema.AnyOf {
		if schemaTakesTenantID(spec, variant, depth+1) {
			return true
		}
	}
	return false
}

// operationTakesTenantID reports whether an operation targets a tenant through
// a path parameter or a request body field. It reads the OpenAPI document so a
// new operation cannot avoid the tenant isolation suite by being registered
// without test data.
func operationTakesTenantID(spec *huma.OpenAPI, info httpapi.OperationInfo) bool {
	for _, segment := range strings.Split(info.Path, "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			if tenantIDNames[strings.TrimSuffix(strings.TrimPrefix(segment, "{"), "}")] {
				return true
			}
		}
	}
	op := operationFromItem(spec.Paths[info.Path], info.Method)
	if op == nil || op.RequestBody == nil {
		return false
	}
	for _, media := range op.RequestBody.Content {
		if media != nil && schemaTakesTenantID(spec, media.Schema, 0) {
			return true
		}
	}
	return false
}

func tenantScopedOperations(t *testing.T, api *httpapi.API) map[string]struct{} {
	t.Helper()
	spec := api.OpenAPI()
	found := make(map[string]struct{})
	for _, info := range api.Operations() {
		if operationTakesTenantID(spec, info) {
			found[info.Method+" "+info.Path] = struct{}{}
		}
	}
	return found
}

type tenantIsolationCase struct {
	request func(t *testing.T, f *authFixture, foreign tenancy.Organization, cookie string) *httptest.ResponseRecorder
}

// tenantIsolationCases holds one request per operation that takes a tenant ID.
// The request targets the foreign Organization as the caller from another
// Organization.
func tenantIsolationCases() map[string]tenantIsolationCase {
	return map[string]tenantIsolationCase{
		"GET /api/v1/organizations/{organization_id}": {
			request: func(_ *testing.T, f *authFixture, foreign tenancy.Organization, cookie string) *httptest.ResponseRecorder {
				return f.request(http.MethodGet, "/api/v1/organizations/"+foreign.ID, "", map[string]string{"Cookie": cookie})
			},
		},
	}
}

// missingTenantIsolationCases returns every tenant-scoped operation without
// test data and every test-data entry that no longer matches an operation.
func missingTenantIsolationCases(operations map[string]struct{}, cases map[string]tenantIsolationCase) []string {
	var problems []string
	for operation := range operations {
		if _, ok := cases[operation]; !ok {
			problems = append(problems, operation+" takes a tenant ID and has no tenant isolation test data")
		}
	}
	for operation := range cases {
		if _, ok := operations[operation]; !ok {
			problems = append(problems, operation+" has tenant isolation test data but takes no tenant ID")
		}
	}
	slices.Sort(problems)
	return problems
}

func TestEveryOperationTakingATenantIDIsolatesOtherOrganizations(t *testing.T) {
	f := newAuthFixture(t)
	foreign := f.createOrganization(t, "Foreign Corp")
	cookie := f.loginCookie(t)
	cases := tenantIsolationCases()
	operations := tenantScopedOperations(t, f.api)
	if len(operations) == 0 {
		t.Fatal("no tenant-scoped operations were detected; the detector is broken")
	}
	if problems := missingTenantIsolationCases(operations, cases); len(problems) > 0 {
		t.Fatalf("tenant isolation test data is incomplete:\n%s", strings.Join(problems, "\n"))
	}

	for operation := range operations {
		t.Run(operation, func(t *testing.T) {
			before := tenantSnapshot(t, f.pool)
			rec := cases[operation].request(t, f, foreign, cookie)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404 (%s)", rec.Code, rec.Body.String())
			}
			decodeProblemDocument(t, rec, httpapi.CodeNotFound)
			if body := rec.Body.String(); strings.Contains(body, foreign.ID) || strings.Contains(body, foreign.Name) || strings.Contains(body, foreign.Slug) {
				t.Errorf("404 problem echoes the foreign Organization: %s", body)
			}
			after := tenantSnapshot(t, f.pool)
			if !maps.Equal(before, after) {
				for _, table := range slices.Sorted(maps.Keys(before)) {
					if before[table] != after[table] {
						t.Errorf("%s changed after a refused foreign request:\nbefore: %s\nafter:  %s", table, before[table], after[table])
					}
				}
			}
		})
	}
}

func TestTenantIsolationCoverageFailsOnMissingTestData(t *testing.T) {
	operations := map[string]struct{}{
		"GET /api/v1/organizations/{organization_id}": {},
		"GET /api/v1/projects/{project_id}":           {},
	}
	cases := tenantIsolationCases()
	problems := missingTenantIsolationCases(operations, cases)
	if len(problems) != 1 || problems[0] != "GET /api/v1/projects/{project_id} takes a tenant ID and has no tenant isolation test data" {
		t.Errorf("problems = %v, want the uncovered project operation named", problems)
	}

	extra := map[string]tenantIsolationCase{"GET /api/v1/organizations": {}}
	problems = missingTenantIsolationCases(nil, extra)
	if len(problems) != 1 || !strings.Contains(problems[0], "takes no tenant ID") {
		t.Errorf("problems = %v, want the non-tenant test data rejected", problems)
	}
}
