package httpapi_test

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/danielgtaylor/huma/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// tenantIDNames are the request parameter, path or body field names that
// identify an Organization or Project tenant. Adding a new tenant-scoped
// entity adds its ID field name here so the tenant isolation suite covers it.
var tenantIDNames = map[string]bool{
	"organization_id": true,
	"project_id":      true,
}

// tenantSnapshot returns the contents of every non-partition public table a
// tenant isolation test could change, discovered from the catalog so tables
// added by later milestones are covered automatically. Migration bookkeeping
// tables are excluded. Reads must leave every table unchanged.
func tenantSnapshot(t *testing.T, pool *pgxpool.Pool) map[string]string {
	t.Helper()
	ctx := context.Background()
	rows, err := pool.Query(ctx, `
		SELECT c.relname
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public'
		  AND c.relkind IN ('r', 'p')
		  AND NOT c.relispartition
		  AND c.relname NOT IN ('goose_db_version', 'schema_release')
		ORDER BY c.relname`)
	if err != nil {
		t.Fatalf("list public tables: %v", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatalf("scan public table: %v", err)
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate public tables: %v", err)
	}
	snapshot := make(map[string]string, len(tables))
	for _, table := range tables {
		var content string
		quoted := pgx.Identifier{table}.Sanitize()
		if err := pool.QueryRow(ctx,
			`SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text), '[]'::jsonb)::text FROM `+quoted+` t`,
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
// property at the top level or inside a nested object, array item, allOf,
// oneOf, anyOf or map value. visited makes recursive references terminate.
func schemaTakesTenantID(spec *huma.OpenAPI, schema *huma.Schema, visited map[string]bool) bool {
	if schema == nil {
		return false
	}
	if schema.Ref != "" {
		if visited[schema.Ref] {
			return false
		}
		visited[schema.Ref] = true
		if spec.Components == nil || spec.Components.Schemas == nil {
			return false
		}
		schema = spec.Components.Schemas.SchemaFromRef(schema.Ref)
		if schema == nil {
			return false
		}
	}
	for name, property := range schema.Properties {
		if tenantIDNames[name] || schemaTakesTenantID(spec, property, visited) {
			return true
		}
	}
	if schema.Items != nil && schemaTakesTenantID(spec, schema.Items, visited) {
		return true
	}
	for _, group := range [][]*huma.Schema{schema.AllOf, schema.OneOf, schema.AnyOf} {
		for _, variant := range group {
			if schemaTakesTenantID(spec, variant, visited) {
				return true
			}
		}
	}
	if additional, ok := schema.AdditionalProperties.(*huma.Schema); ok && schemaTakesTenantID(spec, additional, visited) {
		return true
	}
	return false
}

func parameterTakesTenantID(parameters []*huma.Param) bool {
	for _, parameter := range parameters {
		if parameter == nil || !tenantIDNames[parameter.Name] {
			continue
		}
		switch parameter.In {
		case "path", "query", "header", "cookie":
			return true
		}
	}
	return false
}

// operationTakesTenantID reports whether an operation targets a tenant through
// a path, query, header or cookie parameter, a path template segment, or a
// request body field. It reads the OpenAPI document so a new operation cannot
// avoid the tenant isolation suite by being registered without test data.
func operationTakesTenantID(spec *huma.OpenAPI, info httpapi.OperationInfo) bool {
	for _, segment := range strings.Split(info.Path, "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			if tenantIDNames[strings.TrimSuffix(strings.TrimPrefix(segment, "{"), "}")] {
				return true
			}
		}
	}
	item := spec.Paths[info.Path]
	if item == nil {
		return false
	}
	if parameterTakesTenantID(item.Parameters) {
		return true
	}
	op := operationFromItem(item, info.Method)
	if op == nil {
		return false
	}
	if parameterTakesTenantID(op.Parameters) {
		return true
	}
	if op.RequestBody == nil {
		return false
	}
	for _, media := range op.RequestBody.Content {
		if media != nil && schemaTakesTenantID(spec, media.Schema, make(map[string]bool)) {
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
// The request targets the foreign Organization as a Principal from another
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

	for _, operation := range slices.Sorted(maps.Keys(operations)) {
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

func TestTenantSnapshotCoversUserTablesDynamically(t *testing.T) {
	f := newAuthFixture(t)
	snapshot := tenantSnapshot(t, f.pool)
	for _, table := range []string{
		"audit_log",
		"deks",
		"instance",
		"organizations",
		"organization_roles",
		"organization_memberships",
		"organization_membership_roles",
		"user_sessions",
		"users",
	} {
		if _, ok := snapshot[table]; !ok {
			t.Errorf("tenant snapshot is missing table %s", table)
		}
	}
	for _, table := range []string{"goose_db_version", "schema_release"} {
		if _, ok := snapshot[table]; ok {
			t.Errorf("tenant snapshot includes migration bookkeeping table %s", table)
		}
	}
}

type tenantIDBody struct {
	ProjectID string `json:"project_id"`
}

type nestedTenantIDBody struct {
	Inner tenantIDBody `json:"inner"`
}

type recursiveBody struct {
	Name string         `json:"name"`
	Next *recursiveBody `json:"next,omitempty"`
}

func TestTenantIsolationDetectorsFindTenantIDs(t *testing.T) {
	registry := huma.NewMapRegistry("#/components/schemas/", huma.DefaultSchemaNamer)
	tenantRef := registry.Schema(reflect.TypeOf(tenantIDBody{}), true, "TenantIDBody")
	nestedRef := registry.Schema(reflect.TypeOf(nestedTenantIDBody{}), true, "NestedTenantIDBody")
	recursiveRef := registry.Schema(reflect.TypeOf(recursiveBody{}), true, "RecursiveBody")
	requestBody := func(schema *huma.Schema) *huma.RequestBody {
		return &huma.RequestBody{
			Content: map[string]*huma.MediaType{
				"application/json": {Schema: schema},
			},
		}
	}
	bodySpec := &huma.OpenAPI{Components: &huma.Components{Schemas: registry}}

	if !schemaTakesTenantID(bodySpec, nestedRef, map[string]bool{}) {
		t.Error("schemaTakesTenantID(nested ref to tenant ID body) = false, want true")
	}
	allOfSchema := &huma.Schema{AllOf: []*huma.Schema{tenantRef}}
	if !schemaTakesTenantID(bodySpec, allOfSchema, map[string]bool{}) {
		t.Error("schemaTakesTenantID(allOf with tenant ID ref) = false, want true")
	}
	mapSchema := &huma.Schema{
		Type:                 "object",
		AdditionalProperties: &huma.Schema{Properties: map[string]*huma.Schema{"organization_id": {Type: "string"}}},
	}
	if !schemaTakesTenantID(bodySpec, mapSchema, map[string]bool{}) {
		t.Error("schemaTakesTenantID(additionalProperties tenant ID schema) = false, want true")
	}
	if schemaTakesTenantID(bodySpec, recursiveRef, map[string]bool{}) {
		t.Error("schemaTakesTenantID(recursive schema without tenant ID) = true, want false")
	}

	operationCases := []struct {
		name string
		path string
		item *huma.PathItem
		want bool
	}{
		{
			name: "path template segment",
			path: "/api/v1/projects/{project_id}",
			item: &huma.PathItem{Get: &huma.Operation{}},
			want: true,
		},
		{
			name: "path parameter",
			path: "/api/v1/things/{thing_id}",
			item: &huma.PathItem{Get: &huma.Operation{Parameters: []*huma.Param{{Name: "organization_id", In: "path"}}}},
			want: true,
		},
		{
			name: "query parameter",
			path: "/api/v1/projects",
			item: &huma.PathItem{Get: &huma.Operation{Parameters: []*huma.Param{{Name: "project_id", In: "query"}}}},
			want: true,
		},
		{
			name: "header parameter",
			path: "/api/v1/projects",
			item: &huma.PathItem{Get: &huma.Operation{Parameters: []*huma.Param{{Name: "organization_id", In: "header"}}}},
			want: true,
		},
		{
			name: "path item parameter",
			path: "/api/v1/projects",
			item: &huma.PathItem{
				Parameters: []*huma.Param{{Name: "organization_id", In: "query"}},
				Get:        &huma.Operation{},
			},
			want: true,
		},
		{
			name: "nested body reference",
			path: "/api/v1/projects",
			item: &huma.PathItem{Get: &huma.Operation{RequestBody: requestBody(nestedRef)}},
			want: true,
		},
		{
			name: "allOf body schema",
			path: "/api/v1/projects",
			item: &huma.PathItem{Get: &huma.Operation{RequestBody: requestBody(&huma.Schema{AllOf: []*huma.Schema{tenantRef}})}},
			want: true,
		},
		{
			name: "additionalProperties body schema",
			path: "/api/v1/projects",
			item: &huma.PathItem{Get: &huma.Operation{RequestBody: requestBody(mapSchema)}},
			want: true,
		},
		{
			name: "no tenant ID",
			path: "/api/v1/projects/{id}",
			item: &huma.PathItem{Get: &huma.Operation{
				Parameters:  []*huma.Param{{Name: "limit", In: "query"}},
				RequestBody: requestBody(&huma.Schema{Properties: map[string]*huma.Schema{"name": {Type: "string"}}}),
			}},
			want: false,
		},
	}
	for _, tc := range operationCases {
		t.Run(tc.name, func(t *testing.T) {
			spec := &huma.OpenAPI{
				Paths:      map[string]*huma.PathItem{tc.path: tc.item},
				Components: &huma.Components{Schemas: registry},
			}
			info := httpapi.OperationInfo{Method: http.MethodGet, Path: tc.path}
			if got := operationTakesTenantID(spec, info); got != tc.want {
				t.Errorf("operationTakesTenantID(%s %s) = %v, want %v", info.Method, info.Path, got, tc.want)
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
