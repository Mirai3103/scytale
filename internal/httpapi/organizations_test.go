package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/authz"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/google/uuid"
)

// createOrganization creates an Organization through tenancy's Go interface,
// as no product surface can create one yet.
func (f *authFixture) createOrganization(t *testing.T, name string) tenancy.Organization {
	t.Helper()
	ctx := context.Background()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	org, err := f.tenancy.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
		Name:  name,
		Actor: audit.Actor{Kind: audit.ActorServerOperator},
	})
	if err != nil {
		t.Fatalf("CreateOrganization(%q) error = %v", name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit organization: %v", err)
	}
	return org
}

func (f *authFixture) addMembership(t *testing.T, orgID, userID string, roles ...string) {
	t.Helper()
	ctx := context.Background()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := f.tenancy.CreateMembership(ctx, tx, tenancy.CreateMembershipInput{
		OrganizationID: orgID,
		UserID:         userID,
		RoleSlugs:      roles,
	}); err != nil {
		t.Fatalf("CreateMembership() error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit membership: %v", err)
	}
}

type organizationJSON struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// decodeExactOrganization decodes a JSON object and fails when it carries
// fields beyond id, slug and name.
func decodeExactOrganization(t *testing.T, body []byte) organizationJSON {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("decode organization: %v (%s)", err, body)
	}
	var keys []string
	for key := range raw {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"id", "name", "slug"}) {
		t.Errorf("organization fields = %v, want exactly id, name and slug", keys)
	}
	var organization organizationJSON
	if err := json.Unmarshal(body, &organization); err != nil {
		t.Fatalf("decode organization: %v", err)
	}
	return organization
}

// stripRequestID returns a problem document with request_id removed so two
// failures can be compared for an identical shape.
func stripRequestID(t *testing.T, body []byte) string {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	delete(decoded, "request_id")
	out, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("encode problem without request_id: %v", err)
	}
	return string(out)
}

func TestListOrganizationsReturnsOnlyPrincipalMemberships(t *testing.T) {
	f := newAuthFixture(t)
	zeta := f.createOrganization(t, "Zeta Labs")
	f.addMembership(t, zeta.ID, f.userID, tenancy.RoleMember)
	foreign := f.createOrganization(t, "Foreign Corp")
	cookie := f.loginCookie(t)
	auditRowsBefore := len(testaudit.Rows(t, f.pool))

	rec := f.request(http.MethodGet, "/api/v1/organizations", "", map[string]string{"Cookie": cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /organizations status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Error("missing X-Request-Id header")
	}
	var organizations []organizationJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &organizations); err != nil {
		t.Fatalf("decode organizations: %v (%s)", err, rec.Body.String())
	}
	if len(organizations) != 2 {
		t.Fatalf("organizations = %+v, want the Principal's 2 Organizations", organizations)
	}
	if organizations[0].Slug != "acme-corp" || organizations[1].Slug != "zeta-labs" {
		t.Errorf("organization slugs = %q, %q, want acme-corp then zeta-labs (ordered by slug)", organizations[0].Slug, organizations[1].Slug)
	}
	if organizations[0] != (organizationJSON{ID: f.organizationID, Slug: "acme-corp", Name: "Acme Corp"}) {
		t.Errorf("organizations[0] = %+v, want the bootstrapped Organization", organizations[0])
	}
	if organizations[1] != (organizationJSON{ID: zeta.ID, Slug: "zeta-labs", Name: "Zeta Labs"}) {
		t.Errorf("organizations[1] = %+v, want Zeta Labs", organizations[1])
	}
	// The response carries exactly id, slug and name per Organization.
	var rawList []json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &rawList); err != nil {
		t.Fatalf("decode raw organizations: %v", err)
	}
	for i, raw := range rawList {
		decoded := decodeExactOrganization(t, raw)
		if decoded != organizations[i] {
			t.Errorf("raw organization[%d] = %+v, want %+v", i, decoded, organizations[i])
		}
	}
	if body := rec.Body.String(); strings.Contains(body, foreign.ID) || strings.Contains(body, foreign.Name) || strings.Contains(body, foreign.Slug) {
		t.Errorf("list echoes a foreign Organization: %s", body)
	}
	if after := len(testaudit.Rows(t, f.pool)); after != auditRowsBefore {
		t.Errorf("audit rows = %d after listing Organizations, want unchanged %d", after, auditRowsBefore)
	}
}

func TestListOrganizationsReturnsAnEmptyArrayWithoutMemberships(t *testing.T) {
	f := newAuthFixture(t)
	// Remove the bootstrapped Membership so the User belongs to no Organization.
	if _, err := f.pool.Exec(context.Background(), `DELETE FROM organization_memberships WHERE user_id = $1`, f.userID); err != nil {
		t.Fatalf("delete membership: %v", err)
	}
	cookie := f.loginCookie(t)
	rec := f.request(http.MethodGet, "/api/v1/organizations", "", map[string]string{"Cookie": cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /organizations status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if body := strings.TrimSpace(rec.Body.String()); body != "[]" {
		t.Errorf("GET /organizations body = %q, want []", body)
	}
}

func TestGetOrganizationHidesForeignAndMissingOrganizations(t *testing.T) {
	f := newAuthFixture(t)
	foreign := f.createOrganization(t, "Foreign Corp")
	cookie := f.loginCookie(t)
	auditRowsBefore := len(testaudit.Rows(t, f.pool))

	own := f.request(http.MethodGet, "/api/v1/organizations/"+f.organizationID, "", map[string]string{"Cookie": cookie})
	if own.Code != http.StatusOK {
		t.Fatalf("GET own Organization status = %d, want 200 (%s)", own.Code, own.Body.String())
	}
	if got := own.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if organization := decodeExactOrganization(t, own.Body.Bytes()); organization != (organizationJSON{ID: f.organizationID, Slug: "acme-corp", Name: "Acme Corp"}) {
		t.Errorf("own Organization = %+v, want the bootstrapped Organization", organization)
	}

	foreignRec := f.request(http.MethodGet, "/api/v1/organizations/"+foreign.ID, "", map[string]string{"Cookie": cookie})
	if foreignRec.Code != http.StatusNotFound {
		t.Fatalf("GET foreign Organization status = %d, want 404 (%s)", foreignRec.Code, foreignRec.Body.String())
	}
	foreignProblem := decodeProblemDocument(t, foreignRec, httpapi.CodeNotFound)
	if body := foreignRec.Body.String(); strings.Contains(body, foreign.ID) || strings.Contains(body, foreign.Name) || strings.Contains(body, foreign.Slug) || strings.Contains(body, "Foreign") {
		t.Errorf("foreign 404 echoes the Organization: %s", body)
	}

	missingID := uuid.NewString()
	missingRec := f.request(http.MethodGet, "/api/v1/organizations/"+missingID, "", map[string]string{"Cookie": cookie})
	if missingRec.Code != http.StatusNotFound {
		t.Fatalf("GET missing Organization status = %d, want 404 (%s)", missingRec.Code, missingRec.Body.String())
	}
	missingProblem := decodeProblemDocument(t, missingRec, httpapi.CodeNotFound)
	if stripRequestID(t, foreignRec.Body.Bytes()) != stripRequestID(t, missingRec.Body.Bytes()) {
		t.Errorf("foreign and missing 404 bodies differ:\nforeign: %s\nmissing: %s", foreignRec.Body.String(), missingRec.Body.String())
	}
	if foreignProblem.Detail != missingProblem.Detail || foreignProblem.Title != missingProblem.Title {
		t.Errorf("foreign and missing problems differ: %+v vs %+v", foreignProblem, missingProblem)
	}

	malformedRec := f.request(http.MethodGet, "/api/v1/organizations/not-a-uuid", "", map[string]string{"Cookie": cookie})
	if malformedRec.Code != http.StatusBadRequest {
		t.Fatalf("GET malformed Organization ID status = %d, want 400 (%s)", malformedRec.Code, malformedRec.Body.String())
	}
	decodeProblemDocument(t, malformedRec, httpapi.CodeBadRequest)
	if strings.Contains(malformedRec.Body.String(), "not-a-uuid") {
		t.Errorf("malformed ID problem echoes the submitted value: %s", malformedRec.Body.String())
	}

	for _, rawID := range []string{
		strings.ToUpper(f.organizationID),
		strings.ReplaceAll(f.organizationID, "-", ""),
		"{" + f.organizationID + "}",
		"urn:uuid:" + f.organizationID,
	} {
		rec := f.request(http.MethodGet, "/api/v1/organizations/"+rawID, "", map[string]string{"Cookie": cookie})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET non-canonical Organization ID %q status = %d, want 400 (%s)", rawID, rec.Code, rec.Body.String())
		}
		decodeProblemDocument(t, rec, httpapi.CodeBadRequest)
		if strings.Contains(rec.Body.String(), rawID) {
			t.Errorf("non-canonical ID problem echoes the submitted value: %s", rec.Body.String())
		}
	}

	if after := len(testaudit.Rows(t, f.pool)); after != auditRowsBefore {
		t.Errorf("audit rows = %d after Organization reads, want unchanged %d", after, auditRowsBefore)
	}
}

func TestOrganizationOperationsRequireAuthenticationAndSupportHEAD(t *testing.T) {
	f := newAuthFixture(t)
	cookie := f.loginCookie(t)

	for _, tc := range []struct {
		name   string
		method string
		path   string
	}{
		{"list", http.MethodGet, "/api/v1/organizations"},
		{"list HEAD", http.MethodHead, "/api/v1/organizations"},
		{"get", http.MethodGet, "/api/v1/organizations/" + f.organizationID},
		{"get HEAD", http.MethodHead, "/api/v1/organizations/" + f.organizationID},
	} {
		t.Run(tc.name+" without credentials", func(t *testing.T) {
			rec := f.request(tc.method, tc.path, "", nil)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401 (%s)", rec.Code, rec.Body.String())
			}
			decodeProblemDocument(t, rec, httpapi.CodeUnauthenticated)
		})
		t.Run(tc.name+" with session", func(t *testing.T) {
			rec := f.request(tc.method, tc.path, "", map[string]string{"Cookie": cookie})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("HEAD responses over HTTP carry the GET status and no body", func(t *testing.T) {
		server := httptest.NewServer(f.api)
		t.Cleanup(server.Close)
		client := server.Client()
		for _, path := range []string{"/api/v1/organizations", "/api/v1/organizations/" + f.organizationID} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				req, err := http.NewRequest(method, server.URL+path, nil)
				if err != nil {
					t.Fatalf("new %s %s request: %v", method, path, err)
				}
				req.Header.Set("Cookie", cookie)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("%s %s: %v", method, path, err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil {
					t.Fatalf("read %s %s body: %v", method, path, err)
				}
				if resp.StatusCode != http.StatusOK {
					t.Errorf("%s %s status = %d, want 200", method, path, resp.StatusCode)
				}
				if method == http.MethodHead && len(body) != 0 {
					t.Errorf("HEAD %s body = %q, want empty", path, body)
				}
				if method == http.MethodGet && len(body) == 0 {
					t.Errorf("GET %s body is empty", path)
				}
			}
		}
	})

	t.Run("session token as Bearer is refused", func(t *testing.T) {
		token := strings.TrimPrefix(cookie, f.cookieName+"=")
		rec := f.request(http.MethodGet, "/api/v1/organizations", "", map[string]string{
			"Authorization": "Bearer " + token,
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("Bearer session token status = %d, want 401 (%s)", rec.Code, rec.Body.String())
		}
	})
}

type unsupportedPrincipalOrganizations struct{}

func (unsupportedPrincipalOrganizations) ListOrganizations(context.Context, authz.Principal) ([]tenancy.Organization, error) {
	return nil, tenancy.ErrUnsupportedPrincipal
}

func (unsupportedPrincipalOrganizations) GetOrganization(context.Context, authz.Principal, string) (tenancy.Organization, error) {
	return tenancy.Organization{}, tenancy.ErrUnsupportedPrincipal
}

func TestOrganizationReadsMapUnsupportedPrincipalToForbidden(t *testing.T) {
	api := newTestAPI(func(opts *httpapi.Options) {
		opts.Organizations = unsupportedPrincipalOrganizations{}
	})
	for _, path := range []string{
		"/api/v1/organizations",
		"/api/v1/organizations/" + uuid.NewString(),
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Cookie", "__Host-scytale_session=test-session")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s status = %d, want 403 (%s)", path, rec.Code, rec.Body.String())
		}
		decodeProblemDocument(t, rec, httpapi.CodeForbidden)
	}
}
