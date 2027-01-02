package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
)

func TestBinaryStartsWithNonLoopbackPublicURLAndMissingBootstrapToken(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.URL(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	srv := launchServerWithEnv(t, bin, cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	))
	srv.waitLog(t, "server ready", 15*time.Second)
	baseURL := "http://" + srv.address

	resp, err := http.Get(baseURL + "/api/v1/instance/status") //nolint:gosec // local test server address
	if err != nil {
		t.Fatalf("GET instance status: %v", err)
	}
	statusBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read instance status: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET instance status = %d %s, want 200", resp.StatusCode, statusBody)
	}
	var status struct {
		Initialized            bool `json:"initialized"`
		BootstrapTokenRequired bool `json:"bootstrap_token_required"`
	}
	if err := json.Unmarshal(statusBody, &status); err != nil {
		t.Fatalf("decode instance status: %v", err)
	}
	if status.Initialized || !status.BootstrapTokenRequired {
		t.Fatalf("status = %+v, want uninitialized with bootstrap token required", status)
	}

	body := `{"name":"Ada Lovelace","email":"ada@example.com","password":"` + markers.Password +
		`","organization_name":"Acme Corp","bootstrap_token":"` + markers.Token + `"}`
	req, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/instance/setup", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatalf("new setup request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	setupResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST instance setup: %v", err)
	}
	setupBody, err := io.ReadAll(setupResp.Body)
	_ = setupResp.Body.Close()
	if err != nil {
		t.Fatalf("read setup response: %v", err)
	}
	if setupResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST instance setup = %d %s, want 403 when a required token is not configured", setupResp.StatusCode, setupBody)
	}
	if got := setupResp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if strings.Contains(string(setupBody), markers.Token) || strings.Contains(string(setupBody), markers.Password) {
		t.Errorf("setup response echoes a planted marker: %s", setupBody)
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(setupBody, &problem); err != nil {
		t.Fatalf("decode setup problem: %v", err)
	}
	if problem.Code != "forbidden" {
		t.Errorf("problem code = %q, want forbidden", problem.Code)
	}

	ctx := context.Background()
	pool := openAdminPool(t, databaseURL)
	var initialized bool
	if err := pool.QueryRow(ctx, `SELECT initialized_at IS NOT NULL FROM instance`).Scan(&initialized); err != nil {
		t.Fatalf("read Instance state: %v", err)
	}
	if initialized {
		t.Error("instance initialized after a refused setup, want false")
	}
	for _, table := range []string{"users", "organizations", "user_sessions"} {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("%s rows = %d after a refused setup, want 0", table, count)
		}
	}
	rows := testaudit.Rows(t, pool)
	if len(rows) != 1 {
		t.Fatalf("audit rows = %d after a refused setup, want 1 failure", len(rows))
	}
	if rows[0].EventType != string(audit.TypeInstanceBootstrapped) || rows[0].Outcome != "failure" ||
		rows[0].ActorKind != "unauthenticated" || !strings.Contains(rows[0].Payload, audit.FailureBadToken) {
		t.Errorf("failure row = %+v, want an unauthenticated instance.bootstrapped bad_token failure", rows[0])
	}
	testaudit.CheckLeaks(t, checker, rows)
	checker.Check(t, "server logs", srv.logs.String())
}
