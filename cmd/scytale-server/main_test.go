package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/authz"
	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/keyring"
	"github.com/Mirai3103/scytale/internal/keyring/aad"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/Mirai3103/scytale/web"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	testRootKeyHex  = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	otherRootKeyHex = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func testConfig(t *testing.T, databaseURL, listenAddr string) config.Config {
	t.Helper()
	cfg, _, err := config.ParseServer([]string{
		"SCYTALE_DATABASE_URL=" + databaseURL,
		"SCYTALE_ROOT_KEY=" + testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=" + listenAddr,
		"SCYTALE_LOG_LEVEL=info",
	}, os.ReadFile)
	if err != nil {
		t.Fatalf("build test config: %v", err)
	}
	return cfg
}

type stubSessions struct{}

func (stubSessions) Login(context.Context, identity.LoginInput) (identity.LoginResult, error) {
	return identity.LoginResult{}, identity.ErrInvalidCredentials
}

func (stubSessions) Logout(context.Context, identity.LogoutInput) error {
	return identity.ErrSessionInvalid
}

func (stubSessions) Authenticate(context.Context, string) (identity.Session, error) {
	return identity.Session{}, identity.ErrSessionInvalid
}

func (stubSessions) Setup(context.Context, identity.SetupInput) (identity.SetupResult, error) {
	return identity.SetupResult{}, identity.ErrBootstrapTokenInvalid
}

type stubOrganizations struct{}

func (stubOrganizations) ListOrganizations(context.Context, authz.Principal) ([]tenancy.Organization, error) {
	return []tenancy.Organization{}, nil
}

func (stubOrganizations) GetOrganization(context.Context, authz.Principal, string) (tenancy.Organization, error) {
	return tenancy.Organization{}, tenancy.ErrOrganizationNotFound
}

func waitForLog(t *testing.T, buf *lockedBuffer, msg string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(buf.String(), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var entry map[string]any
			if json.Unmarshal([]byte(line), &entry) != nil {
				continue
			}
			if entry["msg"] == msg {
				return entry
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for log message %q; logs:\n%s", msg, buf.String())
	return nil
}

func TestServeListensBeforeMigratingThenBecomesReady(t *testing.T) {
	databaseURL := testdb.EmptyURL(t)
	cfg := testConfig(t, databaseURL, "127.0.0.1:0")
	var logs lockedBuffer
	logger := logging.New(&logs, slog.LevelInfo)

	migrationStarted := make(chan struct{})
	releaseMigration := make(chan struct{})
	migrate := func(ctx context.Context, pool *pgxpool.Pool) error {
		close(migrationStarted)
		select {
		case <-releaseMigration:
			return postgres.Migrate(ctx, pool)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	signals := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		done <- serve(postgres.DevelopmentRelease(), cfg, logger, signals, migrate, 20*time.Millisecond, time.Second)
	}()

	select {
	case <-migrationStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("migration did not start")
	}
	entry := waitForLog(t, &logs, "server starting")
	address, _ := entry["address"].(string)
	if address == "" {
		t.Fatalf("server starting log has no address: %v", entry)
	}
	baseURL := "http://" + address

	resp, err := http.Get(baseURL + "/livez")
	if err != nil {
		t.Fatalf("GET /livez while migrating: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Fatalf("GET /livez while migrating = %d %q, want 200 with no body", resp.StatusCode, body)
	}

	resp, err = http.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz while migrating: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz while migrating = %d, want 503", resp.StatusCode)
	}

	close(releaseMigration)
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err = http.Get(baseURL + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET /readyz did not become ready; last error = %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	adminPool, err := postgres.Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	if _, err := adminPool.Exec(context.Background(), "DROP TABLE goose_db_version"); err != nil {
		adminPool.Close()
		t.Fatalf("break schema: %v", err)
	}
	adminPool.Close()

	resp, err = http.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz after schema break: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz after schema break = %d, want 503", resp.StatusCode)
	}

	signals <- syscall.SIGTERM
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop after signal")
	}
}

func TestApplyStartupWithAutoMigrateOffRefusesOldSchema(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.EmptyURL(t)
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)

	cfg := testConfig(t, databaseURL, "127.0.0.1:0")
	cfg.AutoMigrate = false
	err = applyStartup(ctx, cfg, postgres.DevelopmentRelease(), pool, func(context.Context, *pgxpool.Pool) error {
		t.Error("migrate called with auto-migrate off")
		return nil
	}, func(context.Context) error {
		t.Error("ensure System DEK called with auto-migrate off on an old schema")
		return nil
	}, func(context.Context) error {
		t.Error("audit startup called with auto-migrate off on an old schema")
		return nil
	})
	if err == nil {
		t.Fatal("applyStartup() error = nil, want old schema error")
	}
	if !strings.Contains(err.Error(), "automatic migration is disabled") {
		t.Errorf("error %q does not explain auto-migration is disabled", err)
	}
	if !strings.Contains(err.Error(), "scytale-server migrate") {
		t.Errorf("error %q does not name the scytale-server migrate command", err)
	}
}

func TestRunLogsWarningsBeforeConfigurationError(t *testing.T) {
	const marker = "WARNING-SECRET-MARKER"
	t.Setenv("SCYTALE_DATABASE_URL", "")
	t.Setenv("SCYTALE_PUBLIC_URL", "https://scytale.example.com")
	t.Setenv("SCYTALE_COOKIE_SECURE", "false")
	t.Setenv("SCYTALE_DATABSE_URL", marker)
	t.Setenv("SCYTALE_MIGRATE_DATABASE_URL", marker)

	var out bytes.Buffer
	code := run(nil, &out, &out)
	if code != 1 {
		t.Fatalf("run() = %d, want 1", code)
	}
	output := out.String()
	if strings.Contains(output, marker) {
		t.Errorf("output leaks setting value: %s", output)
	}
	var warnings []binaryLogEntry
	var configError string
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		var entry binaryLogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %v (%s)", err, line)
		}
		switch entry.Msg {
		case "configuration warning":
			warnings = append(warnings, entry)
		case "configuration error":
			configError = entry.Error
		}
	}
	if !strings.Contains(configError, "SCYTALE_DATABASE_URL is required") {
		t.Errorf("configuration error = %q, want missing database URL", configError)
	}
	sawTypo := false
	sawCookie := false
	for _, warning := range warnings {
		if strings.Contains(warning.Warning, "unknown setting SCYTALE_DATABSE_URL") {
			sawTypo = true
		}
		if strings.Contains(warning.Warning, "SCYTALE_COOKIE_SECURE") {
			sawCookie = true
		}
	}
	if !sawTypo {
		t.Errorf("warnings = %+v, want unknown typo warning", warnings)
	}
	if !sawCookie {
		t.Errorf("warnings = %+v, want cookie-secure warning", warnings)
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	const unknown = "bogus-subcommand"
	var out bytes.Buffer
	code := run([]string{unknown}, &out, &out)
	if code != 2 {
		t.Fatalf("run() = %d for unknown command, want 2", code)
	}
	output := strings.TrimSpace(out.String())
	var entry binaryLogEntry
	if err := json.Unmarshal([]byte(output), &entry); err != nil {
		t.Fatalf("argument error is not one JSON line: %v (%s)", err, output)
	}
	if !strings.Contains(entry.Msg, "unknown command") {
		t.Errorf("message = %q, want unknown command", entry.Msg)
	}
	if strings.Contains(output, unknown) {
		t.Errorf("output echoes argument value: %s", output)
	}
}

func TestShutdownDrainsNewRequestsThenFinishesInflight(t *testing.T) {
	health := httpapi.NewHealth(nil)
	health.MarkReady()
	var logs lockedBuffer
	logger := logging.New(&logs, slog.LevelError)

	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	mux := http.NewServeMux()
	mux.Handle("/slow", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(slowStarted)
		<-releaseSlow
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.Handle("/", httpapi.New(httpapi.Options{
		Logger:        logger,
		Health:        health,
		Instance:      staticInstanceState(false),
		Sessions:      stubSessions{},
		Organizations: stubOrganizations{},
	}))

	listener := newLocalListener(t)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: readHeaderTimeout}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	baseURL := "http://" + listener.Addr().String()
	resp, err := client.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz before shutdown: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz before shutdown = %d, want 200", resp.StatusCode)
	}

	slowResult := make(chan int, 1)
	go func() {
		resp, err := client.Get(baseURL + "/slow")
		if err != nil {
			slowResult <- 0
			return
		}
		_ = resp.Body.Close()
		slowResult <- resp.StatusCode
	}()
	select {
	case <-slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("slow request did not start")
	}

	shutdownResult := make(chan error, 1)
	drain := 300 * time.Millisecond
	go func() {
		shutdownResult <- shutdownServer(server, health, drain, 2*time.Second, logger)
	}()

	deadline := time.Now().Add(time.Second)
	for {
		resp, err := client.Get(baseURL + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET /readyz did not fail during shutdown; last error = %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	resp, err = client.Get(baseURL + "/livez")
	if err != nil {
		t.Fatalf("GET /livez during drain: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /livez during drain = %d, want 200 (new requests accepted)", resp.StatusCode)
	}

	close(releaseSlow)
	select {
	case err := <-shutdownResult:
		if err != nil {
			t.Fatalf("shutdownServer() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish")
	}
	if status := <-slowResult; status != http.StatusNoContent {
		t.Errorf("in-flight request status = %d, want 204", status)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve() error = %v", err)
	}
	if _, err := client.Get(baseURL + "/livez"); err == nil {
		t.Error("new request accepted after shutdown completed")
	}
}

func TestShutdownTimeoutStopsRequestsExceedingInflightBudget(t *testing.T) {
	health := httpapi.NewHealth(nil)
	health.MarkReady()
	var logs lockedBuffer
	logger := logging.New(&logs, slog.LevelError)

	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, _ *http.Request) {
		close(slowStarted)
		<-releaseSlow
		w.WriteHeader(http.StatusNoContent)
	})
	listener := newLocalListener(t)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: readHeaderTimeout}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		select {
		case <-releaseSlow:
		default:
			close(releaseSlow)
		}
	})

	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	go func() {
		resp, err := client.Get("http://" + listener.Addr().String() + "/slow")
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	select {
	case <-slowStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("slow request did not start")
	}

	start := time.Now()
	err := shutdownServer(server, health, 10*time.Millisecond, 150*time.Millisecond, logger)
	if err == nil {
		t.Fatal("shutdownServer() error = nil, want inflight timeout error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("shutdown took %v, want bounded by inflight timeout", elapsed)
	}
	close(releaseSlow)
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve() error = %v", err)
	}
}

func TestDefaultShutdownAndHTTPTimeouts(t *testing.T) {
	if drainPeriod != 5*time.Second {
		t.Errorf("drainPeriod = %v, want 5s", drainPeriod)
	}
	if inflightTimeout != 20*time.Second {
		t.Errorf("inflightTimeout = %v, want 20s", inflightTimeout)
	}
	if readHeaderTimeout <= 0 || readTimeout <= 0 || idleTimeout <= 0 {
		t.Errorf("HTTP timeouts must be positive: header=%v read=%v idle=%v", readHeaderTimeout, readTimeout, idleTimeout)
	}
	if writeTimeout < inflightTimeout {
		t.Errorf("writeTimeout = %v, want at least the %v in-flight budget", writeTimeout, inflightTimeout)
	}
}

type staticInstanceState bool

func (s staticInstanceState) Initialized(context.Context) (bool, error) {
	return bool(s), nil
}

func newLocalListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

// binaryLogEntry is one JSON log line from the built server.
type binaryLogEntry struct {
	Msg                string `json:"msg"`
	Address            string `json:"address"`
	Error              string `json:"error"`
	Warning            string `json:"warning"`
	AuditRetentionDays *int   `json:"audit_retention_days"`
	UserID             string `json:"user_id"`
	OrganizationID     string `json:"organization_id"`
	OrganizationSlug   string `json:"organization_slug"`
}

type runningServer struct {
	cmd      *exec.Cmd
	address  string
	logs     *lockedBuffer
	done     chan struct{}
	waitErr  error
	stopOnce sync.Once
}

func (s *runningServer) stop() {
	s.stopOnce.Do(func() {
		if s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		<-s.done
	})
}

func (s *runningServer) wait(timeout time.Duration) (error, bool) {
	select {
	case <-s.done:
		return s.waitErr, true
	case <-time.After(timeout):
		return nil, false
	}
}

// waitLog waits for a JSON log entry with the given msg and returns it.
func (s *runningServer) waitLog(t *testing.T, msg string, timeout time.Duration) binaryLogEntry {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if entry, ok := findBinaryLog(s.logs.String(), msg); ok {
			return entry
		}
		select {
		case <-s.done:
			if entry, ok := findBinaryLog(s.logs.String(), msg); ok {
				return entry
			}
			t.Fatalf("server exited before logging %q; wait error: %v; logs:\n%s", msg, s.waitErr, s.logs.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for log %q; logs:\n%s", msg, s.logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func findBinaryLog(output, msg string) (binaryLogEntry, bool) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry binaryLogEntry
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == msg {
			return entry, true
		}
	}
	return binaryLogEntry{}, false
}

func buildServer(t *testing.T) string {
	t.Helper()
	return buildServerVersion(t, "")
}

func buildServerVersion(t *testing.T, version string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "scytale-server")
	if os.PathSeparator == '\\' {
		bin += ".exe"
	}
	args := []string{"build"}
	if version != "" {
		args = append(args, "-ldflags", "-X main.version="+version)
	}
	args = append(args, "-o", bin, ".")
	cmd := exec.Command("go", args...) //nolint:gosec // test builds this package's own binary into a temp directory
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// launchServer starts the binary and waits until it logs the listening address,
// without waiting for readiness.
func launchServer(t *testing.T, bin string) *runningServer {
	t.Helper()
	return launchServerWithEnv(t, bin, nil)
}

// launchServerWithEnv is launchServer with an explicit process environment, or
// the current one when env is nil.
func launchServerWithEnv(t *testing.T, bin string, env []string) *runningServer {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Env = env
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	srv := &runningServer{cmd: cmd, logs: &lockedBuffer{}, done: make(chan struct{})}
	go func() {
		srv.waitErr = cmd.Wait()
		close(srv.done)
	}()
	t.Cleanup(srv.stop)
	go func() {
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			line := scanner.Text()
			_, _ = srv.logs.Write([]byte(line + "\n"))
		}
	}()
	entry := srv.waitLog(t, "server starting", 15*time.Second)
	if entry.Address == "" {
		t.Fatalf("server starting log has no address: %+v", entry)
	}
	srv.address = entry.Address
	return srv
}

func startServer(t *testing.T, bin string) *runningServer {
	t.Helper()
	srv := launchServer(t, bin)
	srv.waitLog(t, "server ready", 15*time.Second)
	return srv
}

// cleanEnv returns the process environment without SCYTALE_* settings, plus
// the given settings, so binary tests control configuration exactly.
func cleanEnv(extra ...string) []string {
	environ := os.Environ() //nolint:forbidigo // tests isolate the child environment from ambient SCYTALE_* settings
	env := make([]string, 0, len(environ)+len(extra))
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "SCYTALE_") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, extra...)
}

func runBinary(t *testing.T, bin string, args, env []string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // test runs the binary built from this package
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("binary timed out; stdout: %s; stderr: %s", stdout.String(), stderr.String())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run binary: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

func parseBinaryLogs(t *testing.T, output string) []binaryLogEntry {
	t.Helper()
	var entries []binaryLogEntry
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var entry binaryLogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %v (%s)", err, line)
		}
		entries = append(entries, entry)
	}
	return entries
}

func openAdminPool(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()
	pool, err := postgres.Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(context.Background()); err != nil {
		t.Fatalf("ping database: %v", err)
	}
	return pool
}

func getStatus(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url) //nolint:gosec // url is a local test server address
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode
}

// latestAppliedVersion returns the newest applied goose migration in the
// database.
func latestAppliedVersion(t *testing.T, pool *pgxpool.Pool) int64 {
	t.Helper()
	var version int64
	if err := pool.QueryRow(context.Background(), `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&version); err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	return version
}

// addTrackedFutureMigration records one applied migration newer than this
// build embeds and its schema_release row, simulating a database migrated by a
// newer release. It returns the simulated migration version.
func addTrackedFutureMigration(t *testing.T, pool *pgxpool.Pool, minimumRelease string) int64 {
	t.Helper()
	ctx := context.Background()
	version := latestAppliedVersion(t, pool) + 1
	if _, err := pool.Exec(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, version); err != nil {
		t.Fatalf("record future migration: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_release (version, migration, minimum_release) VALUES ($1, $2, $3)`,
		version, fmt.Sprintf("%05d_future", version), minimumRelease); err != nil {
		t.Fatalf("record future migration minimum release: %v", err)
	}
	return version
}

func startupErrorMessage(t *testing.T, stderr string) string {
	t.Helper()
	var startupErr string
	for _, entry := range parseBinaryLogs(t, stderr) {
		if entry.Msg == "server error" {
			startupErr = entry.Error
		}
	}
	return startupErr
}

// databaseBeforeSchemaRelease creates a database at the schema just before
// migration 3 (schema_release), as a database migrated by the previous build
// would be. Migration 3 and later are pending.
func databaseBeforeSchemaRelease(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	databaseURL := testdb.EmptyURL(t)
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate database: %v", err)
	}
	for _, table := range []string{"schema_release", "deks", "audit_log", "organization_membership_roles", "organization_memberships", "organization_roles", "organizations", "user_sessions", "users"} {
		if _, err := pool.Exec(ctx, `DROP TABLE `+table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	if _, err := pool.Exec(ctx, `DELETE FROM goose_db_version WHERE version_id >= 3`); err != nil {
		t.Fatalf("remove migration 3 and later records: %v", err)
	}
	return databaseURL
}

func waitForAdvisoryLockCounts(t *testing.T, pool *pgxpool.Pool, granted, waiting int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var gotGranted, gotWaiting int64
	for time.Now().Before(deadline) {
		err := pool.QueryRow(context.Background(), `
			SELECT count(*) FILTER (WHERE granted), count(*) FILTER (WHERE NOT granted)
			FROM pg_locks
			WHERE locktype = 'advisory'
			  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&gotGranted, &gotWaiting)
		if err == nil && int(gotGranted) == granted && int(gotWaiting) == waiting {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("advisory locks granted=%d waiting=%d, want granted=%d waiting=%d", gotGranted, gotWaiting, granted, waiting)
}

func TestBinaryStartsServesHealthAndValidatesConfiguration(t *testing.T) {
	bin := buildServer(t)

	t.Run("starts, migrates and reports health", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		t.Setenv("SCYTALE_DATABASE_URL", databaseURL)
		t.Setenv("SCYTALE_ROOT_KEY", testRootKeyHex)
		t.Setenv("SCYTALE_PUBLIC_URL", "https://scytale.example.com")
		t.Setenv("SCYTALE_LISTEN_ADDR", "127.0.0.1:0")

		srv := startServer(t, bin)
		defer srv.stop()
		baseURL := "http://" + srv.address
		resp, err := http.Get(baseURL + "/livez")
		if err != nil {
			t.Fatalf("GET /livez: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) != 0 {
			t.Fatalf("GET /livez = %d %q, want 200 empty", resp.StatusCode, body)
		}
		resp, err = http.Get(baseURL + "/readyz")
		if err != nil {
			t.Fatalf("GET /readyz: %v", err)
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) != 0 {
			t.Fatalf("GET /readyz = %d %q, want 200 empty", resp.StatusCode, body)
		}
		resp, err = http.Get(baseURL + "/")
		if err != nil {
			t.Fatalf("GET /: %v", err)
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET / = %d %q, want 200", resp.StatusCode, body)
		}
		if got := resp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("GET / Content-Type = %q, want text/html", got)
		}
		for header, want := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"Referrer-Policy":        "no-referrer",
		} {
			if got := resp.Header.Get(header); got != want {
				t.Errorf("GET / %s = %q, want %q", header, got, want)
			}
		}
		if resp.Header.Get("Content-Security-Policy") == "" {
			t.Error("GET / is missing Content-Security-Policy")
		}
	})

	t.Run("reports every configuration problem without values", func(t *testing.T) {
		const marker = "CONFIG-SECRET-MARKER"
		t.Setenv("SCYTALE_DATABASE_URL", "not-a-url-"+marker)
		t.Setenv("SCYTALE_ROOT_KEY", testRootKeyHex)
		t.Setenv("SCYTALE_PUBLIC_URL", "http://example.com/"+marker)
		t.Setenv("SCYTALE_LISTEN_ADDR", "")
		cmd := exec.Command(bin)
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		if err == nil {
			t.Fatalf("binary exited 0 with invalid configuration; output: %s", out.String())
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run binary: %v", err)
		}
		output := out.String()
		if strings.Contains(output, marker) {
			t.Errorf("configuration error leaks value: %s", output)
		}
		var entry binaryLogEntry
		line := strings.TrimSpace(output)
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("configuration error is not one JSON line: %v (%s)", err, output)
		}
		for _, setting := range []string{"SCYTALE_DATABASE_URL", "SCYTALE_PUBLIC_URL"} {
			if !strings.Contains(entry.Error, setting) {
				t.Errorf("error %q does not name %s", entry.Error, setting)
			}
		}
	})
}

func TestBinaryInstanceStatusFollowsStoredStateAndConfiguration(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.URL(t)
	t.Setenv("SCYTALE_DATABASE_URL", databaseURL)
	t.Setenv("SCYTALE_ROOT_KEY", testRootKeyHex)
	t.Setenv("SCYTALE_LISTEN_ADDR", "127.0.0.1:0")

	type statusBody struct {
		Initialized            bool `json:"initialized"`
		BootstrapTokenRequired bool `json:"bootstrap_token_required"`
	}
	readStatus := func(baseURL string) statusBody {
		t.Helper()
		resp, err := http.Get(baseURL + "/api/v1/instance/status")
		if err != nil {
			t.Fatalf("GET /api/v1/instance/status: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("GET /api/v1/instance/status = %d %s, want 200", resp.StatusCode, body)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", got)
		}
		var status statusBody
		if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
			t.Fatalf("decode status: %v", err)
		}
		return status
	}

	t.Setenv("SCYTALE_PUBLIC_URL", "https://scytale.example.com")
	remote := startServer(t, bin)
	baseURL := "http://" + remote.address
	if got := readStatus(baseURL); got != (statusBody{Initialized: false, BootstrapTokenRequired: true}) {
		t.Fatalf("fresh remote status = %+v, want uninitialized with bootstrap token required", got)
	}

	pool, err := postgres.Open(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	if _, err := pool.Exec(context.Background(), "UPDATE instance SET initialized_at = now()"); err != nil {
		pool.Close()
		t.Fatalf("claim Instance: %v", err)
	}
	pool.Close()
	if got := readStatus(baseURL); got != (statusBody{Initialized: true, BootstrapTokenRequired: true}) {
		t.Fatalf("claimed remote status = %+v, want initialized with bootstrap token required", got)
	}
	remote.stop()

	t.Setenv("SCYTALE_PUBLIC_URL", "http://localhost:8080")
	loopback := startServer(t, bin)
	defer loopback.stop()
	if got := readStatus("http://" + loopback.address); got != (statusBody{Initialized: true, BootstrapTokenRequired: false}) {
		t.Fatalf("loopback status = %+v, want initialized without bootstrap token", got)
	}
}

func TestEmbeddedUIServesBuiltFrontendOrShortNotIncludedPage(t *testing.T) {
	_, statErr := fs.Stat(web.Assets, "dist/index.html")
	built := statErr == nil

	for _, target := range []string{"/", "/orgs/123/projects"} {
		rec := httptest.NewRecorder()
		embeddedUI().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", target, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("GET %s Content-Type = %q, want text/html", target, got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Errorf("GET %s Cache-Control = %q, want no-cache", target, got)
		}
		body := rec.Body.String()
		if built {
			if !strings.Contains(body, `id="root"`) {
				t.Errorf("GET %s did not serve the built frontend: %q", target, body)
			}
		} else if !strings.Contains(body, "not included") {
			t.Errorf("GET %s without a frontend build did not say the UI is not included: %q", target, body)
		}
	}
}

func TestBinaryStopsGracefullyOnSIGTERM(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real SIGTERM delivery is verified on Linux")
	}
	bin := buildServer(t)
	databaseURL := testdb.EmptyURL(t)
	t.Setenv("SCYTALE_DATABASE_URL", databaseURL)
	t.Setenv("SCYTALE_ROOT_KEY", testRootKeyHex)
	t.Setenv("SCYTALE_PUBLIC_URL", "https://scytale.example.com")
	t.Setenv("SCYTALE_LISTEN_ADDR", "127.0.0.1:0")

	srv := startServer(t, bin)
	defer srv.stop()
	baseURL := "http://" + srv.address
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	started := time.Now()
	if err := srv.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := client.Get(baseURL + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET /readyz did not fail after SIGTERM; last error = %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	resp, err := client.Get(baseURL + "/livez")
	if err != nil {
		t.Fatalf("GET /livez during drain: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /livez during drain = %d, want 200 (new requests accepted)", resp.StatusCode)
	}

	waitErr, exited := srv.wait(15 * time.Second)
	if !exited {
		t.Fatal("server did not exit after SIGTERM")
	}
	if waitErr != nil {
		t.Fatalf("server exit error = %v, want clean exit", waitErr)
	}
	if elapsed := time.Since(started); elapsed < 4*time.Second {
		t.Errorf("server exited after %v, want the 5s drain period", elapsed)
	}
	if _, err := client.Get(baseURL + "/livez"); err == nil {
		t.Error("server still accepting requests after exit")
	}
}

func TestBinaryRefusesOldSchemaWhenAutoMigrateOff(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.EmptyURL(t)
	code, _, stderr := runBinary(t, bin, nil, cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
		"SCYTALE_AUTO_MIGRATE=false",
	))
	if code == 0 {
		t.Fatalf("binary exited 0 on an old schema with auto-migrate off; logs: %s", stderr)
	}
	entries := parseBinaryLogs(t, stderr)
	var startupErr string
	for _, entry := range entries {
		if entry.Msg == "server error" {
			startupErr = entry.Error
		}
	}
	for _, want := range []string{"automatic migration is disabled", "scytale-server migrate"} {
		if !strings.Contains(startupErr, want) {
			t.Errorf("startup error %q does not contain %q", startupErr, want)
		}
	}
	pool := openAdminPool(t, databaseURL)
	var hasVersionTable bool
	if err := pool.QueryRow(context.Background(), `SELECT to_regclass('public.goose_db_version') IS NOT NULL`).Scan(&hasVersionTable); err != nil {
		t.Fatalf("check schema: %v", err)
	}
	if hasVersionTable {
		t.Error("migration ran even though SCYTALE_AUTO_MIGRATE=false")
	}
}

func TestBinaryAutoMigratesOldSchema(t *testing.T) {
	bin := buildServer(t)
	databaseURL := databaseBeforeSchemaRelease(t)
	t.Setenv("SCYTALE_DATABASE_URL", databaseURL)
	t.Setenv("SCYTALE_ROOT_KEY", testRootKeyHex)
	t.Setenv("SCYTALE_PUBLIC_URL", "https://scytale.example.com")
	t.Setenv("SCYTALE_LISTEN_ADDR", "127.0.0.1:0")

	srv := startServer(t, bin)
	defer srv.stop()
	if status := getStatus(t, "http://"+srv.address+"/readyz"); status != http.StatusOK {
		t.Fatalf("GET /readyz = %d, want 200", status)
	}
	pool := openAdminPool(t, databaseURL)
	current, err := postgres.SchemaCurrent(context.Background(), pool)
	if err != nil || !current {
		t.Fatalf("SchemaCurrent() = %v, %v; want true, nil after auto-migration", current, err)
	}
}

func TestBinaryRefusesSchemaTooNew(t *testing.T) {
	bin := buildServer(t)
	for _, autoMigrate := range []string{"true", "false"} {
		t.Run("auto_migrate_"+autoMigrate, func(t *testing.T) {
			databaseURL := testdb.URL(t)
			pool := openAdminPool(t, databaseURL)
			latest := latestAppliedVersion(t, pool)
			if _, err := pool.Exec(context.Background(), `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, latest+1); err != nil {
				t.Fatalf("record newer schema version: %v", err)
			}
			code, _, stderr := runBinary(t, bin, nil, cleanEnv(
				"SCYTALE_DATABASE_URL="+databaseURL,
				"SCYTALE_ROOT_KEY="+testRootKeyHex,
				"SCYTALE_PUBLIC_URL=https://scytale.example.com",
				"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
				"SCYTALE_AUTO_MIGRATE="+autoMigrate,
			))
			if code == 0 {
				t.Fatalf("binary exited 0 on a schema newer than this build; logs: %s", stderr)
			}
			entries := parseBinaryLogs(t, stderr)
			var startupErr string
			for _, entry := range entries {
				if entry.Msg == "server error" {
					startupErr = entry.Error
				}
			}
			if !strings.Contains(startupErr, "newer than") {
				t.Errorf("startup error %q does not say the schema is newer than this build", startupErr)
			}
			if got := latestAppliedVersion(t, pool); got != latest+1 {
				t.Errorf("schema version = %d, want %d unchanged", got, latest+1)
			}
		})
	}
}

func TestBinaryRefusesSchemaRequiringNewerRelease(t *testing.T) {
	oldBin := buildServerVersion(t, "0.0.9")
	for _, autoMigrate := range []string{"true", "false"} {
		t.Run("auto_migrate_"+autoMigrate, func(t *testing.T) {
			databaseURL := testdb.URL(t)
			code, _, stderr := runBinary(t, oldBin, nil, cleanEnv(
				"SCYTALE_DATABASE_URL="+databaseURL,
				"SCYTALE_ROOT_KEY="+testRootKeyHex,
				"SCYTALE_PUBLIC_URL=https://scytale.example.com",
				"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
				"SCYTALE_AUTO_MIGRATE="+autoMigrate,
			))
			if code == 0 {
				t.Fatalf("older release exited 0 against a schema requiring a newer release; logs: %s", stderr)
			}
			entries := parseBinaryLogs(t, stderr)
			var startupErr string
			for _, entry := range entries {
				if entry.Msg == "server error" {
					startupErr = entry.Error
				}
			}
			for _, want := range []string{"requires scytale-server release 0.1.0 or newer", "0.0.9"} {
				if !strings.Contains(startupErr, want) {
					t.Errorf("startup error %q does not contain %q", startupErr, want)
				}
			}
		})
	}
}

func TestBinaryDevBuildCountsAsNewestRelease(t *testing.T) {
	devBin := buildServer(t)
	oldBin := buildServerVersion(t, "98.0.0")
	databaseURL := testdb.URL(t)
	pool := openAdminPool(t, databaseURL)
	if _, err := pool.Exec(context.Background(), `UPDATE schema_release SET minimum_release = '99.0.0'`); err != nil {
		t.Fatalf("raise minimum release: %v", err)
	}

	code, _, stderr := runBinary(t, oldBin, nil, cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	))
	if code == 0 {
		t.Fatalf("release 98.0.0 exited 0 against a schema requiring 99.0.0; logs: %s", stderr)
	}

	t.Setenv("SCYTALE_DATABASE_URL", databaseURL)
	t.Setenv("SCYTALE_ROOT_KEY", testRootKeyHex)
	t.Setenv("SCYTALE_PUBLIC_URL", "https://scytale.example.com")
	t.Setenv("SCYTALE_LISTEN_ADDR", "127.0.0.1:0")
	srv := startServer(t, devBin)
	defer srv.stop()
	if status := getStatus(t, "http://"+srv.address+"/readyz"); status != http.StatusOK {
		t.Fatalf("dev build GET /readyz = %d, want 200 against a schema requiring 99.0.0", status)
	}
}

func TestBinaryCompatibleAheadSchemaServesReleasedBuild(t *testing.T) {
	bin := buildServerVersion(t, "1.0.0")
	databaseURL := testdb.URL(t)
	pool := openAdminPool(t, databaseURL)
	latest := latestAppliedVersion(t, pool)
	future := addTrackedFutureMigration(t, pool, "1.0.0")
	if future != latest+1 {
		t.Fatalf("future version = %d, want %d", future, latest+1)
	}

	t.Setenv("SCYTALE_DATABASE_URL", databaseURL)
	t.Setenv("SCYTALE_ROOT_KEY", testRootKeyHex)
	t.Setenv("SCYTALE_PUBLIC_URL", "https://scytale.example.com")
	t.Setenv("SCYTALE_LISTEN_ADDR", "127.0.0.1:0")

	srv := startServer(t, bin)
	defer srv.stop()
	if status := getStatus(t, "http://"+srv.address+"/readyz"); status != http.StatusOK {
		t.Fatalf("GET /readyz on compatible ahead schema = %d, want 200", status)
	}
	if got := latestAppliedVersion(t, pool); got != future {
		t.Fatalf("applied schema version = %d, want %d untouched", got, future)
	}

	if _, err := pool.Exec(context.Background(), `UPDATE schema_release SET minimum_release = '1.1.0' WHERE version = $1`, future); err != nil {
		t.Fatalf("raise minimum release: %v", err)
	}
	if status := getStatus(t, "http://"+srv.address+"/readyz"); status != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz after schema requires newer release = %d, want 503", status)
	}
}

func TestBinaryRefusesNewerReleaseWhenSchemaAhead(t *testing.T) {
	bin := buildServerVersion(t, "1.0.0")
	for _, autoMigrate := range []string{"true", "false"} {
		t.Run("auto_migrate_"+autoMigrate, func(t *testing.T) {
			databaseURL := testdb.URL(t)
			pool := openAdminPool(t, databaseURL)
			addTrackedFutureMigration(t, pool, "1.1.0")
			code, _, stderr := runBinary(t, bin, nil, cleanEnv(
				"SCYTALE_DATABASE_URL="+databaseURL,
				"SCYTALE_ROOT_KEY="+testRootKeyHex,
				"SCYTALE_PUBLIC_URL=https://scytale.example.com",
				"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
				"SCYTALE_AUTO_MIGRATE="+autoMigrate,
			))
			if code == 0 {
				t.Fatalf("release 1.0.0 exited 0 against a schema requiring 1.1.0; logs: %s", stderr)
			}
			startupErr := startupErrorMessage(t, stderr)
			for _, want := range []string{"requires scytale-server release 1.1.0 or newer", "this build is 1.0.0"} {
				if !strings.Contains(startupErr, want) {
					t.Errorf("startup error %q does not contain %q", startupErr, want)
				}
			}
		})
	}
}

func TestBinaryRefusesUnverifiableSchemaAhead(t *testing.T) {
	releasedBin := buildServerVersion(t, "1.0.0")
	devBin := buildServer(t)

	t.Run("released build with untracked applied migration", func(t *testing.T) {
		for _, autoMigrate := range []string{"true", "false"} {
			t.Run("auto_migrate_"+autoMigrate, func(t *testing.T) {
				databaseURL := testdb.URL(t)
				pool := openAdminPool(t, databaseURL)
				latest := latestAppliedVersion(t, pool)
				if _, err := pool.Exec(context.Background(), `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, latest+1); err != nil {
					t.Fatalf("record untracked migration: %v", err)
				}
				code, _, stderr := runBinary(t, releasedBin, nil, cleanEnv(
					"SCYTALE_DATABASE_URL="+databaseURL,
					"SCYTALE_ROOT_KEY="+testRootKeyHex,
					"SCYTALE_PUBLIC_URL=https://scytale.example.com",
					"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
					"SCYTALE_AUTO_MIGRATE="+autoMigrate,
				))
				if code == 0 {
					t.Fatalf("released build exited 0 with an untracked applied migration; logs: %s", stderr)
				}
				if startupErr := startupErrorMessage(t, stderr); !strings.Contains(startupErr, "newer than") {
					t.Errorf("startup error %q does not refuse the unverifiable schema as ahead", startupErr)
				}
			})
		}
	})

	t.Run("dev build with tracked compatible ahead migration", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		pool := openAdminPool(t, databaseURL)
		addTrackedFutureMigration(t, pool, "0.1.0")
		code, _, stderr := runBinary(t, devBin, nil, cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_ROOT_KEY="+testRootKeyHex,
			"SCYTALE_PUBLIC_URL=https://scytale.example.com",
			"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
		))
		if code == 0 {
			t.Fatalf("dev build exited 0 on a schema with unembedded migrations; logs: %s", stderr)
		}
		if startupErr := startupErrorMessage(t, stderr); !strings.Contains(startupErr, "newer than") {
			t.Errorf("startup error %q does not refuse the dev build as ahead", startupErr)
		}
	})
}

func TestBinaryRefusesMissingSchemaReleaseTable(t *testing.T) {
	bin := buildServerVersion(t, "0.0.9")
	for _, autoMigrate := range []string{"true", "false"} {
		t.Run("auto_migrate_"+autoMigrate, func(t *testing.T) {
			databaseURL := testdb.URL(t)
			pool := openAdminPool(t, databaseURL)
			if _, err := pool.Exec(context.Background(), `DROP TABLE schema_release`); err != nil {
				t.Fatalf("drop schema_release: %v", err)
			}
			code, _, stderr := runBinary(t, bin, nil, cleanEnv(
				"SCYTALE_DATABASE_URL="+databaseURL,
				"SCYTALE_ROOT_KEY="+testRootKeyHex,
				"SCYTALE_PUBLIC_URL=https://scytale.example.com",
				"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
				"SCYTALE_AUTO_MIGRATE="+autoMigrate,
			))
			if code == 0 {
				t.Fatalf("binary exited 0 with schema_release missing; logs: %s", stderr)
			}
			if startupErr := startupErrorMessage(t, stderr); !strings.Contains(startupErr, "schema_release table is missing") {
				t.Errorf("startup error %q does not name the missing schema_release table", startupErr)
			}
		})
	}
}

func TestBinaryRejectsInvalidBuildVersion(t *testing.T) {
	bin := buildServerVersion(t, "bogus")
	code, _, stderr := runBinary(t, bin, nil, cleanEnv())
	if code != 1 {
		t.Fatalf("binary with invalid build version exit = %d, want 1; logs: %s", code, stderr)
	}
	entries := parseBinaryLogs(t, stderr)
	if len(entries) == 0 || entries[0].Msg != "invalid build version" {
		t.Fatalf("logs = %s, want an invalid build version error", stderr)
	}
	if !strings.Contains(entries[0].Error, "invalid release") {
		t.Errorf("error %q does not explain the invalid release", entries[0].Error)
	}
}

func TestBinaryReplicasStartingTogetherWaitLiveNotReadyThenBothReady(t *testing.T) {
	bin := buildServer(t)
	databaseURL := databaseBeforeSchemaRelease(t)
	lockerPool := openAdminPool(t, databaseURL)
	ctx := context.Background()
	conn, err := lockerPool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		conn.Release()
		t.Fatalf("begin lock transaction: %v", err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE goose_db_version IN SHARE MODE`); err != nil {
		_ = tx.Rollback(ctx)
		conn.Release()
		t.Fatalf("lock goose_db_version: %v", err)
	}
	var unlockOnce sync.Once
	unlock := func() {
		unlockOnce.Do(func() {
			_ = tx.Rollback(ctx)
			conn.Release()
		})
	}
	defer unlock()

	t.Setenv("SCYTALE_DATABASE_URL", databaseURL)
	t.Setenv("SCYTALE_ROOT_KEY", testRootKeyHex)
	t.Setenv("SCYTALE_PUBLIC_URL", "https://scytale.example.com")
	t.Setenv("SCYTALE_LISTEN_ADDR", "127.0.0.1:0")

	first := launchServer(t, bin)
	second := launchServer(t, bin)
	defer first.stop()
	defer second.stop()

	for i, srv := range []*runningServer{first, second} {
		if status := getStatus(t, "http://"+srv.address+"/livez"); status != http.StatusOK {
			t.Fatalf("replica %d GET /livez while migration is blocked = %d, want 200", i+1, status)
		}
		if status := getStatus(t, "http://"+srv.address+"/readyz"); status != http.StatusServiceUnavailable {
			t.Fatalf("replica %d GET /readyz while migration is blocked = %d, want 503", i+1, status)
		}
	}
	waitForAdvisoryLockCounts(t, lockerPool, 1, 1)
	select {
	case <-first.done:
		t.Fatalf("first replica exited while waiting to migrate; logs:\n%s", first.logs.String())
	case <-second.done:
		t.Fatalf("second replica exited while waiting to migrate; logs:\n%s", second.logs.String())
	default:
	}

	unlock()
	for i, srv := range []*runningServer{first, second} {
		srv.waitLog(t, "server ready", 15*time.Second)
		if status := getStatus(t, "http://"+srv.address+"/readyz"); status != http.StatusOK {
			t.Fatalf("replica %d GET /readyz after migration = %d, want 200", i+1, status)
		}
	}
	current, err := postgres.SchemaCurrent(ctx, lockerPool)
	if err != nil || !current {
		t.Fatalf("SchemaCurrent() = %v, %v; want true, nil after both replicas started", current, err)
	}
}

func TestBinaryFailingMigrationExitsWithErrorAndRollsBack(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.EmptyURL(t)
	pool := openAdminPool(t, databaseURL)
	ctx := context.Background()
	installInstanceInsertFailure(t, pool)

	code, _, stderr := runBinary(t, bin, nil, cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	))
	if code == 0 {
		t.Fatalf("binary exited 0 after a failing migration; logs: %s", stderr)
	}
	entries := parseBinaryLogs(t, stderr)
	var startupErr string
	for _, entry := range entries {
		if entry.Msg == "server error" {
			startupErr = entry.Error
		}
	}
	if startupErr == "" {
		t.Errorf("no JSON server error log on failed migration; logs: %s", stderr)
	}

	var instanceExists, releaseExists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.instance') IS NOT NULL`).Scan(&instanceExists); err != nil {
		t.Fatalf("check instance table: %v", err)
	}
	if instanceExists {
		t.Error("instance table exists; the failing migration's CREATE TABLE was not rolled back")
	}
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.schema_release') IS NOT NULL`).Scan(&releaseExists); err != nil {
		t.Fatalf("check schema_release table: %v", err)
	}
	if releaseExists {
		t.Error("schema_release exists; migrations after the failing one must not run")
	}
	if got := latestAppliedVersion(t, pool); got != 1 {
		t.Errorf("applied schema version = %d, want 1 (migration 1 committed, migration 2 rolled back)", got)
	}
}

func installInstanceInsertFailure(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	statements := []string{
		`CREATE FUNCTION fail_instance_insert() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN
		   RAISE EXCEPTION 'injected failure for migration 2';
		 END $$`,
		`CREATE FUNCTION add_failing_instance_insert() RETURNS event_trigger LANGUAGE plpgsql AS $$
		 DECLARE created record;
		 BEGIN
		   FOR created IN
		     SELECT * FROM pg_event_trigger_ddl_commands()
		     WHERE command_tag = 'CREATE TABLE' AND object_identity = 'public.instance'
		   LOOP
		     CREATE TRIGGER fail_instance_insert BEFORE INSERT ON public.instance
		       FOR EACH ROW EXECUTE FUNCTION fail_instance_insert();
		   END LOOP;
		 END $$`,
		`CREATE EVENT TRIGGER add_failing_instance_insert ON ddl_command_end
		 WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION add_failing_instance_insert()`,
	}
	for _, statement := range statements {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatalf("install failing migration trigger: %v", err)
		}
	}
}

func TestBinaryMigrateCommand(t *testing.T) {
	bin := buildServer(t)
	ctx := context.Background()

	t.Run("uses migrate URL and validates only its own settings", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_MIGRATE_DATABASE_URL="+databaseURL,
			"SCYTALE_PUBLIC_URL=not-a-url",
			"SCYTALE_AUTO_MIGRATE=maybe",
			"SCYTALE_AUDIT_RETENTION_DAYS=nonsense",
			"SCYTALE_COOKIE_SECURE=maybe",
			"SCYTALE_LOG_LEVEL=info",
		))
		if code != 0 {
			t.Fatalf("migrate exit = %d, want 0; logs: %s", code, stderr)
		}
		entries := parseBinaryLogs(t, stderr)
		if len(entries) == 0 || entries[len(entries)-1].Msg != "migrations applied" {
			t.Errorf("logs = %s, want a final migrations applied entry", stderr)
		}
		pool := openAdminPool(t, databaseURL)
		current, err := postgres.SchemaCurrent(ctx, pool)
		if err != nil || !current {
			t.Fatalf("SchemaCurrent() = %v, %v; want true, nil after migrate", current, err)
		}
	})

	t.Run("falls back to SCYTALE_DATABASE_URL", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
		))
		if code != 0 {
			t.Fatalf("migrate exit = %d, want 0; logs: %s", code, stderr)
		}
		pool := openAdminPool(t, databaseURL)
		current, err := postgres.SchemaCurrent(ctx, pool)
		if err != nil || !current {
			t.Fatalf("SchemaCurrent() = %v, %v; want true, nil after migrate", current, err)
		}
	})

	t.Run("uses the migrate URL file form", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		path := filepath.Join(t.TempDir(), "migrate-url")
		if err := os.WriteFile(path, []byte(databaseURL+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_MIGRATE_DATABASE_URL_FILE="+path,
		))
		if code != 0 {
			t.Fatalf("migrate exit = %d, want 0; logs: %s", code, stderr)
		}
		pool := openAdminPool(t, databaseURL)
		current, err := postgres.SchemaCurrent(ctx, pool)
		if err != nil || !current {
			t.Fatalf("SchemaCurrent() = %v, %v; want true, nil after migrate", current, err)
		}
	})

	t.Run("reports every configuration problem without values", func(t *testing.T) {
		const marker = "MIGRATE-SECRET-MARKER"
		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_MIGRATE_DATABASE_URL=postgres://user:"+marker+"@localhost:5432/db",
			"SCYTALE_MIGRATE_DATABASE_URL_FILE=/does/not/exist",
			"SCYTALE_LOG_LEVEL=trace",
		))
		if code != 1 {
			t.Fatalf("migrate exit = %d, want 1; logs: %s", code, stderr)
		}
		entries := parseBinaryLogs(t, stderr)
		var configErr string
		for _, entry := range entries {
			if entry.Msg == "configuration error" {
				configErr = entry.Error
			}
		}
		for _, setting := range []string{"SCYTALE_MIGRATE_DATABASE_URL", "SCYTALE_MIGRATE_DATABASE_URL_FILE", "SCYTALE_LOG_LEVEL"} {
			if !strings.Contains(configErr, setting) {
				t.Errorf("configuration error %q does not name %s", configErr, setting)
			}
		}
		if strings.Contains(stderr, marker) {
			t.Errorf("output leaks the database password: %s", stderr)
		}
	})

	t.Run("rejects an invalid migrate URL with a JSON error", func(t *testing.T) {
		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_MIGRATE_DATABASE_URL=not-a-url",
		))
		if code != 1 {
			t.Fatalf("migrate exit = %d, want 1; logs: %s", code, stderr)
		}
		entries := parseBinaryLogs(t, stderr)
		if len(entries) == 0 || entries[len(entries)-1].Msg != "configuration error" {
			t.Fatalf("logs = %s, want a JSON configuration error", stderr)
		}
		if !strings.Contains(entries[len(entries)-1].Error, "SCYTALE_MIGRATE_DATABASE_URL") {
			t.Errorf("error %q does not name SCYTALE_MIGRATE_DATABASE_URL", entries[len(entries)-1].Error)
		}
		if strings.Contains(stderr, "not-a-url") {
			t.Errorf("output leaks setting value: %s", stderr)
		}
	})

	t.Run("exits with a JSON error when the schema is newer than this build", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		pool := openAdminPool(t, databaseURL)
		latest := latestAppliedVersion(t, pool)
		if _, err := pool.Exec(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, latest+1); err != nil {
			t.Fatalf("record newer schema version: %v", err)
		}
		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_MIGRATE_DATABASE_URL="+databaseURL,
		))
		if code != 1 {
			t.Fatalf("migrate exit = %d, want 1; logs: %s", code, stderr)
		}
		entries := parseBinaryLogs(t, stderr)
		if len(entries) == 0 || entries[len(entries)-1].Msg != "migrate error" {
			t.Fatalf("logs = %s, want a JSON migrate error", stderr)
		}
		if !strings.Contains(entries[len(entries)-1].Error, "newer than") {
			t.Errorf("error %q does not say the schema is newer", entries[len(entries)-1].Error)
		}
		if got := latestAppliedVersion(t, pool); got != latest+1 {
			t.Errorf("schema version = %d, want %d unchanged", got, latest+1)
		}
	})

	t.Run("exits with a JSON error when a migration fails", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		pool := openAdminPool(t, databaseURL)
		installInstanceInsertFailure(t, pool)
		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_MIGRATE_DATABASE_URL="+databaseURL,
		))
		if code != 1 {
			t.Fatalf("migrate exit = %d, want 1; logs: %s", code, stderr)
		}
		entries := parseBinaryLogs(t, stderr)
		if len(entries) == 0 || entries[len(entries)-1].Msg != "migrate error" {
			t.Fatalf("logs = %s, want a JSON migrate error", stderr)
		}
		if got := latestAppliedVersion(t, pool); got != 1 {
			t.Errorf("applied schema version = %d, want 1 after the failing migration rolled back", got)
		}
	})

	t.Run("rejects extra arguments with exit code 2", func(t *testing.T) {
		code, _, stderr := runBinary(t, bin, []string{"migrate", "extra"}, cleanEnv())
		if code != 2 {
			t.Fatalf("migrate extra exit = %d, want 2; logs: %s", code, stderr)
		}
		entries := parseBinaryLogs(t, stderr)
		if len(entries) == 0 || entries[len(entries)-1].Msg != "unexpected arguments for migrate" {
			t.Errorf("logs = %s, want a JSON unexpected arguments error", stderr)
		}
	})
}

func TestBinaryGenerateRootKey(t *testing.T) {
	bin := buildServer(t)

	generate := func(t *testing.T, env []string) string {
		t.Helper()
		code, stdout, stderr := runBinary(t, bin, []string{"generate-root-key"}, env)
		if code != 0 {
			t.Fatalf("generate-root-key exit = %d, want 0; stderr: %s", code, stderr)
		}
		if stderr != "" {
			t.Errorf("generate-root-key stderr = %q, want empty", stderr)
		}
		if !strings.HasSuffix(stdout, "\n") || strings.Count(stdout, "\n") != 1 {
			t.Fatalf("stdout = %q, want exactly one key line", stdout)
		}
		return strings.TrimSuffix(stdout, "\n")
	}

	t.Run("prints only a valid key and reads no configuration", func(t *testing.T) {
		key := generate(t, cleanEnv(
			"SCYTALE_DATABASE_URL=not-a-database-url",
			"SCYTALE_PUBLIC_URL=not-a-public-url",
			"SCYTALE_ROOT_KEY=not-a-key",
			"SCYTALE_TYPO=whatever",
		))
		raw, err := base64.StdEncoding.DecodeString(key)
		if err != nil {
			t.Fatalf("generated key is not standard base64: %v", err)
		}
		if len(raw) != 32 {
			t.Fatalf("decoded key length = %d, want 32", len(raw))
		}
		if encoded := base64.StdEncoding.EncodeToString(raw); encoded != key {
			t.Errorf("generated key is not canonical padded base64")
		}

		const (
			databaseURL = "postgres://scytale:postgres@localhost:5432/scytale?sslmode=disable" //nolint:gosec // test fixture, not a real credential
			publicURL   = "https://scytale.example.com"
		)
		cfg, warnings, err := config.ParseServer([]string{
			"SCYTALE_DATABASE_URL=" + databaseURL,
			"SCYTALE_PUBLIC_URL=" + publicURL,
			"SCYTALE_ROOT_KEY=" + key,
		}, os.ReadFile)
		if err != nil || len(warnings) != 0 {
			t.Fatalf("ParseServer(SCYTALE_ROOT_KEY) = %v, %v", warnings, err)
		}
		if !bytes.Equal([]byte(cfg.RootKey.Reveal()), raw) {
			t.Error("SCYTALE_ROOT_KEY did not decode to the generated bytes")
		}

		path := filepath.Join(t.TempDir(), "root-key")
		if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, warnings, err = config.ParseServer([]string{
			"SCYTALE_DATABASE_URL=" + databaseURL,
			"SCYTALE_PUBLIC_URL=" + publicURL,
			"SCYTALE_ROOT_KEY_FILE=" + path,
		}, os.ReadFile)
		if err != nil || len(warnings) != 0 {
			t.Fatalf("ParseServer(SCYTALE_ROOT_KEY_FILE) = %v, %v", warnings, err)
		}
		if !bytes.Equal([]byte(cfg.RootKey.Reveal()), raw) {
			t.Error("SCYTALE_ROOT_KEY_FILE did not decode to the generated bytes")
		}
	})

	t.Run("needs no database and stores nothing", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		key := generate(t, cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_PUBLIC_URL=not-a-public-url",
		))
		if _, err := base64.StdEncoding.DecodeString(key); err != nil {
			t.Fatalf("generated key is not base64: %v", err)
		}
		pool := openAdminPool(t, databaseURL)
		var hasSchema bool
		if err := pool.QueryRow(context.Background(), `SELECT to_regclass('public.goose_db_version') IS NOT NULL OR to_regclass('public.deks') IS NOT NULL`).Scan(&hasSchema); err != nil {
			t.Fatalf("check database objects: %v", err)
		}
		if hasSchema {
			t.Error("generate-root-key created database objects")
		}
	})

	t.Run("rejects extra arguments with exit code 2", func(t *testing.T) {
		code, stdout, stderr := runBinary(t, bin, []string{"generate-root-key", "extra"}, cleanEnv())
		if code != 2 {
			t.Fatalf("generate-root-key extra exit = %d, want 2; stderr: %s", code, stderr)
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want empty", stdout)
		}
		entries := parseBinaryLogs(t, stderr)
		if len(entries) != 1 || !strings.Contains(entries[0].Msg, "unexpected arguments for generate-root-key") {
			t.Errorf("stderr logs = %s, want a JSON unexpected arguments error", stderr)
		}
	})

	t.Run("printed key starts the server as environment and as file", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		key := generate(t, cleanEnv())
		baseEnv := []string{
			"SCYTALE_DATABASE_URL=" + databaseURL,
			"SCYTALE_PUBLIC_URL=https://scytale.example.com",
			"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
		}

		srv := launchServerWithEnv(t, bin, cleanEnv(append(append([]string(nil), baseEnv...), "SCYTALE_ROOT_KEY="+key)...))
		srv.waitLog(t, "server ready", 15*time.Second)
		srv.stop()

		pool := openAdminPool(t, databaseURL)
		var count int
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM deks`).Scan(&count); err != nil {
			t.Fatalf("count deks: %v", err)
		}
		if count != 1 {
			t.Fatalf("deks row count = %d, want 1", count)
		}

		path := filepath.Join(t.TempDir(), "root-key")
		if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		srv = launchServerWithEnv(t, bin, cleanEnv(append(append([]string(nil), baseEnv...), "SCYTALE_ROOT_KEY_FILE="+path)...))
		srv.waitLog(t, "server ready", 15*time.Second)
		srv.stop()
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM deks`).Scan(&count); err != nil {
			t.Fatalf("count deks: %v", err)
		}
		if count != 1 {
			t.Errorf("deks row count after file-root-key restart = %d, want 1", count)
		}
	})
}

func TestBinarySystemDEKStartupLifecycle(t *testing.T) {
	bin := buildServer(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	ctx := context.Background()
	databaseURL := testdb.EmptyURL(t)

	rootKeyA, err := keyring.NewRootKey(markers.RootKey)
	if err != nil {
		t.Fatalf("NewRootKey(A): %v", err)
	}
	envFor := func(rootKeyHex string) []string {
		return cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_ROOT_KEY="+rootKeyHex,
			"SCYTALE_PUBLIC_URL=https://scytale.example.com",
			"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
		)
	}
	keyA := hex.EncodeToString(markers.RootKey)
	keyB := hex.EncodeToString(markers.DEK)

	first := launchServerWithEnv(t, bin, envFor(keyA))
	first.waitLog(t, "server ready", 15*time.Second)
	first.stop()
	checker.Check(t, "first start logs", first.logs.String())

	pool := openAdminPool(t, databaseURL)
	type storedRow struct {
		id      uuid.UUID
		purpose string
		kekID   string
		version int64
		wrapped []byte
	}
	readOnlyRow := func() storedRow {
		t.Helper()
		var row storedRow
		if err := pool.QueryRow(ctx, `SELECT id, purpose, kek_id, dek_version, wrapped_dek FROM deks`).
			Scan(&row.id, &row.purpose, &row.kekID, &row.version, &row.wrapped); err != nil {
			t.Fatalf("read System DEK row: %v", err)
		}
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM deks`).Scan(&count); err != nil {
			t.Fatalf("count deks: %v", err)
		}
		if count != 1 {
			t.Fatalf("deks row count = %d, want exactly one System DEK", count)
		}
		return row
	}
	row := readOnlyRow()
	if row.purpose != keyring.SystemPurpose || row.version != 1 || row.kekID != rootKeyA.KEKID() {
		t.Fatalf("stored System DEK = purpose %q version %d kek_id %q; want system/1/%q", row.purpose, row.version, row.kekID, rootKeyA.KEKID())
	}
	if len(row.wrapped) < 65 {
		t.Errorf("wrapped System DEK is %d bytes, want at least 65", len(row.wrapped))
	}

	// Restarting with the same Root Key unwraps the stored DEK and changes nothing.
	second := launchServerWithEnv(t, bin, envFor(keyA))
	second.waitLog(t, "server ready", 15*time.Second)
	second.stop()
	checker.Check(t, "restart logs", second.logs.String())
	again := readOnlyRow()
	if again.id != row.id || !bytes.Equal(again.wrapped, row.wrapped) {
		t.Error("restart with the same Root Key replaced the System DEK row")
	}

	// A different Root Key stops startup and names the missing kek_id fingerprint.
	code, stdout, stderr := runBinary(t, bin, nil, envFor(keyB))
	if code == 0 {
		t.Fatalf("server exited 0 with the wrong Root Key; logs: %s", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty (all logs on stderr)", stdout)
	}
	var startupErr string
	for _, entry := range parseBinaryLogs(t, stderr) {
		if entry.Msg == "server ready" {
			t.Error("server became ready with the wrong Root Key")
		}
		if entry.Msg == "server error" {
			startupErr = entry.Error
		}
	}
	if startupErr == "" {
		t.Fatalf("no JSON server error log with the wrong Root Key; stderr: %s", stderr)
	}
	if !strings.Contains(startupErr, rootKeyA.KEKID()) {
		t.Errorf("startup error %q does not name missing kek_id %q", startupErr, rootKeyA.KEKID())
	}
	if strings.Contains(stderr, "server ready") {
		t.Error("wrong Root Key logs contain server ready")
	}
	checker.CheckAll(t, "wrong Root Key startup output", stderr, startupErr)
	if strings.Contains(stderr, hex.EncodeToString(row.wrapped)) {
		t.Error("wrong Root Key output contains the wrapped DEK envelope")
	}
	unchanged := readOnlyRow()
	if unchanged.id != row.id || !bytes.Equal(unchanged.wrapped, row.wrapped) {
		t.Error("failed startup changed the stored System DEK row")
	}

	// A DEK row whose kek_id has no held Root Key stops startup and names it.
	otherRootKey, err := keyring.NewRootKey(bytes.Repeat([]byte{0x5c}, 32))
	if err != nil {
		t.Fatalf("NewRootKey(other): %v", err)
	}
	otherWrapper, err := keyring.NewLocalKeyWrapper(otherRootKey)
	if err != nil {
		t.Fatalf("NewLocalKeyWrapper(other): %v", err)
	}
	projectFields := []aad.Field{
		aad.Text("project"), aad.Text("org-1"), aad.Text("project-1"), aad.Uint32(1),
	}
	wrappedOther, err := otherWrapper.WrapDEK(ctx, bytes.Repeat([]byte{0x66}, 32), otherRootKey.KEKID(), 1, projectFields...)
	if err != nil {
		t.Fatalf("WrapDEK(other): %v", err)
	}
	otherID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO deks (id, purpose, kek_id, dek_version, wrapped_dek) VALUES ($1, 'project', $2, 1, $3)`,
		otherID, otherRootKey.KEKID(), wrappedOther); err != nil {
		t.Fatalf("insert other DEK row: %v", err)
	}
	code, _, stderr = runBinary(t, bin, nil, envFor(keyA))
	if code == 0 {
		t.Fatalf("server exited 0 with a kek_id in use missing from the keyring; logs: %s", stderr)
	}
	startupErr = startupErrorMessage(t, stderr)
	if !strings.Contains(startupErr, otherRootKey.KEKID()) {
		t.Errorf("startup error %q does not name missing kek_id %q", startupErr, otherRootKey.KEKID())
	}
	if strings.Contains(stderr, "server ready") {
		t.Error("server became ready with a kek_id in use missing from the keyring")
	}
	checker.Check(t, "missing kek_id startup output", stderr)
}

func TestBinaryRejectsMissingOrMalformedRootKey(t *testing.T) {
	bin := buildServer(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	databaseURL := testdb.EmptyURL(t)
	keyFile := filepath.Join(t.TempDir(), "root-key")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(markers.RootKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := func(extra ...string) []string {
		env := []string{
			"SCYTALE_DATABASE_URL=" + databaseURL,
			"SCYTALE_PUBLIC_URL=https://scytale.example.com",
			"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
		}
		return cleanEnv(append(env, extra...)...)
	}
	tests := []struct {
		name      string
		env       []string
		wantParts []string
	}{
		{"missing", base(), []string{"SCYTALE_ROOT_KEY", "required"}},
		{"empty", base("SCYTALE_ROOT_KEY="), []string{"SCYTALE_ROOT_KEY", "required"}},
		{"wrong length hex", base("SCYTALE_ROOT_KEY=" + hex.EncodeToString(markers.RootKey[:31])), []string{"SCYTALE_ROOT_KEY", "32 bytes"}},
		{"malformed", base("SCYTALE_ROOT_KEY=not-a-key-" + hex.EncodeToString(markers.RootKey)), []string{"SCYTALE_ROOT_KEY", "32 bytes"}},
		{"both forms", base("SCYTALE_ROOT_KEY="+hex.EncodeToString(markers.RootKey), "SCYTALE_ROOT_KEY_FILE="+keyFile), []string{"SCYTALE_ROOT_KEY", "not both"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runBinary(t, bin, nil, tc.env)
			if code != 1 {
				t.Fatalf("exit = %d, want 1; stderr: %s", code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty", stdout)
			}
			var configErr string
			for _, entry := range parseBinaryLogs(t, stderr) {
				if entry.Msg == "server ready" || entry.Msg == "server starting" {
					t.Errorf("server started despite invalid Root Key: %s", entry.Msg)
				}
				if entry.Msg == "configuration error" {
					configErr = entry.Error
				}
			}
			if configErr == "" {
				t.Fatalf("no JSON configuration error; stderr: %s", stderr)
			}
			for _, part := range tc.wantParts {
				if !strings.Contains(configErr, part) {
					t.Errorf("configuration error %q does not contain %q", configErr, part)
				}
			}
			checker.Check(t, "invalid Root Key output", stderr)
			pool := openAdminPool(t, databaseURL)
			var hasSchema bool
			if err := pool.QueryRow(context.Background(), `SELECT to_regclass('public.goose_db_version') IS NOT NULL OR to_regclass('public.deks') IS NOT NULL`).Scan(&hasSchema); err != nil {
				t.Fatalf("check database objects: %v", err)
			}
			if hasSchema {
				t.Error("schema was created despite an invalid Root Key")
			}
		})
	}
}

func TestBinaryReplicasStartingTogetherCreateOneSystemDEK(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.EmptyURL(t)
	env := cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	)
	first := launchServerWithEnv(t, bin, env)
	second := launchServerWithEnv(t, bin, env)
	defer first.stop()
	defer second.stop()
	first.waitLog(t, "server ready", 15*time.Second)
	second.waitLog(t, "server ready", 15*time.Second)

	pool := openAdminPool(t, databaseURL)
	var count int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM deks`).Scan(&count); err != nil {
		t.Fatalf("count deks: %v", err)
	}
	if count != 1 {
		t.Errorf("deks row count after two replicas started = %d, want 1", count)
	}
}

func TestBinaryPlantedKeyMaterialNeverAppearsInLogsOrResponses(t *testing.T) {
	bin := buildServer(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	pool := openAdminPool(t, databaseURL)

	rootKey, err := keyring.NewRootKey(markers.RootKey)
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
	if err != nil {
		t.Fatalf("NewLocalKeyWrapper: %v", err)
	}
	wrapped, err := wrapper.WrapDEK(ctx, markers.DEK, rootKey.KEKID(), 1, aad.Text(keyring.SystemPurpose), aad.Uint32(1))
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO deks (id, purpose, kek_id, dek_version, wrapped_dek) VALUES ($1, 'system', $2, 1, $3)`,
		id, rootKey.KEKID(), wrapped); err != nil {
		t.Fatalf("insert System DEK row: %v", err)
	}

	env := cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+hex.EncodeToString(markers.RootKey),
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	)
	srv := launchServerWithEnv(t, bin, env)
	defer srv.stop()
	srv.waitLog(t, "server ready", 15*time.Second)

	resp, err := http.Get("http://" + srv.address + "/api/v1/instance/status")
	if err != nil {
		t.Fatalf("GET /api/v1/instance/status: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/instance/status = %d %s, want 200", resp.StatusCode, body)
	}
	var headers strings.Builder
	for name, values := range resp.Header {
		for _, value := range values {
			headers.WriteString(name + ": " + value + "\n")
		}
	}
	checker.CheckAll(t, "status response", string(body), headers.String())
	srv.stop()
	logs := srv.logs.String()
	checker.Check(t, "server logs", logs)
	if strings.Contains(logs, hex.EncodeToString(wrapped)) {
		t.Error("server logs contain the wrapped DEK envelope")
	}
	testaudit.CheckLeaks(t, checker, testaudit.Rows(t, pool))
}
