package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/web"
	"github.com/jackc/pgx/v5/pgxpool"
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
	cfg, _, err := config.Parse([]string{
		"SCYTALE_DATABASE_URL=" + databaseURL,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=" + listenAddr,
		"SCYTALE_LOG_LEVEL=info",
	}, os.ReadFile)
	if err != nil {
		t.Fatalf("build test config: %v", err)
	}
	return cfg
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
	databaseURL := testdb.URL(t)
	cfg := testConfig(t, databaseURL, "127.0.0.1:0")
	var logs lockedBuffer
	logger := logging.New(&logs, slog.LevelInfo)

	migrationStarted := make(chan struct{})
	releaseMigration := make(chan struct{})
	migrate := func(ctx context.Context, _ *pgxpool.Pool) error {
		close(migrationStarted)
		select {
		case <-releaseMigration:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	signals := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() {
		done <- serve(cfg, logger, signals, migrate, 20*time.Millisecond, time.Second)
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
	err = applyStartup(ctx, cfg, pool, func(context.Context, *pgxpool.Pool) error {
		t.Error("migrate called with auto-migrate off")
		return nil
	})
	if err == nil {
		t.Fatal("applyStartup() error = nil, want old schema error")
	}
	if !strings.Contains(err.Error(), "automatic migration is disabled") {
		t.Errorf("error %q does not explain auto-migration is disabled", err)
	}
	if strings.Contains(err.Error(), "scytale-server migrate") {
		t.Errorf("error %q names a migrate command that does not exist yet", err)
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
	code := run(nil, &out)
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

func TestRunRejectsUnexpectedArguments(t *testing.T) {
	var out bytes.Buffer
	code := run([]string{"migrate"}, &out)
	if code == 0 {
		t.Fatal("run() = 0 for unexpected arguments, want non-zero")
	}
	output := strings.TrimSpace(out.String())
	var entry binaryLogEntry
	if err := json.Unmarshal([]byte(output), &entry); err != nil {
		t.Fatalf("argument error is not one JSON line: %v (%s)", err, output)
	}
	if !strings.Contains(entry.Msg, "unexpected arguments") {
		t.Errorf("message = %q, want unexpected arguments", entry.Msg)
	}
	if strings.Contains(output, "migrate") {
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
	mux.Handle("/", httpapi.New(httpapi.Options{Logger: logger, Health: health, Instance: staticInstanceState(false)}))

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
	Msg     string `json:"msg"`
	Address string `json:"address"`
	Error   string `json:"error"`
	Warning string `json:"warning"`
}

type runningServer struct {
	cmd      *exec.Cmd
	address  string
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

func buildServer(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "scytale-server")
	if os.PathSeparator == '\\' {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", bin, ".") //nolint:gosec // test builds this package's own binary into a temp directory
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func startServer(t *testing.T, bin string) *runningServer {
	t.Helper()
	cmd := exec.Command(bin)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	srv := &runningServer{cmd: cmd, done: make(chan struct{})}
	go func() {
		srv.waitErr = cmd.Wait()
		close(srv.done)
	}()
	t.Cleanup(srv.stop)

	lines := make(chan string, 128)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()

	deadline := time.After(15 * time.Second)
	var addr string
	ready := false
	for !ready {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatal("server exited before becoming ready")
			}
			var entry binaryLogEntry
			if json.Unmarshal([]byte(line), &entry) != nil {
				t.Fatalf("non-JSON log line: %q", line)
			}
			if entry.Msg == "server starting" {
				addr = entry.Address
			}
			if entry.Msg == "server ready" {
				ready = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for server ready log")
		}
	}
	go func() {
		for range lines {
		}
	}()
	srv.address = addr
	return srv
}

func TestBinaryStartsServesHealthAndValidatesConfiguration(t *testing.T) {
	bin := buildServer(t)

	t.Run("starts, migrates and reports health", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		t.Setenv("SCYTALE_DATABASE_URL", databaseURL)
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
