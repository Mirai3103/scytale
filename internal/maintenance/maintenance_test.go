package maintenance_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/maintenance"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func openPoolAt(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open test pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func openPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return openPoolAt(t, testdb.URL(t))
}

func withPoolMaxConns(t *testing.T, databaseURL string, maxConns int) string {
	t.Helper()
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatalf("parse test database URL: %v", err)
	}
	query := parsed.Query()
	query.Set("pool_max_conns", strconv.Itoa(maxConns))
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func unreachablePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig("postgres://scytale:postgres@127.0.0.1:5432/scytale?sslmode=disable")
	if err != nil {
		t.Fatalf("parse unreachable pool configuration: %v", err)
	}
	cfg.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial refused by test")
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("create unreachable pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func recordMax(max *atomic.Int32, current int32) {
	for {
		previous := max.Load()
		if current <= previous || max.CompareAndSwap(previous, current) {
			return
		}
	}
}

func waitFor(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if condition() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func stopRunner(t *testing.T, runner *maintenance.Runner) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runner.Stop(ctx); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
}

func TestConcurrentReplicasSerializeUnderTheMaintenanceAdvisoryLock(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	poolA := openPoolAt(t, databaseURL)
	poolB := openPoolAt(t, databaseURL)
	entered := make(chan int32, 2)
	release := make(chan struct{})
	var active, maxActive atomic.Int32
	task := maintenance.Task{Name: "blocking", Run: func(ctx context.Context) error {
		current := active.Add(1)
		recordMax(&maxActive, current)
		defer active.Add(-1)
		entered <- current
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	replicaA := maintenance.New(maintenance.Options{Pool: poolA, Tasks: []maintenance.Task{task}})
	replicaB := maintenance.New(maintenance.Options{Pool: poolB, Tasks: []maintenance.Task{task}})

	errs := make(chan error, 2)
	go func() { errs <- replicaA.RunOnce(ctx) }()
	select {
	case first := <-entered:
		if first != 1 {
			t.Fatalf("first active count = %d, want 1", first)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first replica did not enter its task")
	}
	go func() { errs <- replicaB.RunOnce(ctx) }()
	select {
	case second := <-entered:
		t.Fatalf("second replica overlapped the first under the advisory lock (active=%d)", second)
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	select {
	case second := <-entered:
		if second != 1 {
			t.Errorf("second replica active count = %d after the lock was released, want 1", second)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second replica did not run after the first released the lock")
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("RunOnce() error = %v", err)
		}
	}
	if got := maxActive.Load(); got != 1 {
		t.Errorf("maximum concurrent maintenance ticks = %d, want 1", got)
	}
}

func TestRunOnceLogsEachTaskFailureAndStillRunsLaterTasks(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	logs := &safeBuffer{}
	firstErr := errors.New("audit failed")
	thirdErr := errors.New("later failed")
	var secondRuns atomic.Int32
	runner := maintenance.New(maintenance.Options{
		Pool:   pool,
		Logger: slog.New(slog.NewJSONHandler(logs, nil)),
		Tasks: []maintenance.Task{
			{Name: "audit", Run: func(context.Context) error { return firstErr }},
			{Name: "sessions", Run: func(context.Context) error {
				secondRuns.Add(1)
				return nil
			}},
			{Name: "login-failures", Run: func(context.Context) error { return thirdErr }},
		},
	})
	err := runner.RunOnce(ctx)
	if !errors.Is(err, firstErr) || !errors.Is(err, thirdErr) {
		t.Fatalf("RunOnce() error = %v, want both task errors", err)
	}
	if secondRuns.Load() != 1 {
		t.Errorf("second task runs = %d, want 1 even after the first task failed", secondRuns.Load())
	}
	text := logs.String()
	for _, want := range []string{
		`"msg":"maintenance task failed"`,
		`"task":"audit"`,
		`"error":"audit failed"`,
		`"task":"login-failures"`,
		`"error":"later failed"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("logs = %s, want %s", text, want)
		}
	}
	if strings.Contains(text, `"task":"sessions"`) {
		t.Errorf("logs = %s, want no failure for the successful task", text)
	}
}

func TestRunnerTimerLogsTaskFailuresWithoutGenericTickFailure(t *testing.T) {
	pool := openPool(t)
	logs := &safeBuffer{}
	runner := maintenance.New(maintenance.Options{
		Pool:     pool,
		Logger:   slog.New(slog.NewJSONHandler(logs, nil)),
		Interval: 5 * time.Millisecond,
		Tasks: []maintenance.Task{
			{Name: "failing", Run: func(context.Context) error { return errors.New("task failed") }},
		},
	})
	runner.Start()
	defer stopRunner(t, runner)

	waitFor(t, "two logged task failures", func() bool {
		return strings.Count(logs.String(), `"msg":"maintenance task failed"`) >= 2
	})
	if text := logs.String(); strings.Contains(text, "maintenance tick failed") {
		t.Errorf("logs = %s, want no generic tick failure when only task errors occurred", text)
	}
}

func TestRunnerTimerLogsNonTaskFailures(t *testing.T) {
	logs := &safeBuffer{}
	runner := maintenance.New(maintenance.Options{
		Pool:     unreachablePool(t),
		Logger:   slog.New(slog.NewJSONHandler(logs, nil)),
		Interval: 5 * time.Millisecond,
		Tasks: []maintenance.Task{
			{Name: "never-runs", Run: func(context.Context) error { return nil }},
		},
	})
	runner.Start()
	defer stopRunner(t, runner)

	waitFor(t, "generic maintenance tick failure log", func() bool {
		return strings.Contains(logs.String(), "maintenance tick failed")
	})
	if text := logs.String(); !strings.Contains(text, "connect for maintenance lock") {
		t.Errorf("logs = %s, want the non-task connection error", text)
	}
}

func TestRunOnceBoundsEachTaskWithItsTimeout(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	logs := &safeBuffer{}
	runner := maintenance.New(maintenance.Options{
		Pool:        pool,
		Logger:      slog.New(slog.NewJSONHandler(logs, nil)),
		TaskTimeout: 20 * time.Millisecond,
		Tasks: []maintenance.Task{{Name: "slow", Run: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}}},
	})
	start := time.Now()
	err := runner.RunOnce(ctx)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("RunOnce() took %v, want the task timeout to bound it", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RunOnce() error = %v, want context.DeadlineExceeded", err)
	}
	if !strings.Contains(logs.String(), `"task":"slow"`) {
		t.Errorf("logs = %s, want the timeout logged against the task", logs.String())
	}
}

func TestRunOnceDoesNotNeedPoolConnectionsForTheLock(t *testing.T) {
	databaseURL := withPoolMaxConns(t, testdb.URL(t), 1)
	pool := openPoolAt(t, databaseURL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ran atomic.Bool
	runner := maintenance.New(maintenance.Options{
		Pool: pool,
		Tasks: []maintenance.Task{{Name: "pool-query", Run: func(ctx context.Context) error {
			var one int
			if err := pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
				return err
			}
			if one != 1 {
				return errors.New("SELECT 1 returned an unexpected value")
			}
			ran.Store(true)
			return nil
		}}},
	})
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce() with pool_max_conns=1 error = %v", err)
	}
	if !ran.Load() {
		t.Error("task using the only pool connection did not run; the lock consumed a pool connection")
	}
}

func TestRunnerStartStopAndInFlightTickWait(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	var runs atomic.Int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	runner := maintenance.New(maintenance.Options{
		Pool:     pool,
		Interval: 5 * time.Millisecond,
		Tasks: []maintenance.Task{{Name: "blocking", Run: func(context.Context) error {
			runs.Add(1)
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			return nil
		}}},
	})
	if err := runner.Stop(ctx); err != nil {
		t.Fatalf("Stop() before Start() error = %v", err)
	}
	runner.Start()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("runner did not start its first tick")
	}

	stopResult := make(chan error, 1)
	go func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stopResult <- runner.Stop(stopCtx)
	}()
	select {
	case err := <-stopResult:
		t.Fatalf("Stop() returned %v while its tick was still in flight", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-stopResult:
		if err != nil {
			t.Fatalf("Stop() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop() did not return after the tick finished")
	}
	countAfterStop := runs.Load()
	time.Sleep(50 * time.Millisecond)
	if got := runs.Load(); got != countAfterStop {
		t.Errorf("runs = %d after Stop(), want the ticker stopped at %d", got, countAfterStop)
	}
	if err := runner.Stop(ctx); err != nil {
		t.Errorf("second Stop() error = %v", err)
	}
}

func TestStopReturnsContextErrorWhenInFlightTickDoesNotFinish(t *testing.T) {
	pool := openPool(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	finished := make(chan struct{})
	var releaseOnce sync.Once
	releaseTask := func() {
		releaseOnce.Do(func() { close(release) })
	}
	t.Cleanup(releaseTask)

	runner := maintenance.New(maintenance.Options{
		Pool:     pool,
		Interval: 5 * time.Millisecond,
		Tasks: []maintenance.Task{{Name: "stubborn", Run: func(context.Context) error {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			close(finished)
			return nil
		}}},
	})
	runner.Start()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("runner did not start its first tick")
	}

	stopCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := runner.Stop(stopCtx)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Stop() error = %v, want context.DeadlineExceeded while the task ignored cancellation", err)
	}

	releaseTask()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking task did not finish after release")
	}
	stopCtx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runner.Stop(stopCtx); err != nil {
		t.Errorf("Stop() after the in-flight tick finished error = %v", err)
	}
}
