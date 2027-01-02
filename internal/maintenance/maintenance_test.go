package maintenance

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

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

func recordMax(max *atomic.Int32, current int32) {
	for {
		previous := max.Load()
		if current <= previous || max.CompareAndSwap(previous, current) {
			return
		}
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
	task := Task{Name: "blocking", Run: func(ctx context.Context) error {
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
	replicaA := New(Options{Pool: poolA, Tasks: []Task{task}})
	replicaB := New(Options{Pool: poolB, Tasks: []Task{task}})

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
	var logs bytes.Buffer
	firstErr := errors.New("audit failed")
	thirdErr := errors.New("later failed")
	var secondRuns atomic.Int32
	runner := New(Options{
		Pool:   pool,
		Logger: slog.New(slog.NewJSONHandler(&logs, nil)),
		Tasks: []Task{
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

	// runTick suppresses the generic tick log when every failure was already
	// logged with its task name.
	logs.Reset()
	runner.runTick(ctx)
	text = logs.String()
	if strings.Contains(text, "maintenance tick failed") {
		t.Errorf("runTick logs = %s, want no duplicate generic tick failure", text)
	}
	if got := strings.Count(text, `"msg":"maintenance task failed"`); got != 2 {
		t.Errorf("task failure log lines = %d, want 2 (%s)", got, text)
	}
}

func TestRunOnceBoundsEachTaskWithItsTimeout(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	var logs bytes.Buffer
	runner := New(Options{
		Pool:        pool,
		Logger:      slog.New(slog.NewJSONHandler(&logs, nil)),
		TaskTimeout: 20 * time.Millisecond,
		Tasks: []Task{{Name: "slow", Run: func(ctx context.Context) error {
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

func TestRunnerStartStopAndInFlightTickWait(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	var runs atomic.Int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	runner := New(Options{
		Pool:     pool,
		Interval: 5 * time.Millisecond,
		Tasks: []Task{{Name: "blocking", Run: func(context.Context) error {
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
