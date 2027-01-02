// Package maintenance owns the server's single in-process periodic
// maintenance timer. It runs every registered task under one dedicated
// PostgreSQL session advisory lock so replicas serialize destructive cleanup
// work instead of overlapping it.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// defaultInterval is how often the timer runs every task.
	defaultInterval = time.Minute
	// defaultTaskTimeout bounds one task so a slow or stuck step cannot hold
	// the advisory lock forever or stall the next task.
	defaultTaskTimeout = 30 * time.Second
	// lockReleaseTimeout bounds releasing or closing the dedicated lock
	// connection even when the tick context is already cancelled.
	lockReleaseTimeout = 5 * time.Second
	// maintenanceLockKey is the pg_advisory_lock key that serializes all
	// periodic maintenance across replicas. It is held as a session lock on a
	// dedicated connection, not inside a transaction, and is distinct from the
	// audit partition lock, the migration lock and the keyring DEK lock.
	maintenanceLockKey int64 = 0x7363796d61696e74 // "scy maint"
)

// Task is one periodic maintenance step. Name appears in error logs.
type Task struct {
	Name string
	Run  func(context.Context) error
}

// Options configures a Runner. Pool, Tasks and each Task's Name and Run are
// required.
type Options struct {
	Pool        *pgxpool.Pool
	Logger      *slog.Logger
	Interval    time.Duration
	TaskTimeout time.Duration
	Tasks       []Task
}

// Runner runs the registered tasks on one in-process timer while holding one
// dedicated PostgreSQL session advisory lock. The zero value is not usable;
// call New.
type Runner struct {
	pool        *pgxpool.Pool
	logger      *slog.Logger
	interval    time.Duration
	taskTimeout time.Duration
	tasks       []Task

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// New validates opts and returns a Runner that has not been started.
func New(opts Options) *Runner {
	if opts.Pool == nil {
		panic("maintenance: Options.Pool is required")
	}
	if len(opts.Tasks) == 0 {
		panic("maintenance: Options.Tasks is required")
	}
	for _, task := range opts.Tasks {
		if task.Name == "" {
			panic("maintenance: every Task requires a Name")
		}
		if task.Run == nil {
			panic("maintenance: task " + task.Name + " requires Run")
		}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = defaultInterval
	}
	taskTimeout := opts.TaskTimeout
	if taskTimeout <= 0 {
		taskTimeout = defaultTaskTimeout
	}
	return &Runner{
		pool:        opts.Pool,
		logger:      logger,
		interval:    interval,
		taskTimeout: taskTimeout,
		tasks:       append([]Task(nil), opts.Tasks...),
	}
}

// Start launches the in-process timer. It is safe to call on a Runner that is
// already started, including while a previous Stop is still waiting for an
// in-flight tick.
func (r *Runner) Start() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	r.cancel = cancel
	r.done = done
	r.started = true
	go r.run(ctx, done)
}

// Stop cancels the timer and waits for an in-flight tick to return or for ctx
// to end. It is safe to call when the Runner was never started and to call
// more than once. If ctx ends first, Stop returns ctx.Err() and a later Stop
// still waits for the in-flight tick; Start is a no-op until that tick
// returns.
func (r *Runner) Stop(ctx context.Context) error {
	r.mu.Lock()
	if !r.started {
		r.mu.Unlock()
		return nil
	}
	cancel := r.cancel
	done := r.done
	r.mu.Unlock()

	cancel()
	select {
	case <-done:
		r.mu.Lock()
		if r.done == done {
			r.cancel = nil
			r.done = nil
			r.started = false
		}
		r.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Runner) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runTick(ctx)
		}
	}
}

func (r *Runner) runTick(ctx context.Context) {
	_, lockErr := r.execute(ctx)
	if lockErr == nil || ctx.Err() != nil {
		return
	}
	r.logger.ErrorContext(ctx, "maintenance tick failed", slog.String("error", lockErr.Error()))
}

// RunOnce acquires the maintenance session advisory lock on a dedicated
// connection and runs every task in order. Holding the lock on its own
// connection keeps it out of the pool's normal connections (so a pool with one
// connection can still run tasks) and out of an idle transaction (so neither
// idle_in_transaction_session_timeout nor a rollback error can release it
// early). Each task has its own time bound and its failure is logged with the
// task name; later tasks still run. It returns every task error joined, plus
// any lock acquisition, release or connection error.
func (r *Runner) RunOnce(ctx context.Context) error {
	taskErrs, lockErr := r.execute(ctx)
	if lockErr != nil {
		taskErrs = append(taskErrs, lockErr)
	}
	return errors.Join(taskErrs...)
}

// execute runs all tasks while holding the maintenance lock and returns task
// errors separately from any lock acquisition, release or connection error so
// the timer can log only the latter (task errors are logged as they happen).
func (r *Runner) execute(ctx context.Context) (taskErrs []error, lockErr error) {
	conn, err := r.acquireLock(ctx)
	if err != nil {
		return nil, err
	}

	for _, task := range r.tasks {
		taskCtx, cancel := context.WithTimeout(ctx, r.taskTimeout)
		err := task.Run(taskCtx)
		cancel()
		if err == nil {
			continue
		}
		if ctx.Err() == nil {
			r.logger.ErrorContext(ctx, "maintenance task failed",
				slog.String("task", task.Name),
				slog.String("error", err.Error()),
			)
		}
		taskErrs = append(taskErrs, &taskError{task: task.Name, err: err})
	}
	return taskErrs, releaseLock(ctx, conn)
}

func (r *Runner) acquireLock(ctx context.Context) (*pgx.Conn, error) {
	poolConfig := r.pool.Config()
	if poolConfig == nil || poolConfig.ConnConfig == nil {
		return nil, errors.New("maintenance: database pool has no connection configuration")
	}
	conn, err := pgx.ConnectConfig(ctx, poolConfig.ConnConfig.Copy())
	if err != nil {
		return nil, fmt.Errorf("connect for maintenance lock: %w", err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, maintenanceLockKey); err != nil {
		lockErr := fmt.Errorf("acquire maintenance advisory lock: %w", err)
		if closeErr := closeLockConn(ctx, conn); closeErr != nil {
			return nil, errors.Join(lockErr, fmt.Errorf("close maintenance lock connection: %w", closeErr))
		}
		return nil, lockErr
	}
	return conn, nil
}

// releaseLock explicitly unlocks the session lock and verifies that it was
// held. If the unlock fails or reports that this session did not hold the
// lock, the connection is closed anyway so PostgreSQL releases any remaining
// session state rather than returning it to a pool.
func releaseLock(ctx context.Context, conn *pgx.Conn) error {
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lockReleaseTimeout)
	var unlocked bool
	err := conn.QueryRow(unlockCtx, `SELECT pg_advisory_unlock($1)`, maintenanceLockKey).Scan(&unlocked)
	cancel()
	if err != nil {
		lockErr := fmt.Errorf("release maintenance advisory lock: %w", err)
		if closeErr := closeLockConn(ctx, conn); closeErr != nil {
			return errors.Join(lockErr, fmt.Errorf("close maintenance lock connection: %w", closeErr))
		}
		return lockErr
	}
	if !unlocked {
		lockErr := errors.New("maintenance advisory lock was not held at the end of the run")
		if closeErr := closeLockConn(ctx, conn); closeErr != nil {
			return errors.Join(lockErr, fmt.Errorf("close maintenance lock connection: %w", closeErr))
		}
		return lockErr
	}
	if err := closeLockConn(ctx, conn); err != nil {
		return fmt.Errorf("close maintenance lock connection: %w", err)
	}
	return nil
}

func closeLockConn(ctx context.Context, conn *pgx.Conn) error {
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lockReleaseTimeout)
	defer cancel()
	return conn.Close(closeCtx)
}

type taskError struct {
	task string
	err  error
}

func (e *taskError) Error() string {
	return fmt.Sprintf("maintenance task %q: %v", e.task, e.err)
}

func (e *taskError) Unwrap() error {
	return e.err
}
