// Package maintenance owns the server's single in-process periodic
// maintenance timer. It runs every registered task under one dedicated
// PostgreSQL advisory lock so replicas serialize destructive cleanup work
// instead of overlapping it.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// defaultInterval is how often the timer runs every task.
	defaultInterval = time.Minute
	// defaultTaskTimeout bounds one task so a slow or stuck step cannot hold
	// the advisory lock forever or stall the next task.
	defaultTaskTimeout = 30 * time.Second
	// rollbackTimeout bounds releasing the advisory-lock transaction when the
	// tick context is already cancelled.
	rollbackTimeout = 5 * time.Second
	// maintenanceLockKey is the pg_advisory_xact_lock key that serializes all
	// periodic maintenance across replicas. It is distinct from the audit
	// partition lock, the migration lock and the keyring DEK lock.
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
// dedicated PostgreSQL advisory lock. The zero value is not usable; call New.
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
// already started.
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
// more than once.
func (r *Runner) Stop(ctx context.Context) error {
	r.mu.Lock()
	if !r.started {
		r.mu.Unlock()
		return nil
	}
	cancel := r.cancel
	done := r.done
	r.cancel = nil
	r.done = nil
	r.started = false
	r.mu.Unlock()
	cancel()
	select {
	case <-done:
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
	err := r.RunOnce(ctx)
	if err == nil || ctx.Err() != nil {
		return
	}
	if isTaskErrorTree(err) {
		// RunOnce already logged each task failure with its task name.
		return
	}
	r.logger.ErrorContext(ctx, "maintenance tick failed", slog.String("error", err.Error()))
}

// RunOnce acquires the maintenance advisory lock and runs every task in order.
// Each task has its own time bound and its failure is logged with the task
// name; later tasks still run. It returns every task error joined, plus any
// lock acquisition error.
func (r *Runner) RunOnce(ctx context.Context) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin maintenance lock transaction: %w", err)
	}
	defer func() {
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		_ = tx.Rollback(rollbackCtx)
	}()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, maintenanceLockKey); err != nil {
		return fmt.Errorf("acquire maintenance advisory lock: %w", err)
	}

	var errs []error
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
		errs = append(errs, &taskError{task: task.Name, err: err})
	}
	return errors.Join(errs...)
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

// isTaskErrorTree reports whether err consists only of per-task errors, which
// RunOnce has already logged individually.
func isTaskErrorTree(err error) bool {
	var single *taskError
	if errors.As(err, &single) {
		return true
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return false
	}
	errs := joined.Unwrap()
	if len(errs) == 0 {
		return false
	}
	for _, item := range errs {
		var taskErr *taskError
		if !errors.As(item, &taskErr) {
			return false
		}
	}
	return true
}
