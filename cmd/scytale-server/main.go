// Command scytale-server runs the Scytale server.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/keyring"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/webui"
	"github.com/Mirai3103/scytale/web"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	drainPeriod       = 5 * time.Second
	inflightTimeout   = 20 * time.Second
	auditFlushTimeout = 5 * time.Second
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 15 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 60 * time.Second
)

// version is the server's release identity, set at link time with
// -ldflags "-X main.version=1.2.3". The default, "dev", is a source or
// unreleased build; development builds count as the newest release for schema
// compatibility.
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "migrate":
			if len(args) > 1 {
				logging.New(stderr, slog.LevelError).Error("unexpected arguments for migrate")
				return 2
			}
			return runMigrate(stderr)
		case "generate-root-key":
			if len(args) > 1 {
				logging.New(stderr, slog.LevelError).Error("unexpected arguments for generate-root-key")
				return 2
			}
			return runGenerateRootKey(stdout, stderr)
		default:
			logging.New(stderr, slog.LevelError).Error("unknown command: expected no arguments, migrate or generate-root-key")
			return 2
		}
	}

	release, err := postgres.ParseRelease(version)
	if err != nil {
		logging.New(stderr, slog.LevelError).Error("invalid build version", slog.String("error", err.Error()))
		return 1
	}
	cfg, warnings, err := config.LoadServer()
	logger := logging.New(stderr, cfg.LogLevel)
	for _, warning := range warnings {
		logger.Warn("configuration warning", slog.String("warning", warning))
	}
	if err != nil {
		logger.Error("configuration error", slog.String("error", err.Error()))
		return 1
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)

	if err := serve(release, cfg, logger, signals, postgres.Migrate, drainPeriod, inflightTimeout); err != nil {
		logger.Error("server error", slog.String("error", err.Error()))
		return 1
	}
	return 0
}

// runGenerateRootKey prints a new Root Key in canonical base64 to stdout and
// nothing else. It reads no configuration and stores nothing.
func runGenerateRootKey(stdout, stderr io.Writer) int {
	key, err := keyring.GenerateRootKey()
	if err != nil {
		logging.New(stderr, slog.LevelError).Error("generate Root Key error", slog.String("error", err.Error()))
		return 1
	}
	if _, err := fmt.Fprintln(stdout, key); err != nil {
		logging.New(stderr, slog.LevelError).Error("write Root Key error", slog.String("error", err.Error()))
		return 1
	}
	return 0
}

// runMigrate applies the embedded migrations using the migrate command's own
// settings and exits. It never starts the HTTP listener or parses server-only
// settings.
func runMigrate(output io.Writer) int {
	cfg, warnings, err := config.LoadMigrate()
	logger := logging.New(output, cfg.LogLevel)
	for _, warning := range warnings {
		logger.Warn("configuration warning", slog.String("warning", warning))
	}
	if err != nil {
		logger.Error("configuration error", slog.String("error", err.Error()))
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := postgres.Open(ctx, cfg.DatabaseURL.Reveal())
	if err != nil {
		logger.Error("migrate error", slog.String("error", err.Error()))
		return 1
	}
	defer pool.Close()
	var hook postgres.MigrateHook
	if cfg.ServerRole != "" {
		role := cfg.ServerRole
		hook = func(ctx context.Context, tx pgx.Tx) error {
			return audit.TransferOwnership(ctx, tx, role)
		}
	}
	if err := postgres.MigrateWithHook(ctx, pool, hook); err != nil {
		logger.Error("migrate error", slog.String("error", err.Error()))
		return 1
	}
	logger.Info("migrations applied")
	return 0
}

// serve starts the HTTP listener before migrating, then reports readiness and
// drains requests on the first shutdown signal.
func serve(
	release postgres.Release,
	cfg config.Config,
	logger *slog.Logger,
	signals <-chan os.Signal,
	migrate func(context.Context, *pgxpool.Pool) error,
	drain, inflight time.Duration,
) error {
	pool, err := postgres.Open(context.Background(), cfg.DatabaseURL.Reveal())
	if err != nil {
		return fmt.Errorf("open database pool: %w", err)
	}
	defer pool.Close()

	deks, err := newKeyringService(cfg, pool)
	if err != nil {
		return err
	}
	auditService := audit.New(pool, audit.Options{
		Logger:        logger,
		RetentionDays: cfg.AuditRetentionDays,
	})
	// Shutdown stops the audit timer and writes pending failure counts before
	// the pool closes. Defers run last-in first-out, so this runs before
	// pool.Close.
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), auditFlushTimeout)
		defer cancel()
		auditService.Shutdown(flushCtx)
	}()

	health := httpapi.NewHealth(func(ctx context.Context) error {
		if err := pool.Ping(ctx); err != nil {
			return err
		}
		info, err := postgres.InspectSchema(ctx, pool, release)
		if err != nil {
			return err
		}
		return usableSchemaError(info, release)
	})

	listener, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen on configured address: %w", err)
	}
	api := httpapi.New(httpapi.Options{
		Logger:                 logger,
		Health:                 health,
		Instance:               identity.New(pool),
		BootstrapTokenRequired: cfg.BootstrapTokenRequired(),
		UI:                     embeddedUI(),
	})
	srv := &http.Server{
		Handler:           api,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}
	logger.Info("server starting",
		slog.String("address", listener.Addr().String()),
		slog.Int("audit_retention_days", cfg.AuditRetentionDays),
	)

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(listener)
	}()

	startupCtx, cancelStartup := context.WithCancel(context.Background())
	defer cancelStartup()

	var shutdownRequested atomic.Bool
	shutdownCh := make(chan struct{})
	stopSignals := make(chan struct{})
	defer close(stopSignals)
	go func() {
		select {
		case sig, ok := <-signals:
			if !ok {
				return
			}
			logger.Info("shutdown signal received", slog.String("signal", sig.String()))
			shutdownRequested.Store(true)
			health.BeginShutdown()
			close(shutdownCh)
			cancelStartup()
		case <-stopSignals:
		}
	}()

	startupErr := applyStartup(startupCtx, cfg, release, pool, migrate, func(ctx context.Context) error {
		_, err := deks.EnsureSystemDEK(ctx)
		return err
	}, func(ctx context.Context) error {
		if err := audit.CheckOwnership(ctx, pool); err != nil {
			return err
		}
		return auditService.EnsurePartitions(ctx)
	})
	switch {
	case startupErr != nil && !shutdownRequested.Load():
		_ = srv.Close()
		logServeError(logger, <-serveErr)
		return fmt.Errorf("startup: %w", startupErr)
	case startupErr != nil:
		logger.Info("startup interrupted by shutdown signal")
	case shutdownRequested.Load():
		logger.Info("startup completed while shutting down")
	default:
		health.MarkReady()
		auditService.Start()
		logger.Info("server ready")
	}

	if !shutdownRequested.Load() {
		select {
		case <-shutdownCh:
		case err := <-serveErr:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve HTTP: %w", err)
			}
			return nil
		}
	}

	if err := shutdownServer(srv, health, drain, inflight, logger); err != nil {
		logServeError(logger, <-serveErr)
		return err
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve HTTP: %w", err)
	}
	return nil
}

// embeddedUI serves the frontend build embedded in the binary. Without a
// frontend build the embedded filesystem has no index.html and the UI handler
// serves the "not included" page.
func embeddedUI() http.Handler {
	assets, err := fs.Sub(web.Assets, "dist")
	if err != nil {
		return webui.New(nil)
	}
	return webui.New(assets)
}

func logServeError(logger *slog.Logger, err error) {
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("HTTP server stopped unexpectedly", slog.String("error", err.Error()))
	}
}

// applyStartup checks the schema against this build and, when auto-migration
// is enabled, applies migrations only if the schema is behind. A schema ahead
// of this build or requiring a newer release is refused with or without
// auto-migration. After the schema is usable it runs ensureSystemDEK under the
// keyring lock and then ensureAudit (ownership check and partition creation);
// readiness is only marked after both return.
func applyStartup(
	ctx context.Context,
	cfg config.Config,
	release postgres.Release,
	pool *pgxpool.Pool,
	migrate func(context.Context, *pgxpool.Pool) error,
	ensureSystemDEK func(context.Context) error,
	ensureAudit func(context.Context) error,
) error {
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("connect to database: %w", err)
	}
	info, err := postgres.InspectSchema(ctx, pool, release)
	if err != nil {
		return fmt.Errorf("check database schema: %w", err)
	}
	switch info.State {
	case postgres.SchemaStateCurrent, postgres.SchemaStateCompatibleAhead:
	case postgres.SchemaStateBehind:
		if !cfg.AutoMigrate {
			return errors.New(`database schema is out of date and automatic migration is disabled; run "scytale-server migrate" to apply migrations`)
		}
		if err := migrate(ctx, pool); err != nil {
			return fmt.Errorf("migrate database: %w", err)
		}
		info, err = postgres.InspectSchema(ctx, pool, release)
		if err != nil {
			return fmt.Errorf("check database schema: %w", err)
		}
		if err := usableSchemaError(info, release); err != nil {
			return fmt.Errorf("database schema is not usable after migration: %w", err)
		}
	case postgres.SchemaStateAhead, postgres.SchemaStateNeedsNewerRelease:
		return incompatibleSchemaError(info, release)
	}
	if err := ensureSystemDEK(ctx); err != nil {
		return fmt.Errorf("ensure System DEK: %w", err)
	}
	if err := ensureAudit(ctx); err != nil {
		return fmt.Errorf("prepare audit log: %w", err)
	}
	return nil
}

// newKeyringService builds the keyring service from the validated Root Key
// bytes and the local KeyWrapper.
func newKeyringService(cfg config.Config, pool *pgxpool.Pool) (*keyring.Service, error) {
	rootKey, err := keyring.NewRootKey([]byte(cfg.RootKey.Reveal()))
	if err != nil {
		return nil, fmt.Errorf("parse Root Key: %w", err)
	}
	wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
	if err != nil {
		return nil, fmt.Errorf("build KeyWrapper: %w", err)
	}
	return keyring.New(pool, wrapper, keyring.Options{}), nil
}

// usableSchemaError reports whether the running server may use the schema:
// current or a compatible schema ahead. A behind schema, an unverifiable
// schema ahead, or one requiring a newer release is not usable.
func usableSchemaError(info postgres.SchemaInfo, release postgres.Release) error {
	switch info.State {
	case postgres.SchemaStateCurrent, postgres.SchemaStateCompatibleAhead:
		return nil
	case postgres.SchemaStateBehind:
		return errors.New("database schema is behind this build")
	case postgres.SchemaStateAhead, postgres.SchemaStateNeedsNewerRelease:
		return incompatibleSchemaError(info, release)
	}
	return errors.New("database schema is not usable")
}

func incompatibleSchemaError(info postgres.SchemaInfo, release postgres.Release) error {
	switch info.State {
	case postgres.SchemaStateAhead:
		return fmt.Errorf("database schema version %d is newer than the newest migration in this build (%d)", info.AppliedVersion, info.LatestVersion)
	case postgres.SchemaStateNeedsNewerRelease:
		return fmt.Errorf("database schema requires scytale-server release %s or newer; this build is %s", info.RequiredRelease, release.String())
	case postgres.SchemaStateCurrent, postgres.SchemaStateBehind, postgres.SchemaStateCompatibleAhead:
		return nil
	}
	return nil
}

func shutdownServer(
	srv *http.Server,
	health *httpapi.Health,
	drain, inflight time.Duration,
	logger *slog.Logger,
) error {
	health.BeginShutdown()
	logger.Info("draining connections", slog.Duration("drain", drain))
	if drain > 0 {
		<-time.After(drain)
	}
	ctx, cancel := context.WithTimeout(context.Background(), inflight)
	defer cancel()
	logger.Info("shutting down")
	if err := srv.Shutdown(ctx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	return nil
}
