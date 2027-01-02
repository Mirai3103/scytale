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

	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/webui"
	"github.com/Mirai3103/scytale/web"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	drainPeriod       = 5 * time.Second
	inflightTimeout   = 20 * time.Second
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 15 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 60 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, output io.Writer) int {
	if len(args) > 0 {
		logging.New(output, slog.LevelError).Error("unexpected arguments: this version of scytale-server accepts no arguments")
		return 2
	}
	cfg, warnings, err := config.Load()
	logger := logging.New(output, cfg.LogLevel)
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

	if err := serve(cfg, logger, signals, postgres.Migrate, drainPeriod, inflightTimeout); err != nil {
		logger.Error("server error", slog.String("error", err.Error()))
		return 1
	}
	return 0
}

// serve starts the HTTP listener before migrating, then reports readiness and
// drains requests on the first shutdown signal.
func serve(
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

	health := httpapi.NewHealth(func(ctx context.Context) error {
		if err := pool.Ping(ctx); err != nil {
			return err
		}
		current, err := postgres.SchemaCurrent(ctx, pool)
		if err != nil {
			return err
		}
		if !current {
			return errors.New("schema is not current")
		}
		return nil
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

	startupErr := applyStartup(startupCtx, cfg, pool, migrate)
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

func applyStartup(
	ctx context.Context,
	cfg config.Config,
	pool *pgxpool.Pool,
	migrate func(context.Context, *pgxpool.Pool) error,
) error {
	if cfg.AutoMigrate {
		if err := migrate(ctx, pool); err != nil {
			return fmt.Errorf("migrate database: %w", err)
		}
	}
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("connect to database: %w", err)
	}
	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		return fmt.Errorf("check database schema: %w", err)
	}
	if !current {
		if !cfg.AutoMigrate {
			return errors.New("database schema is out of date and automatic migration is disabled")
		}
		return errors.New("database schema is out of date after migration")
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
