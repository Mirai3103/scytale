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
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/keyring"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/maintenance"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/webui"
	"github.com/Mirai3103/scytale/web"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/term"
)

const (
	drainPeriod            = 5 * time.Second
	inflightTimeout        = 20 * time.Second
	auditFlushTimeout      = 5 * time.Second
	maintenanceStopTimeout = 5 * time.Second
	readHeaderTimeout      = 10 * time.Second
	readTimeout            = 15 * time.Second
	writeTimeout           = 30 * time.Second
	idleTimeout            = 60 * time.Second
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
		case "bootstrap":
			return runBootstrap(args[1:], stderr)
		default:
			logging.New(stderr, slog.LevelError).Error("unknown command: expected no arguments, migrate, generate-root-key or bootstrap")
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

// usageError marks a bootstrap argument problem: it exits with code 2 and is
// logged as invalid arguments, separate from runtime and validation errors.
type usageError struct {
	problem string
}

func (e *usageError) Error() string {
	return e.problem
}

// bootstrapArgs holds the parsed bootstrap command line. The password itself is
// never a flag: only where to read it from.
type bootstrapArgs struct {
	name            string
	email           string
	organization    string
	passwordFile    string
	passwordStdin   bool
	passwordFileSet bool
}

// parseBootstrapArgs parses the bootstrap flags, rejecting unknown flags,
// unexpected arguments and missing required values. Every error message is
// static: it names the rule or one of the known flags, never a submitted token
// or value, because the error is logged. Go's flag package echoes values in
// "invalid boolean value" and "bad flag syntax" errors, so the parser is
// explicit here instead.
func parseBootstrapArgs(args []string) (bootstrapArgs, error) {
	var parsed bootstrapArgs
	provided := map[string]bool{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return bootstrapArgs{}, &usageError{problem: "unexpected arguments for bootstrap"}
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			return bootstrapArgs{}, &usageError{problem: "unexpected arguments for bootstrap"}
		}
		name, value, hasValue, wellFormed := splitBootstrapFlag(arg)
		if !wellFormed {
			return bootstrapArgs{}, &usageError{problem: "invalid flag syntax"}
		}
		switch name {
		case "name", "email", "organization", "password-file":
			if !hasValue {
				if i+1 >= len(args) {
					return bootstrapArgs{}, &usageError{problem: "flag needs an argument: --" + name}
				}
				i++
				value = args[i]
			}
			switch name {
			case "name":
				parsed.name = value
			case "email":
				parsed.email = value
			case "organization":
				parsed.organization = value
			case "password-file":
				parsed.passwordFile = value
				parsed.passwordFileSet = true
			}
			provided[name] = true
		case "password-stdin":
			if hasValue {
				return bootstrapArgs{}, &usageError{problem: "--password-stdin does not take a value"}
			}
			parsed.passwordStdin = true
			provided[name] = true
		default:
			// Never interpolate the submitted flag name: a token such as "-p<secret>"
			// or "--token=<secret>" would otherwise be logged verbatim.
			if name == "password" {
				return bootstrapArgs{}, &usageError{problem: "the password is never accepted as a flag: use --password-stdin, --password-file, SCYTALE_BOOTSTRAP_PASSWORD or SCYTALE_BOOTSTRAP_PASSWORD_FILE"}
			}
			return bootstrapArgs{}, &usageError{problem: "unknown flag for bootstrap; valid flags are --name, --email, --organization, --password-file and --password-stdin"}
		}
	}
	var missing []string
	for _, name := range []string{"name", "email", "organization"} {
		if !provided[name] {
			missing = append(missing, "--"+name)
		}
	}
	if len(missing) > 0 {
		return bootstrapArgs{}, &usageError{problem: "bootstrap requires " + strings.Join(missing, ", ")}
	}
	return parsed, nil
}

// splitBootstrapFlag splits one flag token into its name and optional value.
// Bare "-name", "--name", "-name=value" and "--name=value" are well formed;
// tokens such as "---name", "-=value" and "--=value" are not, and their text is
// never echoed in an error.
func splitBootstrapFlag(arg string) (name, value string, hasValue, wellFormed bool) {
	rest := strings.TrimPrefix(arg[1:], "-")
	if rest == "" || rest[0] == '-' || rest[0] == '=' {
		return "", "", false, false
	}
	name, value, hasValue = strings.Cut(rest, "=")
	return name, value, hasValue, true
}

// maxPasswordInputBytes caps how much of a password source (standard input or a
// password file) is read into memory. A valid password is at most 128 runes of
// at most 4 UTF-8 bytes each plus a line ending, so the cap leaves headroom and
// keeps an oversized source failing as a password rule error instead of
// exhausting memory.
const maxPasswordInputBytes = 4096

// bootstrapPasswordSources lists the password sources selected by flags and
// environment settings, naming the actual environment setting that was used.
func bootstrapPasswordSources(cfg config.BootstrapConfig, args bootstrapArgs) []string {
	var sources []string
	if args.passwordStdin {
		sources = append(sources, "--password-stdin")
	}
	if args.passwordFileSet {
		sources = append(sources, "--password-file")
	}
	if cfg.PasswordSetting != "" {
		sources = append(sources, cfg.PasswordSetting)
	}
	return sources
}

// validateBootstrapPasswordSource checks password-source usage before any
// database work: more than one selected source, an empty --password-file path
// and a missing source when standard input is not a terminal are argument
// errors (exit code 2) even when the database is unreachable. When standard
// input is a terminal the interactive prompt is deferred until after schema
// inspection so an old schema never prompts the operator.
func validateBootstrapPasswordSource(cfg config.BootstrapConfig, args bootstrapArgs, stdinIsTerminal bool) error {
	sources := bootstrapPasswordSources(cfg, args)
	if len(sources) > 1 {
		return &usageError{problem: "set only one password source, not " + strings.Join(sources, " and ")}
	}
	if args.passwordFileSet && args.passwordFile == "" {
		return &usageError{problem: "--password-file requires a path"}
	}
	if len(sources) == 0 && !stdinIsTerminal {
		return &usageError{problem: "a password source is required: use --password-stdin, --password-file, SCYTALE_BOOTSTRAP_PASSWORD or SCYTALE_BOOTSTRAP_PASSWORD_FILE"}
	}
	return nil
}

// readBoundedPassword reads one password source without exhausting memory and
// removes at most one trailing line ending. Input beyond maxPasswordInputBytes
// fails as ErrPasswordTooLong.
func readBoundedPassword(reader io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxPasswordInputBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxPasswordInputBytes {
		return "", identity.ErrPasswordTooLong
	}
	return trimLineEnding(string(data)), nil
}

// trimLineEnding removes at most one trailing line ending ("\r\n" or "\n") from
// a password read from standard input or a file. It never trims spaces, so a
// password keeps leading and trailing whitespace exactly.
func trimLineEnding(value string) string {
	switch {
	case strings.HasSuffix(value, "\r\n"):
		return strings.TrimSuffix(value, "\r\n")
	case strings.HasSuffix(value, "\n"):
		return strings.TrimSuffix(value, "\n")
	default:
		return value
	}
}

// resolveBootstrapPassword reads the password from the single selected source:
// --password-stdin, --password-file, SCYTALE_BOOTSTRAP_PASSWORD (or its _FILE
// variant), or an interactive no-echo prompt when standard input is a
// terminal. It never trims spaces beyond one trailing line ending from stdin or
// a file. validateBootstrapPasswordSource must have accepted the source choice
// already.
func resolveBootstrapPassword(cfg config.BootstrapConfig, args bootstrapArgs, stdin *os.File, prompt io.Writer) (redact.Value, error) {
	switch {
	case args.passwordStdin:
		password, err := readBoundedPassword(stdin)
		if err != nil {
			if errors.Is(err, identity.ErrPasswordTooLong) {
				return redact.Value{}, err
			}
			return redact.Value{}, errors.New("read password from standard input")
		}
		return redact.New(password), nil
	case args.passwordFileSet:
		file, err := os.Open(args.passwordFile)
		if err != nil {
			return redact.Value{}, &usageError{problem: "cannot read the password file"}
		}
		defer func() { _ = file.Close() }()
		password, err := readBoundedPassword(file)
		if err != nil {
			if errors.Is(err, identity.ErrPasswordTooLong) {
				return redact.Value{}, err
			}
			return redact.Value{}, &usageError{problem: "cannot read the password file"}
		}
		return redact.New(password), nil
	case cfg.PasswordSetting != "":
		return cfg.Password, nil
	}
	// Standard input is a terminal. Echo is disabled before the prompt is
	// written, so seeing "Password:" means input is no longer echoed.
	restoreEcho, err := disableEcho(stdin.Fd())
	if err != nil {
		return redact.Value{}, errors.New("disable terminal echo")
	}
	defer restoreEcho()
	if _, err := io.WriteString(prompt, "Password: "); err != nil {
		return redact.Value{}, errors.New("write password prompt")
	}
	data, err := term.ReadPassword(int(stdin.Fd()))
	_, _ = io.WriteString(prompt, "\n")
	if err != nil {
		return redact.Value{}, errors.New("read password from terminal")
	}
	return redact.New(string(data)), nil
}

// runBootstrap creates the first Instance Admin User and first Organization
// from the host. It validates only the settings it uses (database URL, log
// level and optional password settings), never migrates, needs no Root Key and
// no bootstrap token, and never accepts the password as a flag.
func runBootstrap(args []string, stderr io.Writer) int {
	parsed, err := parseBootstrapArgs(args)
	if err != nil {
		logging.New(stderr, slog.LevelError).Error("invalid arguments for bootstrap", slog.String("error", err.Error()))
		return 2
	}
	cfg, warnings, err := config.LoadBootstrap()
	logger := logging.New(stderr, cfg.LogLevel)
	for _, warning := range warnings {
		logger.Warn("configuration warning", slog.String("warning", warning))
	}
	if err != nil {
		logger.Error("configuration error", slog.String("error", err.Error()))
		return 1
	}
	release, err := postgres.ParseRelease(version)
	if err != nil {
		logger.Error("bootstrap error", slog.String("error", "invalid build version"))
		return 1
	}
	if err := identity.ValidateUserName(parsed.name); err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	if _, err := identity.NormalizeEmail(parsed.email); err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	if err := tenancy.ValidateOrganizationName(parsed.organization); err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	if err := validateBootstrapPasswordSource(cfg, parsed, term.IsTerminal(int(os.Stdin.Fd()))); err != nil {
		logger.Error("invalid arguments for bootstrap", slog.String("error", err.Error()))
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := postgres.Open(ctx, cfg.DatabaseURL.Reveal())
	if err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		logger.Error("bootstrap error", slog.String("error", "connect to database failed"))
		return 1
	}
	info, err := postgres.InspectSchema(ctx, pool, release)
	if err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	switch info.State {
	case postgres.SchemaStateCurrent, postgres.SchemaStateCompatibleAhead:
	case postgres.SchemaStateBehind:
		logger.Error("bootstrap error", slog.String("error", `database schema is out of date; run "scytale-server migrate" or start the server`))
		return 1
	case postgres.SchemaStateAhead, postgres.SchemaStateNeedsNewerRelease:
		logger.Error("bootstrap error", slog.String("error", incompatibleSchemaError(info, release).Error()))
		return 1
	}
	// Bootstrap manages the Audit Log partitions too, so its database role must
	// own the Audit Log table. Check before prompting for a password or
	// creating anything, so a mis-scoped role fails with a clear message
	// instead of creating partitions owned by the wrong role.
	if err := audit.CheckOwnership(ctx, pool); err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}

	password, err := resolveBootstrapPassword(cfg, parsed, os.Stdin, stderr)
	if err != nil {
		var usage *usageError
		if errors.As(err, &usage) {
			logger.Error("invalid arguments for bootstrap", slog.String("error", err.Error()))
			return 2
		}
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	if err := identity.ValidatePassword(password.Reveal()); err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	auditService := audit.New(pool, audit.Options{Logger: logger})
	// bootstrap writes Audit Events in its transaction, so the current month's
	// partition must exist even before the server has ever started. Creating
	// partitions is idempotent and serialized by the audit partition lock.
	if err := auditService.EnsurePartitions(ctx); err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	identityService := identity.New(pool, identity.Options{
		Audit:   auditService,
		Tenancy: tenancy.New(pool, tenancy.Options{Audit: auditService}),
	})
	result, err := identityService.Bootstrap(ctx, identity.BootstrapInput{
		Name:             parsed.name,
		Email:            parsed.email,
		Password:         password,
		OrganizationName: parsed.organization,
		Actor:            audit.Actor{Kind: audit.ActorServerOperator},
	})
	if err != nil {
		logger.Error("bootstrap error", slog.String("error", err.Error()))
		return 1
	}
	logger.Info("instance bootstrapped",
		slog.String("user_id", result.UserID),
		slog.String("organization_id", result.OrganizationID),
		slog.String("organization_slug", result.OrganizationSlug),
	)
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
	// Shutdown writes pending failure counts before the pool closes. Defers
	// run last-in first-out, so this runs before pool.Close.
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), auditFlushTimeout)
		defer cancel()
		auditService.Shutdown(flushCtx)
	}()
	tenancyService := tenancy.New(pool, tenancy.Options{Audit: auditService})
	identityService := identity.New(pool, identity.Options{
		Audit:                  auditService,
		Tenancy:                tenancyService,
		WebSessionIdleTTL:      cfg.WebSessionIdleTTL,
		WebSessionMaxTTL:       cfg.WebSessionMaxTTL,
		BootstrapToken:         cfg.BootstrapToken,
		BootstrapTokenRequired: cfg.BootstrapTokenRequired(),
	})
	maintenanceRunner := maintenance.New(maintenance.Options{
		Pool:   pool,
		Logger: logger,
		Tasks: []maintenance.Task{
			{Name: "audit", Run: auditService.Tick},
			{Name: "user-sessions", Run: func(ctx context.Context) error {
				_, err := identityService.CleanupExpiredSessions(ctx)
				return err
			}},
		},
	})
	// The maintenance timer stops before pending audit failure summaries are
	// flushed and before the pool closes. Defers run last-in first-out, so
	// this runs before the audit shutdown above.
	defer func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), maintenanceStopTimeout)
		defer cancel()
		if err := maintenanceRunner.Stop(stopCtx); err != nil {
			logger.Error("maintenance timer stop failed", slog.String("error", err.Error()))
		}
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
		Instance:               identityService,
		Sessions:               identityService,
		Organizations:          tenancyService,
		CookieInsecure:         !cfg.CookieSecure,
		PublicURL:              cfg.PublicURL,
		TrustedOrigins:         cfg.TrustedOrigins,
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
		maintenanceRunner.Start()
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
