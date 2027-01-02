// Package config is the only package that reads Scytale's process environment.
package config

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	envDatabaseURL            = "SCYTALE_DATABASE_URL"
	envMigrateDatabaseURL     = "SCYTALE_MIGRATE_DATABASE_URL"
	envRootKey                = "SCYTALE_ROOT_KEY" //nolint:gosec // setting name, not a credential value
	envPublicURL              = "SCYTALE_PUBLIC_URL"
	envBootstrapToken         = "SCYTALE_BOOTSTRAP_TOKEN"    //nolint:gosec // setting name, not a credential value
	envBootstrapPassword      = "SCYTALE_BOOTSTRAP_PASSWORD" //nolint:gosec // setting name, not a credential value
	envCookieSecure           = "SCYTALE_COOKIE_SECURE"
	envTrustedProxies         = "SCYTALE_TRUSTED_PROXIES"
	envTrustedOrigins         = "SCYTALE_TRUSTED_ORIGINS"
	envAutoMigrate            = "SCYTALE_AUTO_MIGRATE"
	envAuditRetentionDays     = "SCYTALE_AUDIT_RETENTION_DAYS"
	envListenAddr             = "SCYTALE_LISTEN_ADDR"
	envLogLevel               = "SCYTALE_LOG_LEVEL"
	envWebSessionIdleTTL      = "SCYTALE_WEB_SESSION_IDLE_TTL"
	envWebSessionMaxTTL       = "SCYTALE_WEB_SESSION_MAX_TTL"
	envTestDatabaseURL        = "SCYTALE_TEST_DATABASE_URL"
	defaultListenAddr         = ":8080"
	defaultAuditRetentionDays = 365
	defaultLogLevel           = "info"
	defaultWebSessionIdleTTL  = 7 * 24 * time.Hour
	defaultWebSessionMaxTTL   = 30 * 24 * time.Hour
	// minWebSessionIdleTTL leaves room for the 5-minute last_seen_at refresh
	// interval (capped at half the idle TTL by the identity service).
	minWebSessionIdleTTL = 10 * time.Minute
	// minWebSessionMaxTTL keeps the cookie Max-Age at least one second.
	minWebSessionMaxTTL   = time.Second
	minAuditRetentionDays = 30
	fileSuffix            = "_FILE"
	envPrefix             = "SCYTALE_"
	verifyFull            = "verify-full"
	rootKeyBytes          = 32
)

// Config is the validated server configuration. Secret settings use
// redact.Value so formatting or logging a Config never prints them.
type Config struct {
	DatabaseURL redact.Value
	// RootKey holds the decoded 32 Root Key bytes as a redacted value.
	RootKey            redact.Value
	PublicURL          *url.URL
	BootstrapToken     redact.Value
	CookieSecure       bool
	TrustedProxies     []netip.Prefix
	TrustedOrigins     []string
	AutoMigrate        bool
	AuditRetentionDays int
	ListenAddr         string
	LogLevel           slog.Level
	// WebSessionIdleTTL is the web idle timeout; it must be at least 10m so
	// last_seen_at can refresh before the session expires.
	WebSessionIdleTTL time.Duration
	// WebSessionMaxTTL is the web absolute timeout; it must be at least 1s so
	// the cookie Max-Age is never zero.
	WebSessionMaxTTL time.Duration
}

// BootstrapTokenRequired reports whether browser setup requires a bootstrap
// token. A token is required unless the public URL is a loopback address.
func (c Config) BootstrapTokenRequired() bool {
	if c.PublicURL == nil {
		return false
	}
	return !isLoopbackHost(c.PublicURL.Hostname())
}

// ConfigError lists every configuration problem found in one run. Messages
// name settings but never include their values.
type ConfigError struct {
	Problems []string
}

func (e *ConfigError) Error() string {
	return strings.Join(e.Problems, "; ")
}

// MigrateConfig is the validated configuration for the migrate command. It
// needs only a database URL and the log level, so it requires no server
// settings.
//
// When SCYTALE_MIGRATE_DATABASE_URL is set, migrate also reads
// SCYTALE_DATABASE_URL if it is present, only to learn the database role the
// running server will use. After migrating, migrate transfers ownership of the
// Audit Log table and its partitions to that role so the server can manage
// partitions (ADR-0010); the URL itself is validated as a setting migrate
// uses but never connected to, and no connection warning is emitted for it.
// A server URL set alongside the migrate URL must name its user explicitly:
// the role is taken from the URL only, never from PGUSER or the operating
// system user running migrate. When SCYTALE_DATABASE_URL is unset no transfer
// happens and only the migrate role is known.
type MigrateConfig struct {
	DatabaseURL redact.Value
	// ServerRole is the explicitly named database user role in
	// SCYTALE_DATABASE_URL when that setting is present alongside a migrate
	// URL, or the explicit role of SCYTALE_DATABASE_URL when it is the only
	// database setting. Empty means no role is known and no ownership transfer
	// runs.
	ServerRole string
	LogLevel   slog.Level
}

var knownNames = map[string]struct{}{
	envDatabaseURL:                     {},
	envDatabaseURL + fileSuffix:        {},
	envMigrateDatabaseURL:              {},
	envMigrateDatabaseURL + fileSuffix: {},
	envRootKey:                         {},
	envRootKey + fileSuffix:            {},
	envPublicURL:                       {},
	envBootstrapToken:                  {},
	envBootstrapToken + fileSuffix:     {},
	envBootstrapPassword:               {},
	envBootstrapPassword + fileSuffix:  {},
	envCookieSecure:                    {},
	envTrustedProxies:                  {},
	envTrustedOrigins:                  {},
	envAutoMigrate:                     {},
	envAuditRetentionDays:              {},
	envListenAddr:                      {},
	envLogLevel:                        {},
	envWebSessionIdleTTL:               {},
	envWebSessionMaxTTL:                {},
	envTestDatabaseURL:                 {},
}

// BootstrapConfig is the validated configuration for the bootstrap command. It
// needs only the database URL, the log level and the optional bootstrap
// password, so it requires no server settings such as the Root Key or public
// URL and never needs the bootstrap token.
type BootstrapConfig struct {
	DatabaseURL redact.Value
	LogLevel    slog.Level
	// Password is the password read from SCYTALE_BOOTSTRAP_PASSWORD or
	// SCYTALE_BOOTSTRAP_PASSWORD_FILE.
	Password redact.Value
	// PasswordSetting names the environment setting that supplied Password
	// (SCYTALE_BOOTSTRAP_PASSWORD or SCYTALE_BOOTSTRAP_PASSWORD_FILE), or is
	// empty when neither was set. Naming the actual setting lets conflict errors
	// point at the one the operator used; an explicitly empty value is still a
	// chosen source.
	PasswordSetting string
}

// maxBootstrapFileBytes caps how much of a file named by a bootstrap setting is
// read. A valid password is at most 128 runes of 4 UTF-8 bytes each plus a line
// ending; the cap leaves headroom and makes oversized password files fail
// password validation as too long instead of reading an unbounded file.
const maxBootstrapFileBytes = 4096

// LoadServer reads the server configuration from the process environment.
func LoadServer() (Config, []string, error) {
	return ParseServer(os.Environ(), os.ReadFile)
}

// LoadBootstrap reads the bootstrap command configuration from the process
// environment. Files named by bootstrap settings are read through a bounded
// reader so a huge password or database URL file cannot exhaust memory.
func LoadBootstrap() (BootstrapConfig, []string, error) {
	return ParseBootstrap(os.Environ(), readBootstrapFile)
}

// readBootstrapFile reads a file named by a bootstrap setting, keeping at most
// maxBootstrapFileBytes+1 bytes. The extra byte lets callers tell an oversized
// file from one exactly at the cap.
func readBootstrapFile(path string) ([]byte, error) {
	file, err := os.Open(path) //nolint:gosec // opens the operator-supplied bootstrap setting file read-only
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, maxBootstrapFileBytes+1))
}

// LoadMigrate reads the migrate command configuration from the process
// environment.
func LoadMigrate() (MigrateConfig, []string, error) {
	return ParseMigrate(os.Environ(), os.ReadFile)
}

// TestDatabaseURL returns the database URL tests must use. It is the only
// environment read outside the Load functions, kept here so configuration
// stays the single owner of environment variables.
func TestDatabaseURL() string {
	return os.Getenv(envTestDatabaseURL)
}

// environment is the raw process environment shared by the command parsers.
// Each command validates only the settings it uses.
type environment struct {
	values   map[string]string
	unknown  map[string]struct{}
	problems []string
	readFile func(string) ([]byte, error)
}

func readEnvironment(environ []string, readFile func(string) ([]byte, error)) *environment {
	env := &environment{
		values:   make(map[string]string, len(environ)),
		unknown:  make(map[string]struct{}),
		readFile: readFile,
	}
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		env.values[name] = value
		if strings.HasPrefix(name, envPrefix) {
			if _, known := knownNames[name]; !known {
				env.unknown[name] = struct{}{}
			}
		}
	}
	return env
}

func (e *environment) addProblem(format string, args ...any) {
	e.problems = append(e.problems, fmt.Sprintf(format, args...))
}

// resolve returns a setting's value. For sensitive settings, setting both the
// direct and _FILE forms is an error. A problem is recorded on the environment
// and ok is false when the setting has no usable value.
func (e *environment) resolve(name string, sensitive bool) (string, bool) {
	direct, hasDirect := e.values[name]
	fileValue, hasFile := e.values[name+fileSuffix]
	if !sensitive {
		return direct, hasDirect
	}
	if hasDirect && hasFile {
		e.addProblem("%s: set either %s or %s, not both", name, name, name+fileSuffix)
		return "", false
	}
	if hasDirect {
		return direct, true
	}
	if !hasFile {
		return "", false
	}
	data, err := e.readFile(fileValue)
	if err != nil {
		e.addProblem("%s: cannot read the file named by %s", name+fileSuffix, name+fileSuffix)
		return "", false
	}
	return strings.TrimRight(string(data), "\r\n"), true
}

// resolveRootKey decodes SCYTALE_ROOT_KEY (32 bytes as hex or base64) or
// SCYTALE_ROOT_KEY_FILE (32 raw bytes, or hex/base64 text). Both forms set is
// the usual both-forms error. The decoded bytes are stored in a redact.Value
// and never appear in an error.
func (e *environment) resolveRootKey() (redact.Value, bool) {
	direct, hasDirect := e.values[envRootKey]
	filePath, hasFile := e.values[envRootKey+fileSuffix]
	if hasDirect && hasFile {
		e.addProblem("%s: set either %s or %s, not both", envRootKey, envRootKey, envRootKey+fileSuffix)
		return redact.Value{}, false
	}
	if hasDirect {
		if direct == "" {
			e.addProblem("%s is required", envRootKey)
			return redact.Value{}, false
		}
		raw, ok := parseRootKeyText(direct)
		if !ok {
			e.addProblem("%s: must be 32 bytes encoded as hex or base64", envRootKey)
			return redact.Value{}, false
		}
		return redact.New(string(raw)), true
	}
	if !hasFile {
		return redact.Value{}, false
	}
	data, err := e.readFile(filePath)
	if err != nil {
		e.addProblem("%s: cannot read the file named by %s", envRootKey+fileSuffix, envRootKey+fileSuffix)
		return redact.Value{}, false
	}
	raw, ok := parseRootKeyFile(data)
	if !ok {
		e.addProblem("%s: must hold 32 raw bytes, or 32 bytes encoded as hex or base64", envRootKey+fileSuffix)
		return redact.Value{}, false
	}
	return redact.New(string(raw)), true
}

// parseRootKeyText decodes 32 bytes encoded as hex or base64 text.
func parseRootKeyText(text string) ([]byte, bool) {
	if len(text) == 2*rootKeyBytes {
		if raw, err := hex.DecodeString(text); err == nil && len(raw) == rootKeyBytes {
			return raw, true
		}
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if raw, err := encoding.DecodeString(text); err == nil && len(raw) == rootKeyBytes {
			return raw, true
		}
	}
	return nil, false
}

// parseRootKeyFile accepts a file holding exactly 32 raw bytes, or hex/base64
// text with optional surrounding whitespace and trailing newline. Raw bytes win
// when the file is exactly 32 bytes long.
func parseRootKeyFile(data []byte) ([]byte, bool) {
	if len(data) == rootKeyBytes {
		return append([]byte(nil), data...), true
	}
	return parseRootKeyText(strings.TrimSpace(string(data)))
}

// warnings combines the given warnings with unknown-setting warnings, sorted.
func (e *environment) warnings(others ...string) []string {
	warnings := slices.Clone(others)
	for name := range e.unknown {
		warnings = append(warnings, "unknown setting "+name)
	}
	slices.Sort(warnings)
	return warnings
}

// ParseServer builds the server Config from an environment slice and file
// reader. It reports every problem in one run and never embeds a setting
// value in an error or warning. It parses only server settings: the migrate
// command's SCYTALE_MIGRATE_DATABASE_URL is known but deliberately ignored.
func ParseServer(environ []string, readFile func(string) ([]byte, error)) (Config, []string, error) {
	env := readEnvironment(environ, readFile)
	values := env.values
	var warnings []string
	addProblem := env.addProblem
	resolve := env.resolve

	cfg := Config{
		CookieSecure:       true,
		AutoMigrate:        true,
		AuditRetentionDays: defaultAuditRetentionDays,
		ListenAddr:         defaultListenAddr,
		LogLevel:           parseLogLevel(defaultLogLevel),
		WebSessionIdleTTL:  defaultWebSessionIdleTTL,
		WebSessionMaxTTL:   defaultWebSessionMaxTTL,
	}

	database, databaseWarnings := env.resolveDatabaseSetting(envDatabaseURL, true, true)
	warnings = append(warnings, databaseWarnings...)
	cfg.DatabaseURL = database.value

	// SCYTALE_MIGRATE_DATABASE_URL is intentionally not parsed here: the
	// server does not use it. Keeping both spellings in knownNames avoids a
	// false unknown warning.

	if value, ok := env.resolveRootKey(); ok {
		cfg.RootKey = value
	} else if !present(values, envRootKey) && !present(values, envRootKey+fileSuffix) {
		addProblem("%s is required", envRootKey)
	}

	if value, ok := resolve(envCookieSecure, false); ok {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			addProblem("%s: must be true or false", envCookieSecure)
		} else {
			cfg.CookieSecure = parsed
			if !parsed {
				warnings = append(warnings, envCookieSecure+" is false; session cookies will not be marked Secure")
			}
		}
	}

	if value, ok := resolve(envPublicURL, false); ok {
		if strings.TrimSpace(value) == "" {
			addProblem("%s is required", envPublicURL)
		} else if parsed, problem := validatePublicURL(value, cfg.CookieSecure); problem != "" {
			addProblem("%s: %s", envPublicURL, problem)
		} else {
			cfg.PublicURL = parsed
		}
	} else {
		addProblem("%s is required", envPublicURL)
	}

	if value, ok := resolve(envBootstrapToken, true); ok {
		cfg.BootstrapToken = redact.New(value)
	}

	if value, ok := resolve(envTrustedProxies, false); ok {
		if prefixes, problem := parseTrustedProxies(value); problem != "" {
			addProblem("%s: %s", envTrustedProxies, problem)
		} else {
			cfg.TrustedProxies = prefixes
		}
	}

	if value, ok := resolve(envTrustedOrigins, false); ok {
		if origins, problem := parseTrustedOrigins(value); problem != "" {
			addProblem("%s: %s", envTrustedOrigins, problem)
		} else {
			cfg.TrustedOrigins = origins
		}
	}

	if value, ok := resolve(envAutoMigrate, false); ok {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			addProblem("%s: must be true or false", envAutoMigrate)
		} else {
			cfg.AutoMigrate = parsed
		}
	}

	if value, ok := resolve(envAuditRetentionDays, false); ok {
		days, err := strconv.Atoi(value)
		if err != nil || days < 0 || (days > 0 && days < minAuditRetentionDays) {
			addProblem("%s: must be 0 (keep forever) or at least %d", envAuditRetentionDays, minAuditRetentionDays)
		} else {
			cfg.AuditRetentionDays = days
		}
	}

	if value, ok := resolve(envListenAddr, false); ok {
		if problem := validateListenAddr(value); problem != "" {
			addProblem("%s: %s", envListenAddr, problem)
		} else {
			cfg.ListenAddr = value
		}
	}

	if value, ok := resolve(envLogLevel, false); ok {
		level, valid := parseLogLevelStrict(value)
		if !valid {
			addProblem("%s: must be debug, info, warn or error", envLogLevel)
		} else {
			cfg.LogLevel = level
		}
	}

	if value, ok := resolve(envWebSessionIdleTTL, false); ok {
		d, err := time.ParseDuration(value)
		if err != nil || d < minWebSessionIdleTTL {
			addProblem("%s: must be at least %s", envWebSessionIdleTTL, minWebSessionIdleTTL)
		} else {
			cfg.WebSessionIdleTTL = d
		}
	}

	if value, ok := resolve(envWebSessionMaxTTL, false); ok {
		d, err := time.ParseDuration(value)
		if err != nil || d < minWebSessionMaxTTL {
			addProblem("%s: must be at least %s", envWebSessionMaxTTL, minWebSessionMaxTTL)
		} else {
			cfg.WebSessionMaxTTL = d
		}
	}

	warnings = env.warnings(warnings...)
	if len(env.problems) > 0 {
		return cfg, warnings, &ConfigError{Problems: env.problems}
	}
	return cfg, warnings, nil
}

// ParseMigrate builds the migrate command configuration from an environment
// slice and file reader. It validates only the settings migrate uses: the
// database URL it migrates with (SCYTALE_MIGRATE_DATABASE_URL when set,
// otherwise SCYTALE_DATABASE_URL), SCYTALE_DATABASE_URL when it is set
// alongside a separate migrate URL to learn the server role that must own the
// Audit Log table, and SCYTALE_LOG_LEVEL.
func ParseMigrate(environ []string, readFile func(string) ([]byte, error)) (MigrateConfig, []string, error) {
	env := readEnvironment(environ, readFile)
	cfg := MigrateConfig{LogLevel: parseLogLevel(defaultLogLevel)}
	var warnings []string

	migrateURLSet := present(env.values, envMigrateDatabaseURL) || present(env.values, envMigrateDatabaseURL+fileSuffix)
	if migrateURLSet {
		database, databaseWarnings := env.resolveDatabaseSetting(envMigrateDatabaseURL, true, true)
		warnings = append(warnings, databaseWarnings...)
		cfg.DatabaseURL = database.value
	} else if !present(env.values, envDatabaseURL) && !present(env.values, envDatabaseURL+fileSuffix) {
		env.addProblem("%s or %s is required", envMigrateDatabaseURL, envDatabaseURL)
	} else {
		database, databaseWarnings := env.resolveDatabaseSetting(envDatabaseURL, true, true)
		warnings = append(warnings, databaseWarnings...)
		cfg.DatabaseURL = database.value
		if database.valid {
			cfg.ServerRole = database.explicitUser
		}
	}

	if migrateURLSet {
		// SCYTALE_DATABASE_URL is optional here; when set it names the role
		// the running server connects as, which must own the Audit Log table
		// after migration. The role is read from the URL only, and migrate
		// never connects to this URL, so no connection warning is emitted.
		database, databaseWarnings := env.resolveDatabaseSetting(envDatabaseURL, false, false)
		warnings = append(warnings, databaseWarnings...)
		if database.found && database.valid {
			if database.explicitUser == "" {
				env.addProblem("%s: must include the database user role that will own the Audit Log table", envDatabaseURL)
			} else {
				cfg.ServerRole = database.explicitUser
			}
		}
	}

	if value, ok := env.resolve(envLogLevel, false); ok {
		level, valid := parseLogLevelStrict(value)
		if !valid {
			env.addProblem("%s: must be debug, info, warn or error", envLogLevel)
		} else {
			cfg.LogLevel = level
		}
	}

	warnings = env.warnings(warnings...)
	if len(env.problems) > 0 {
		return cfg, warnings, &ConfigError{Problems: env.problems}
	}
	return cfg, warnings, nil
}

// ParseBootstrap builds the bootstrap command configuration from an
// environment slice and file reader. It validates only the settings bootstrap
// uses: SCYTALE_DATABASE_URL, SCYTALE_LOG_LEVEL and the optional
// SCYTALE_BOOTSTRAP_PASSWORD (or its _FILE variant). The password value is
// never trimmed; for a file only the single trailing line ending is removed.
func ParseBootstrap(environ []string, readFile func(string) ([]byte, error)) (BootstrapConfig, []string, error) {
	env := readEnvironment(environ, readFile)
	cfg := BootstrapConfig{LogLevel: parseLogLevel(defaultLogLevel)}
	var warnings []string

	database, databaseWarnings := env.resolveDatabaseSetting(envDatabaseURL, true, true)
	warnings = append(warnings, databaseWarnings...)
	cfg.DatabaseURL = database.value

	direct, hasDirect := env.values[envBootstrapPassword]
	filePath, hasFile := env.values[envBootstrapPassword+fileSuffix]
	switch {
	case hasDirect && hasFile:
		env.addProblem("%s: set either %s or %s, not both", envBootstrapPassword, envBootstrapPassword, envBootstrapPassword+fileSuffix)
	case hasDirect:
		cfg.Password = redact.New(direct)
		cfg.PasswordSetting = envBootstrapPassword
	case hasFile:
		data, err := env.readFile(filePath)
		if err != nil {
			env.addProblem("%s: cannot read the file named by %s", envBootstrapPassword+fileSuffix, envBootstrapPassword+fileSuffix)
		} else {
			if len(data) > maxBootstrapFileBytes+1 {
				data = data[:maxBootstrapFileBytes+1]
			}
			cfg.Password = redact.New(trimLineEnding(string(data)))
			cfg.PasswordSetting = envBootstrapPassword + fileSuffix
		}
	}

	if value, ok := env.resolve(envLogLevel, false); ok {
		level, valid := parseLogLevelStrict(value)
		if !valid {
			env.addProblem("%s: must be debug, info, warn or error", envLogLevel)
		} else {
			cfg.LogLevel = level
		}
	}

	warnings = env.warnings(warnings...)
	if len(env.problems) > 0 {
		return cfg, warnings, &ConfigError{Problems: env.problems}
	}
	return cfg, warnings, nil
}

// trimLineEnding removes at most one trailing line ending ("\r\n" or "\n")
// from input read for a password. It never trims spaces or any other
// character, so a password keeps leading and trailing whitespace exactly.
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

func present(values map[string]string, name string) bool {
	_, ok := values[name]
	return ok
}

// databaseSetting is the validated result of one database URL setting.
type databaseSetting struct {
	value        redact.Value
	explicitUser string
	valid        bool
	found        bool
}

// resolveDatabaseSetting resolves, validates and redacts one database URL
// setting. A required setting that is missing or empty is reported as
// required; an optional setting that is present but empty or unusable is
// reported as an invalid URL. A remote connection warning is emitted only when
// warn is true (the command actually connects to the URL).
func (e *environment) resolveDatabaseSetting(name string, required, warn bool) (databaseSetting, []string) {
	value, ok := e.resolve(name, true)
	if !ok {
		if required && !present(e.values, name) && !present(e.values, name+fileSuffix) {
			e.addProblem("%s is required", name)
		}
		return databaseSetting{}, nil
	}
	settings := databaseSetting{value: redact.New(value), found: true}
	if strings.TrimSpace(value) == "" {
		if required {
			e.addProblem("%s is required", name)
		} else {
			e.addProblem("%s: must be a valid PostgreSQL connection URL", name)
		}
		return settings, nil
	}
	parsed, valid := parseDatabaseConfig(value)
	if !valid {
		e.addProblem("%s: must be a valid PostgreSQL connection URL", name)
		return settings, nil
	}
	settings.valid = true
	settings.explicitUser = explicitDatabaseUser(value)
	if !warn {
		return settings, nil
	}
	if warning := databaseURLWarning(name, parsed); warning != "" {
		return settings, []string{warning}
	}
	return settings, nil
}

// explicitDatabaseUser extracts the role explicitly named in a database URL
// or keyword/value DSN. It never falls back to PGUSER or the operating-system
// user the way pgxpool.ParseConfig does, because migrate uses this role to
// transfer Audit Log ownership to the server's configured role, not to the
// user running the migrate process.
func explicitDatabaseUser(raw string) string {
	if parsed, err := url.Parse(raw); err == nil && (parsed.Scheme == "postgres" || parsed.Scheme == "postgresql") {
		if parsed.User != nil {
			if user := parsed.User.Username(); user != "" {
				return user
			}
		}
		// libpq/pgx accept the user as a query parameter as well as in the
		// URI authority (postgres://host/db?user=app).
		return parsed.Query().Get("user")
	}
	for _, field := range strings.Fields(raw) {
		key, value, ok := strings.Cut(field, "=")
		if ok && key == "user" {
			return strings.Trim(value, "'")
		}
	}
	return ""
}

func parseDatabaseConfig(raw string) (*pgxpool.Config, bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, false
	}
	cfg, err := pgxpool.ParseConfig(raw)
	if err != nil {
		return nil, false
	}
	return cfg, true
}

type connectionEndpoint struct {
	host string
	port uint16
	tls  *tls.Config
}

func resolvedEndpoints(cfg *pgxpool.Config) []connectionEndpoint {
	conn := cfg.ConnConfig
	endpoints := []connectionEndpoint{{host: conn.Host, port: conn.Port, tls: conn.TLSConfig}}
	for _, fallback := range conn.Fallbacks {
		endpoints = append(endpoints, connectionEndpoint{
			host: fallback.Host,
			port: fallback.Port,
			tls:  fallback.TLSConfig,
		})
	}
	return endpoints
}

func databaseURLWarning(setting string, cfg *pgxpool.Config) string {
	for _, endpoint := range resolvedEndpoints(cfg) {
		if isLocalEndpoint(endpoint.host, endpoint.port) {
			continue
		}
		if !isFullyVerified(endpoint.tls) {
			return setting + ": remote database connection is not fully verified; set sslmode=" + verifyFull
		}
	}
	return ""
}

func isLocalEndpoint(host string, port uint16) bool {
	if host == "" {
		return true
	}
	network, _ := pgconn.NetworkAddress(host, port)
	if network == "unix" {
		return true
	}
	return isLoopbackHost(host)
}

func isFullyVerified(tlsConfig *tls.Config) bool {
	return tlsConfig != nil && !tlsConfig.InsecureSkipVerify && tlsConfig.ServerName != ""
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func validatePublicURL(raw string, cookieSecure bool) (*url.URL, string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, "must be an absolute URL"
	}
	if u.User != nil {
		return nil, "must not include user information"
	}
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, "must not include a query or fragment"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if err := CanonicalizeURL(u); err != nil {
			return nil, "must have a valid host"
		}
		return u, ""
	case "http":
		if isLoopbackHost(u.Hostname()) || !cookieSecure {
			if err := CanonicalizeURL(u); err != nil {
				return nil, "must have a valid host"
			}
			return u, ""
		}
		return nil, "must use https unless the host is loopback or SCYTALE_COOKIE_SECURE=false"
	default:
		return nil, "must use https unless the host is loopback or SCYTALE_COOKIE_SECURE=false"
	}
}

// CanonicalizeURL normalizes an HTTP(S) URL's scheme and host in place so it
// compares equal to the origin browsers send: lowercase scheme and host,
// RFC 5952 compressed IP literals, and no explicit default port (https:443,
// http:80). Non-default ports, URL paths and the query remain unchanged.
func CanonicalizeURL(u *url.URL) error {
	if u == nil {
		return errors.New("URL is required")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("URL scheme must be http or https")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("URL host is required")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return errors.New("URL host must not include a zone")
		}
		host = addr.String()
	} else if strings.Contains(host, ":") {
		return errors.New("URL host is invalid")
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	u.Scheme = scheme
	u.Host = host
	return nil
}

// CanonicalOrigin validates that raw is an HTTP(S) origin without user
// information, query, fragment or a path other than "/", then returns it in
// the form browsers send in the Origin header. IPv6 zone identifiers are
// rejected and IPv6 literals use RFC 5952 compression.
func CanonicalOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("not an origin")
	}
	if u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("not an origin")
	}
	if err := CanonicalizeURL(u); err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host, nil
}

func parseTrustedProxies(raw string) ([]netip.Prefix, string) {
	if strings.TrimSpace(raw) == "" {
		return nil, ""
	}
	parts := strings.Split(raw, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	for i, part := range parts {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Sprintf("entry %d must be an IP prefix", i+1)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, ""
}

func parseTrustedOrigins(raw string) ([]string, string) {
	if strings.TrimSpace(raw) == "" {
		return nil, ""
	}
	parts := strings.Split(raw, ",")
	origins := make([]string, 0, len(parts))
	for i, part := range parts {
		part = strings.TrimSpace(part)
		origin, err := CanonicalOrigin(part)
		if err != nil {
			return nil, fmt.Sprintf("entry %d must be an origin", i+1)
		}
		origins = append(origins, origin)
	}
	return origins, ""
}

func validateListenAddr(value string) string {
	_, port, err := net.SplitHostPort(value)
	if err != nil {
		return "must be a host:port address"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "must be a host:port address"
	}
	return ""
}

func parseLogLevelStrict(value string) (slog.Level, bool) {
	switch strings.ToLower(value) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return 0, false
	}
}

func parseLogLevel(value string) slog.Level {
	level, ok := parseLogLevelStrict(value)
	if !ok {
		return slog.LevelInfo
	}
	return level
}
