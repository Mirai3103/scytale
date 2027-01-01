// Package config is the only package that reads Scytale's process environment.
package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	envDatabaseURL            = "SCYTALE_DATABASE_URL"
	envMigrateDatabaseURL     = "SCYTALE_MIGRATE_DATABASE_URL"
	envPublicURL              = "SCYTALE_PUBLIC_URL"
	envBootstrapToken         = "SCYTALE_BOOTSTRAP_TOKEN" //nolint:gosec // setting name, not a credential value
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
	minAuditRetentionDays     = 30
	fileSuffix                = "_FILE"
	envPrefix                 = "SCYTALE_"
	postgresScheme            = "postgres"
	postgresqlScheme          = "postgresql"
	verifyFull                = "verify-full"
)

// Config is the validated server configuration. Sensitive values are kept
// unexported in log output; callers must never print Config fields.
type Config struct {
	DatabaseURL        string
	MigrateDatabaseURL string
	PublicURL          *url.URL
	BootstrapToken     string
	CookieSecure       bool
	TrustedProxies     []netip.Prefix
	TrustedOrigins     []string
	AutoMigrate        bool
	AuditRetentionDays int
	ListenAddr         string
	LogLevel           slog.Level
	WebSessionIdleTTL  time.Duration
	WebSessionMaxTTL   time.Duration
}

// ConfigError lists every configuration problem found in one run. Messages
// name settings but never include their values.
type ConfigError struct {
	Problems []string
}

func (e *ConfigError) Error() string {
	return strings.Join(e.Problems, "; ")
}

var knownNames = map[string]struct{}{
	envDatabaseURL:                     {},
	envDatabaseURL + fileSuffix:        {},
	envMigrateDatabaseURL:              {},
	envMigrateDatabaseURL + fileSuffix: {},
	envPublicURL:                       {},
	envBootstrapToken:                  {},
	envBootstrapToken + fileSuffix:     {},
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

// Load reads configuration from the process environment.
func Load() (Config, []string, error) {
	return Parse(os.Environ(), os.ReadFile)
}

// TestDatabaseURL returns the database URL tests must use. It is the only
// environment read outside Load, kept here so configuration stays the single
// owner of environment variables.
func TestDatabaseURL() string {
	return os.Getenv(envTestDatabaseURL)
}

// Parse builds Config from an environment slice and file reader. It reports
// every problem in one run and never embeds a setting value in an error or
// warning.
func Parse(environ []string, readFile func(string) ([]byte, error)) (Config, []string, error) {
	values := make(map[string]string, len(environ))
	unknown := make(map[string]struct{})
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		values[name] = value
		if strings.HasPrefix(name, envPrefix) {
			if _, known := knownNames[name]; !known {
				unknown[name] = struct{}{}
			}
		}
	}

	var problems []string
	var warnings []string
	addProblem := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	cfg := Config{
		CookieSecure:       true,
		AutoMigrate:        true,
		AuditRetentionDays: defaultAuditRetentionDays,
		ListenAddr:         defaultListenAddr,
		LogLevel:           parseLogLevel(defaultLogLevel),
		WebSessionIdleTTL:  defaultWebSessionIdleTTL,
		WebSessionMaxTTL:   defaultWebSessionMaxTTL,
	}

	resolve := func(name string, sensitive bool) (string, bool) {
		direct, hasDirect := values[name]
		fileValue, hasFile := values[name+fileSuffix]
		if !sensitive {
			return direct, hasDirect
		}
		if hasDirect && hasFile {
			addProblem("%s: set either %s or %s, not both", name, name, name+fileSuffix)
			return "", false
		}
		if hasDirect {
			return direct, true
		}
		if !hasFile {
			return "", false
		}
		data, err := readFile(fileValue)
		if err != nil {
			addProblem("%s: cannot read the file named by %s", name+fileSuffix, name+fileSuffix)
			return "", false
		}
		return strings.TrimRight(string(data), "\r\n"), true
	}

	value, ok := resolve(envDatabaseURL, true)
	if ok {
		cfg.DatabaseURL = value
		if strings.TrimSpace(value) == "" {
			addProblem("%s is required", envDatabaseURL)
		} else if parsed, valid := validateDatabaseURL(value); !valid {
			addProblem("%s: must be a valid PostgreSQL connection URL", envDatabaseURL)
		} else if warning := databaseURLWarning(envDatabaseURL, parsed); warning != "" {
			warnings = append(warnings, warning)
		}
	} else if !present(values, envDatabaseURL) && !present(values, envDatabaseURL+fileSuffix) {
		addProblem("%s is required", envDatabaseURL)
	}

	if value, ok := resolve(envMigrateDatabaseURL, true); ok {
		if strings.TrimSpace(value) == "" {
			addProblem("%s: must be a valid PostgreSQL connection URL", envMigrateDatabaseURL)
		} else if parsed, valid := validateDatabaseURL(value); !valid {
			addProblem("%s: must be a valid PostgreSQL connection URL", envMigrateDatabaseURL)
		} else if warning := databaseURLWarning(envMigrateDatabaseURL, parsed); warning != "" {
			warnings = append(warnings, warning)
		}
		cfg.MigrateDatabaseURL = value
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
		cfg.BootstrapToken = value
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
		if err != nil || d <= 0 {
			addProblem("%s: must be a positive duration", envWebSessionIdleTTL)
		} else {
			cfg.WebSessionIdleTTL = d
		}
	}

	if value, ok := resolve(envWebSessionMaxTTL, false); ok {
		d, err := time.ParseDuration(value)
		if err != nil || d <= 0 {
			addProblem("%s: must be a positive duration", envWebSessionMaxTTL)
		} else {
			cfg.WebSessionMaxTTL = d
		}
	}

	for name := range unknown {
		warnings = append(warnings, "unknown setting "+name)
	}
	slices.Sort(warnings)

	if len(problems) > 0 {
		return cfg, warnings, &ConfigError{Problems: problems}
	}
	return cfg, warnings, nil
}

func present(values map[string]string, name string) bool {
	_, ok := values[name]
	return ok
}

func validateDatabaseURL(raw string) (*url.URL, bool) {
	if strings.TrimSpace(raw) == "" {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	if u.Scheme != postgresScheme && u.Scheme != postgresqlScheme {
		return nil, false
	}
	if u.Host == "" && u.Query().Get("host") == "" {
		return nil, false
	}
	return u, true
}

func databaseURLWarning(setting string, u *url.URL) string {
	host := u.Hostname()
	if host == "" || isLoopbackHost(host) {
		return ""
	}
	if u.Query().Get("sslmode") == verifyFull {
		return ""
	}
	return setting + ": remote database connection is not fully verified; set sslmode=" + verifyFull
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
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, "must be an absolute URL"
	}
	if u.User != nil {
		return nil, "must not include user information"
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, "must not include a query or fragment"
	}
	switch u.Scheme {
	case "https":
		return u, ""
	case "http":
		if isLoopbackHost(u.Hostname()) || !cookieSecure {
			return u, ""
		}
		return nil, "must use https unless the host is loopback or SCYTALE_COOKIE_SECURE=false"
	default:
		return nil, "must use https unless the host is loopback or SCYTALE_COOKIE_SECURE=false"
	}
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
		u, err := url.Parse(part)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return nil, fmt.Sprintf("entry %d must be an origin", i+1)
		}
		origins = append(origins, u.Scheme+"://"+u.Host)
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
