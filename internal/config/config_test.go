package config_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/testleak"
)

const (
	baseDB          = "postgres://scytale:postgres@localhost:5432/scytale?sslmode=disable" //nolint:gosec // test fixture, not a real credential
	basePublic      = "https://scytale.example.com"
	secret          = "TOP-SECRET-VALUE-do-not-print"
	testRootKeyHex  = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	otherRootKeyHex = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
)

func baseEnv(extra ...string) []string {
	return append([]string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_ROOT_KEY=" + testRootKeyHex,
		"SCYTALE_PUBLIC_URL=" + basePublic,
	}, extra...)
}

func noFiles(t *testing.T) func(string) ([]byte, error) {
	t.Helper()
	return func(path string) ([]byte, error) {
		t.Fatalf("unexpected file read of %q", path)
		return nil, os.ErrNotExist
	}
}

func parse(t *testing.T, env []string) (config.Config, []string, error) {
	t.Helper()
	return config.ParseServer(env, noFiles(t))
}

func TestParseDefaults(t *testing.T) {
	cfg, warnings, err := parse(t, baseEnv())
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("Parse() warnings = %v, want none", warnings)
	}
	if cfg.DatabaseURL.Reveal() != baseDB {
		t.Errorf("DatabaseURL = %q, want base URL", cfg.DatabaseURL.Reveal())
	}
	if got := hex.EncodeToString([]byte(cfg.RootKey.Reveal())); got != testRootKeyHex {
		t.Errorf("RootKey = %s, want decoded 32 bytes", got)
	}
	if cfg.PublicURL == nil || cfg.PublicURL.String() != basePublic {
		t.Errorf("PublicURL = %v, want %s", cfg.PublicURL, basePublic)
	}
	if !cfg.CookieSecure {
		t.Error("CookieSecure default = false, want true")
	}
	if !cfg.AutoMigrate {
		t.Error("AutoMigrate default = false, want true")
	}
	if cfg.AuditRetentionDays != 365 {
		t.Errorf("AuditRetentionDays = %d, want 365", cfg.AuditRetentionDays)
	}
	if cfg.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want :8080", cfg.ListenAddr)
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v, want info", cfg.LogLevel)
	}
	if cfg.WebSessionIdleTTL != 7*24*time.Hour {
		t.Errorf("WebSessionIdleTTL = %v, want 168h", cfg.WebSessionIdleTTL)
	}
	if cfg.WebSessionMaxTTL != 30*24*time.Hour {
		t.Errorf("WebSessionMaxTTL = %v, want 720h", cfg.WebSessionMaxTTL)
	}
	if !cfg.BootstrapToken.IsEmpty() {
		t.Errorf("optional values unexpectedly set: %+v", cfg)
	}
}

func TestParseReportsAllProblemsAtOnceWithoutValues(t *testing.T) {
	env := []string{
		"SCYTALE_PUBLIC_URL=http://scytale.example.com/" + secret,
		"SCYTALE_COOKIE_SECURE=" + secret,
		"SCYTALE_TRUSTED_PROXIES=" + secret,
		"SCYTALE_TRUSTED_ORIGINS=" + secret,
		"SCYTALE_AUTO_MIGRATE=" + secret,
		"SCYTALE_AUDIT_RETENTION_DAYS=" + secret,
		"SCYTALE_LISTEN_ADDR=" + secret,
		"SCYTALE_LOG_LEVEL=" + secret,
		"SCYTALE_WEB_SESSION_IDLE_TTL=" + secret,
		"SCYTALE_WEB_SESSION_MAX_TTL=" + secret,
		"SCYTALE_BOOTSTRAP_TOKEN=" + secret,
		"SCYTALE_BOOTSTRAP_TOKEN_FILE=/does/not/matter",
		"SCYTALE_ROOT_KEY=" + secret,
		"SCYTALE_ROOT_KEY_FILE=/does/not/matter",
	}
	_, _, err := config.ParseServer(env, noFiles(t))
	if err == nil {
		t.Fatal("Parse() error = nil, want configuration error")
	}
	msg := err.Error()
	for _, name := range []string{
		"SCYTALE_DATABASE_URL",
		"SCYTALE_PUBLIC_URL",
		"SCYTALE_COOKIE_SECURE",
		"SCYTALE_TRUSTED_PROXIES",
		"SCYTALE_TRUSTED_ORIGINS",
		"SCYTALE_AUTO_MIGRATE",
		"SCYTALE_AUDIT_RETENTION_DAYS",
		"SCYTALE_LISTEN_ADDR",
		"SCYTALE_LOG_LEVEL",
		"SCYTALE_WEB_SESSION_IDLE_TTL",
		"SCYTALE_WEB_SESSION_MAX_TTL",
		"SCYTALE_BOOTSTRAP_TOKEN",
		"SCYTALE_ROOT_KEY",
	} {
		if !strings.Contains(msg, name) {
			t.Errorf("error %q does not name %s", msg, name)
		}
	}
	if strings.Contains(msg, secret) {
		t.Errorf("error %q leaks a setting value", msg)
	}
	var cfgErr *config.ConfigError
	if !errors.As(err, &cfgErr) {
		t.Errorf("error type = %T, want *config.ConfigError", err)
	}
	if len(cfgErr.Problems) < 10 {
		t.Errorf("Problems = %d, want every problem reported in one run", len(cfgErr.Problems))
	}
}

func TestParseRequiresDatabaseAndPublicURL(t *testing.T) {
	_, _, err := parse(t, nil)
	if err == nil {
		t.Fatal("Parse() error = nil, want error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "SCYTALE_DATABASE_URL is required") {
		t.Errorf("error %q does not say database URL is required", msg)
	}
	if !strings.Contains(msg, "SCYTALE_PUBLIC_URL is required") {
		t.Errorf("error %q does not say public URL is required", msg)
	}
	if !strings.Contains(msg, "SCYTALE_ROOT_KEY is required") {
		t.Errorf("error %q does not say Root Key is required", msg)
	}
}

func TestParseRejectsBothDirectAndFileForms(t *testing.T) {
	env := baseEnv(
		"SCYTALE_DATABASE_URL_FILE="+secret,
		"SCYTALE_BOOTSTRAP_TOKEN="+secret,
		"SCYTALE_BOOTSTRAP_TOKEN_FILE="+secret,
		"SCYTALE_ROOT_KEY_FILE="+secret,
	)
	_, _, err := parse(t, env)
	if err == nil {
		t.Fatal("Parse() error = nil, want error")
	}
	msg := err.Error()
	for _, setting := range []string{"SCYTALE_DATABASE_URL", "SCYTALE_BOOTSTRAP_TOKEN", "SCYTALE_ROOT_KEY"} {
		if !strings.Contains(msg, setting) {
			t.Errorf("error %q does not name both conflicting forms of %s", msg, setting)
		}
	}
	if strings.Contains(msg, secret) || strings.Contains(msg, baseDB) {
		t.Errorf("error %q leaks a setting value", msg)
	}
}

func TestParseFileVariants(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	dbPath := write("db", baseDB+"\n")
	tokenPath := write("token", "file-token\n")
	cfg, warnings, err := config.ParseServer([]string{
		"SCYTALE_DATABASE_URL_FILE=" + dbPath,
		"SCYTALE_ROOT_KEY=" + testRootKeyHex,
		"SCYTALE_PUBLIC_URL=" + basePublic,
		"SCYTALE_BOOTSTRAP_TOKEN_FILE=" + tokenPath,
	}, os.ReadFile)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.DatabaseURL.Reveal() != baseDB {
		t.Errorf("DatabaseURL = %q, want value from file with trailing newline trimmed", cfg.DatabaseURL.Reveal())
	}
	if cfg.BootstrapToken.Reveal() != "file-token" {
		t.Errorf("BootstrapToken = %q, want file-token", cfg.BootstrapToken.Reveal())
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

func TestParseIgnoresMigrateDatabaseURL(t *testing.T) {
	env := baseEnv(
		"SCYTALE_MIGRATE_DATABASE_URL=not-a-url",
		"SCYTALE_MIGRATE_DATABASE_URL_FILE=/does/not/exist",
	)
	_, warnings, err := parse(t, env)
	if err != nil {
		t.Fatalf("Parse() error = %v, want migrate URL to be ignored by the server", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none (known setting)", warnings)
	}
}

func parseMigrate(t *testing.T, env []string) (config.MigrateConfig, []string, error) {
	t.Helper()
	return config.ParseMigrate(env, noFiles(t))
}

func TestParseMigrateUsesDatabaseURLAndLogLevelOnly(t *testing.T) {
	cfg, warnings, err := parseMigrate(t, []string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_LOG_LEVEL=debug",
	})
	if err != nil {
		t.Fatalf("ParseMigrate() error = %v", err)
	}
	if cfg.DatabaseURL.Reveal() != baseDB {
		t.Errorf("DatabaseURL = %q, want %q", cfg.DatabaseURL.Reveal(), baseDB)
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %v, want debug", cfg.LogLevel)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

func TestParseMigratePrefersMigrateDatabaseURLAndIgnoresServerSettings(t *testing.T) {
	const migrateDB = "postgres://migrator:secret@localhost:5432/scytale?sslmode=disable" //nolint:gosec // test fixture, not a real credential
	cfg, warnings, err := parseMigrate(t, []string{
		"SCYTALE_MIGRATE_DATABASE_URL=" + migrateDB,
		"SCYTALE_PUBLIC_URL=not-a-url",
		"SCYTALE_AUTO_MIGRATE=maybe",
		"SCYTALE_AUDIT_RETENTION_DAYS=nonsense",
		"SCYTALE_COOKIE_SECURE=maybe",
	})
	if err != nil {
		t.Fatalf("ParseMigrate() error = %v", err)
	}
	if cfg.DatabaseURL.Reveal() != migrateDB {
		t.Errorf("DatabaseURL = %q, want the migrate URL", cfg.DatabaseURL.Reveal())
	}
	if cfg.ServerRole != "" {
		t.Errorf("ServerRole = %q, want empty when SCYTALE_DATABASE_URL is unset", cfg.ServerRole)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
}

func TestParseMigrateLearnsServerRoleFromDatabaseURL(t *testing.T) {
	const (
		migrateDB = "postgres://migrator:secret@localhost:5432/scytale?sslmode=disable" //nolint:gosec // test fixture, not a real credential
		serverDB  = "postgres://app:secret@localhost:5432/scytale?sslmode=disable"      //nolint:gosec // test fixture, not a real credential
	)
	t.Run("separate migrate URL", func(t *testing.T) {
		cfg, warnings, err := parseMigrate(t, []string{
			"SCYTALE_MIGRATE_DATABASE_URL=" + migrateDB,
			"SCYTALE_DATABASE_URL=" + serverDB,
		})
		if err != nil {
			t.Fatalf("ParseMigrate() error = %v", err)
		}
		if cfg.DatabaseURL.Reveal() != migrateDB {
			t.Errorf("DatabaseURL = %q, want the migrate URL", cfg.DatabaseURL.Reveal())
		}
		if cfg.ServerRole != "app" {
			t.Errorf("ServerRole = %q, want app from SCYTALE_DATABASE_URL", cfg.ServerRole)
		}
		if len(warnings) != 0 {
			t.Errorf("warnings = %v, want none", warnings)
		}
	})

	t.Run("fallback URL is also the server role", func(t *testing.T) {
		cfg, _, err := parseMigrate(t, []string{"SCYTALE_DATABASE_URL=" + serverDB})
		if err != nil {
			t.Fatalf("ParseMigrate() error = %v", err)
		}
		if cfg.ServerRole != "app" {
			t.Errorf("ServerRole = %q, want app", cfg.ServerRole)
		}
	})

	t.Run("user query parameter names the server role", func(t *testing.T) {
		for _, serverURL := range []string{
			"postgres://db.example.com:5432/scytale?user=app&sslmode=verify-full",
			"postgresql://db.example.com:5432/scytale?user=app&sslmode=disable",
		} {
			cfg, warnings, err := parseMigrate(t, []string{
				"SCYTALE_MIGRATE_DATABASE_URL=" + migrateDB,
				"SCYTALE_DATABASE_URL=" + serverURL,
			})
			if err != nil {
				t.Fatalf("ParseMigrate(%s) error = %v", serverURL, err)
			}
			if cfg.ServerRole != "app" {
				t.Errorf("ServerRole = %q, want app from the user query parameter", cfg.ServerRole)
			}
			if len(warnings) != 0 {
				t.Errorf("warnings = %v, want none", warnings)
			}
		}
	})

	t.Run("server URL without an explicit user role is rejected", func(t *testing.T) {
		_, _, err := parseMigrate(t, []string{
			"SCYTALE_MIGRATE_DATABASE_URL=" + migrateDB,
			"SCYTALE_DATABASE_URL=postgres://localhost:5432/scytale?sslmode=disable&application_name=" + secret,
		})
		if err == nil {
			t.Fatal("ParseMigrate() error = nil, want an explicit user role error for SCYTALE_DATABASE_URL")
		}
		if !strings.Contains(err.Error(), "SCYTALE_DATABASE_URL") || !strings.Contains(err.Error(), "user role") {
			t.Errorf("error %q does not name SCYTALE_DATABASE_URL needing an explicit user role", err)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "localhost") {
			t.Errorf("error %q leaks a setting value", err)
		}
	})

	t.Run("no connection warning for the unused server URL", func(t *testing.T) {
		cfg, warnings, err := parseMigrate(t, []string{
			"SCYTALE_MIGRATE_DATABASE_URL=" + migrateDB,
			"SCYTALE_DATABASE_URL=postgres://app:secret@db.example.com:5432/scytale?sslmode=disable",
		})
		if err != nil {
			t.Fatalf("ParseMigrate() error = %v", err)
		}
		if cfg.ServerRole != "app" {
			t.Errorf("ServerRole = %q, want app", cfg.ServerRole)
		}
		for _, warning := range warnings {
			if strings.Contains(warning, "SCYTALE_DATABASE_URL") {
				t.Errorf("warnings = %v, want no connection warning for the URL migrate never connects to", warnings)
			}
		}
	})

	t.Run("migrate URL alone performs no ownership transfer", func(t *testing.T) {
		cfg, _, err := parseMigrate(t, []string{"SCYTALE_MIGRATE_DATABASE_URL=" + migrateDB})
		if err != nil {
			t.Fatalf("ParseMigrate() error = %v", err)
		}
		if cfg.ServerRole != "" {
			t.Errorf("ServerRole = %q, want empty when SCYTALE_DATABASE_URL is unset", cfg.ServerRole)
		}
	})

	t.Run("configured but invalid server URL is reported without values", func(t *testing.T) {
		_, _, err := parseMigrate(t, []string{
			"SCYTALE_MIGRATE_DATABASE_URL=" + migrateDB,
			"SCYTALE_DATABASE_URL=postgres://user:" + secret + "@localhost:5432/db?pool_max_conns=nope",
		})
		if err == nil {
			t.Fatal("ParseMigrate() error = nil, want invalid SCYTALE_DATABASE_URL error")
		}
		if !strings.Contains(err.Error(), "SCYTALE_DATABASE_URL") {
			t.Errorf("error %q does not name SCYTALE_DATABASE_URL", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %q leaks a setting value", err)
		}
	})
}

func TestParseMigrateAcceptsFileVariants(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	migratePath := write("migrate", baseDB+"\n")
	cfg, _, err := config.ParseMigrate([]string{
		"SCYTALE_MIGRATE_DATABASE_URL_FILE=" + migratePath,
	}, os.ReadFile)
	if err != nil {
		t.Fatalf("ParseMigrate() with migrate file error = %v", err)
	}
	if cfg.DatabaseURL.Reveal() != baseDB {
		t.Errorf("DatabaseURL = %q, want file value with trailing newline trimmed", cfg.DatabaseURL.Reveal())
	}

	databasePath := write("database", baseDB+"\n")
	cfg, _, err = config.ParseMigrate([]string{
		"SCYTALE_DATABASE_URL_FILE=" + databasePath,
	}, os.ReadFile)
	if err != nil {
		t.Fatalf("ParseMigrate() with database file error = %v", err)
	}
	if cfg.DatabaseURL.Reveal() != baseDB {
		t.Errorf("DatabaseURL = %q, want database file value", cfg.DatabaseURL.Reveal())
	}
}

func TestParseMigrateReportsAllProblemsAtOnceWithoutValues(t *testing.T) {
	_, _, err := parseMigrate(t, []string{
		"SCYTALE_MIGRATE_DATABASE_URL=" + secret,
		"SCYTALE_MIGRATE_DATABASE_URL_FILE=" + secret,
		"SCYTALE_LOG_LEVEL=trace",
	})
	if err == nil {
		t.Fatal("ParseMigrate() error = nil, want configuration error")
	}
	msg := err.Error()
	for _, name := range []string{"SCYTALE_MIGRATE_DATABASE_URL", "SCYTALE_LOG_LEVEL"} {
		if !strings.Contains(msg, name) {
			t.Errorf("error %q does not name %s", msg, name)
		}
	}
	if strings.Contains(msg, secret) {
		t.Errorf("error %q leaks a setting value", msg)
	}
	var cfgErr *config.ConfigError
	if !errors.As(err, &cfgErr) {
		t.Errorf("error type = %T, want *config.ConfigError", err)
	}
	if len(cfgErr.Problems) < 2 {
		t.Errorf("Problems = %d, want every problem reported in one run", len(cfgErr.Problems))
	}
}

func TestParseMigrateRejectsBothDirectAndFileForms(t *testing.T) {
	_, _, err := parseMigrate(t, []string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_MIGRATE_DATABASE_URL=" + baseDB,
		"SCYTALE_MIGRATE_DATABASE_URL_FILE=" + secret,
	})
	if err == nil {
		t.Fatal("ParseMigrate() error = nil, want conflict error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "SCYTALE_MIGRATE_DATABASE_URL") || !strings.Contains(msg, "SCYTALE_MIGRATE_DATABASE_URL_FILE") {
		t.Errorf("error %q does not name both conflicting settings", msg)
	}
	if strings.Contains(msg, secret) || strings.Contains(msg, baseDB) {
		t.Errorf("error %q leaks a setting value", msg)
	}

	_, _, err = parseMigrate(t, []string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_DATABASE_URL_FILE=" + secret,
	})
	if err == nil {
		t.Fatal("ParseMigrate() error = nil, want fallback conflict error")
	}
	if !strings.Contains(err.Error(), "SCYTALE_DATABASE_URL_FILE") {
		t.Errorf("error %q does not name the fallback file setting", err)
	}
}

func TestParseMigrateRequiresADatabaseURL(t *testing.T) {
	_, _, err := parseMigrate(t, nil)
	if err == nil {
		t.Fatal("ParseMigrate() error = nil, want required database URL error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "SCYTALE_MIGRATE_DATABASE_URL") || !strings.Contains(msg, "SCYTALE_DATABASE_URL") {
		t.Errorf("error %q does not name both database URL settings", msg)
	}
}

func TestParseMigrateRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name    string
		env     []string
		setting string
	}{
		{"invalid url", []string{"SCYTALE_MIGRATE_DATABASE_URL=not-a-url"}, "SCYTALE_MIGRATE_DATABASE_URL"},
		{"invalid fallback url", []string{"SCYTALE_DATABASE_URL=not-a-url"}, "SCYTALE_DATABASE_URL"},
		{"empty migrate url", []string{"SCYTALE_MIGRATE_DATABASE_URL="}, "SCYTALE_MIGRATE_DATABASE_URL"},
		{"invalid log level", []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_LOG_LEVEL=trace"}, "SCYTALE_LOG_LEVEL"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseMigrate(t, tc.env)
			if err == nil {
				t.Fatal("ParseMigrate() error = nil, want error")
			}
			if !strings.Contains(err.Error(), tc.setting) {
				t.Errorf("error %q does not name %s", err, tc.setting)
			}
			if strings.Contains(err.Error(), "not-a-url") {
				t.Errorf("error %q leaks value", err)
			}
		})
	}
}

func TestParseMigrateUnreadableFileNamesSettingOnly(t *testing.T) {
	_, _, err := config.ParseMigrate([]string{
		"SCYTALE_MIGRATE_DATABASE_URL_FILE=/nonexistent/" + secret,
	}, func(string) ([]byte, error) {
		return nil, os.ErrPermission
	})
	if err == nil {
		t.Fatal("ParseMigrate() error = nil, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error %q leaks path", err)
	}
	if !strings.Contains(err.Error(), "SCYTALE_MIGRATE_DATABASE_URL_FILE") {
		t.Errorf("error %q does not name the setting", err)
	}
}

func TestParseMigrateUnknownScytaleSettingWarns(t *testing.T) {
	_, warnings, err := parseMigrate(t, []string{
		"SCYTALE_MIGRATE_DATABASE_URL=" + baseDB,
		"SCYTALE_TYPO=whatever",
		"OTHER_VAR=ignored",
	})
	if err != nil {
		t.Fatalf("ParseMigrate() error = %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "SCYTALE_TYPO") {
		t.Errorf("warnings = %v, want one warning naming SCYTALE_TYPO", warnings)
	}
	if strings.Contains(warnings[0], "whatever") {
		t.Errorf("warning %q leaks value", warnings[0])
	}
}

func TestParseMigrateDatabaseConnectionWarning(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		warning bool
	}{
		{"local no sslmode", "postgres://u:p@localhost:5432/db", false},
		{"loopback IP", "postgres://u:p@127.0.0.1:5432/db?sslmode=disable", false},
		{"remote disable", "postgres://u:p@db.example.com:5432/db?sslmode=disable", true},
		{"remote verify-full", "postgres://u:p@db.example.com:5432/db?sslmode=verify-full", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, warnings, err := parseMigrate(t, []string{
				"SCYTALE_MIGRATE_DATABASE_URL=" + tc.url,
			})
			if err != nil {
				t.Fatalf("ParseMigrate() error = %v", err)
			}
			got := false
			for _, warning := range warnings {
				if strings.Contains(warning, "SCYTALE_MIGRATE_DATABASE_URL") && strings.Contains(warning, "verify-full") {
					got = true
				}
				if strings.Contains(warning, tc.url) {
					t.Errorf("warning %q leaks the database URL", warning)
				}
			}
			if got != tc.warning {
				t.Errorf("warning = %v, want %v (warnings: %v)", got, tc.warning, warnings)
			}
		})
	}
}

func TestParseAcceptsPoolOnlyOptions(t *testing.T) {
	cfg, warnings, err := parse(t, []string{
		"SCYTALE_DATABASE_URL=postgres://scytale:postgres@localhost:5432/scytale?sslmode=disable&pool_max_conns=5",
		"SCYTALE_ROOT_KEY=" + testRootKeyHex,
		"SCYTALE_PUBLIC_URL=" + basePublic,
	})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	if cfg.DatabaseURL.IsEmpty() {
		t.Fatal("DatabaseURL is empty")
	}
}

func TestParseUnreadableFileNamesSettingOnly(t *testing.T) {
	env := baseEnv("SCYTALE_DATABASE_URL_FILE=/nonexistent/" + secret)
	_, _, err := config.ParseServer(env, func(string) ([]byte, error) {
		return nil, os.ErrPermission
	})
	if err == nil {
		t.Fatal("Parse() error = nil, want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error %q leaks path", err)
	}
	if !strings.Contains(err.Error(), "SCYTALE_DATABASE_URL_FILE") {
		t.Errorf("error %q does not name the setting", err)
	}
}

func TestParseUnknownScytaleSettingWarns(t *testing.T) {
	cfg, warnings, err := parse(t, baseEnv("SCYTALE_TYPO=whatever", "OTHER_VAR=ignored"))
	_ = cfg
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "SCYTALE_TYPO") {
		t.Errorf("warnings = %v, want one warning naming SCYTALE_TYPO", warnings)
	}
	if strings.Contains(warnings[0], "whatever") {
		t.Errorf("warning %q leaks value", warnings[0])
	}
}

func TestParseDatabaseConnectionWarning(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		warning bool
	}{
		{"local no sslmode", "postgres://u:p@localhost:5432/db", false},
		{"loopback IP", "postgres://u:p@127.0.0.1:5432/db?sslmode=disable", false},
		{"remote no sslmode", "postgres://u:p@db.example.com:5432/db", true},
		{"remote disable", "postgres://u:p@db.example.com:5432/db?sslmode=disable", true},
		{"remote require", "postgres://u:p@db.example.com:5432/db?sslmode=require", true},
		{"remote verify-ca", "postgres://u:p@db.example.com:5432/db?sslmode=verify-ca", true},
		{"remote verify-full", "postgres://u:p@db.example.com:5432/db?sslmode=verify-full", false},
		{"ipv6 loopback", "postgres://u:p@[::1]:5432/db", false},
		{"host query overrides to remote", "postgres://u:p@localhost:5432/db?host=192.0.2.1&sslmode=disable", true},
		{"host query remote verify-full", "postgres://u:p@localhost:5432/db?host=192.0.2.1&sslmode=verify-full", false},
		{"multi-host remote verify-full", "postgres://u:p@db1.example.com,db2.example.com:5432/db?sslmode=verify-full", false},
		{"fallback remote weaker", "postgres://u:p@db1.example.com,db2.example.com:5432/db?sslmode=require", true},
		{"mixed local and remote", "postgres://u:p@localhost,db2.example.com:5432/db?sslmode=disable", true},
		{"remote verify-ca", "postgres://u:p@db.example.com:5432/db?sslmode=verify-ca", true},
		{"unix socket local", "postgres:///db?host=/var/run/postgresql", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, warnings, err := parse(t, []string{
				"SCYTALE_DATABASE_URL=" + tc.url,
				"SCYTALE_ROOT_KEY=" + testRootKeyHex,
				"SCYTALE_PUBLIC_URL=" + basePublic,
			})
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			got := false
			for _, w := range warnings {
				if strings.Contains(w, "SCYTALE_DATABASE_URL") && strings.Contains(w, "verify-full") {
					got = true
				}
			}
			if got != tc.warning {
				t.Errorf("warning = %v, want %v (warnings: %v)", got, tc.warning, warnings)
			}
		})
	}
}

func TestParsePublicURLRules(t *testing.T) {
	tests := []struct {
		name         string
		publicURL    string
		cookieSecure string
		wantErr      bool
	}{
		{"https non-loopback", "https://scytale.example.com", "", false},
		{"http non-loopback secure", "http://scytale.example.com", "", true},
		{"http non-loopback insecure", "http://scytale.example.com", "false", false},
		{"http localhost", "http://localhost:8080", "", false},
		{"http loopback IP", "http://127.0.0.1:8080", "", false},
		{"http ipv6 loopback", "http://[::1]:8080", "", false},
		{"http 127.0.0.2", "http://127.0.0.2:8080", "", false},
		{"ftp scheme", "ftp://scytale.example.com", "", true},
		{"relative", "/relative", "", true},
		{"with query", "https://scytale.example.com?x=1", "", true},
		{"with empty query", "https://scytale.example.com?", "", true},
		{"with userinfo", "https://user:pass@scytale.example.com", "", true},
		{"https empty hostname", "https://:443", "", true},
		{"with IPv6 zone", "https://[fe80::1%25eth0]", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				"SCYTALE_DATABASE_URL=" + baseDB,
				"SCYTALE_ROOT_KEY=" + testRootKeyHex,
				"SCYTALE_PUBLIC_URL=" + tc.publicURL,
			}
			if tc.cookieSecure != "" {
				env = append(env, "SCYTALE_COOKIE_SECURE="+tc.cookieSecure)
			}
			_, warnings, err := parse(t, env)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Parse() error = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "SCYTALE_PUBLIC_URL") {
				t.Errorf("error %q does not name SCYTALE_PUBLIC_URL", err)
			}
			if err != nil && strings.Contains(err.Error(), tc.publicURL) {
				t.Errorf("error %q leaks value", err)
			}
			if tc.cookieSecure == "false" {
				found := false
				for _, w := range warnings {
					if strings.Contains(w, "SCYTALE_COOKIE_SECURE") {
						found = true
					}
				}
				if !found {
					t.Errorf("warnings = %v, want COOKIE_SECURE=false warning", warnings)
				}
			}
		})
	}
}

func TestParseCookieSecureWarning(t *testing.T) {
	cfg, warnings, err := parse(t, baseEnv("SCYTALE_COOKIE_SECURE=false"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.CookieSecure {
		t.Error("CookieSecure = true, want false")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "SCYTALE_COOKIE_SECURE") {
		t.Errorf("warnings = %v, want cookie warning", warnings)
	}
}

func TestParseValidValues(t *testing.T) {
	cfg, warnings, err := parse(t, baseEnv(
		"SCYTALE_COOKIE_SECURE=false",
		"SCYTALE_TRUSTED_PROXIES=10.0.0.0/8, 192.168.1.0/24,::1/128",
		"SCYTALE_TRUSTED_ORIGINS=https://app.example.com, http://localhost:5173/",
		"SCYTALE_AUTO_MIGRATE=false",
		"SCYTALE_AUDIT_RETENTION_DAYS=0",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:9090",
		"SCYTALE_LOG_LEVEL=debug",
		"SCYTALE_WEB_SESSION_IDLE_TTL=24h",
		"SCYTALE_WEB_SESSION_MAX_TTL=48h",
		"SCYTALE_BOOTSTRAP_TOKEN=token",
	))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(cfg.TrustedProxies) != 3 {
		t.Errorf("TrustedProxies = %v, want 3 prefixes", cfg.TrustedProxies)
	}
	if got, want := strings.Join(cfg.TrustedOrigins, ","), "https://app.example.com,http://localhost:5173"; got != want {
		t.Errorf("TrustedOrigins = %q, want %q", got, want)
	}
	if cfg.AutoMigrate {
		t.Error("AutoMigrate = true, want false")
	}
	if cfg.AuditRetentionDays != 0 {
		t.Errorf("AuditRetentionDays = %d, want 0", cfg.AuditRetentionDays)
	}
	if cfg.ListenAddr != "127.0.0.1:9090" || cfg.LogLevel != slog.LevelDebug {
		t.Errorf("ListenAddr/LogLevel = %q/%v", cfg.ListenAddr, cfg.LogLevel)
	}
	if cfg.WebSessionIdleTTL != 24*time.Hour || cfg.WebSessionMaxTTL != 48*time.Hour {
		t.Errorf("TTLs = %v/%v", cfg.WebSessionIdleTTL, cfg.WebSessionMaxTTL)
	}
	if cfg.BootstrapToken.Reveal() != "token" {
		t.Errorf("BootstrapToken = %q", cfg.BootstrapToken.Reveal())
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "SCYTALE_COOKIE_SECURE") {
		t.Errorf("warnings = %v, want only cookie warning", warnings)
	}
}

func TestParseNormalizesPublicURLAndTrustedOrigins(t *testing.T) {
	cfg, warnings, err := parse(t, baseEnv(
		"SCYTALE_PUBLIC_URL=HTTPS://Scytale.Example.Com:443",
		"SCYTALE_TRUSTED_ORIGINS=HTTPS://App.Example.Com:443, HTTP://Localhost:80, http://LOCALHOST:5173, http://[::1]:80, https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:443",
	))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings = %v, want none", warnings)
	}
	if got, want := cfg.PublicURL.String(), "https://scytale.example.com"; got != want {
		t.Errorf("PublicURL = %q, want %q", got, want)
	}
	wantOrigins := "https://app.example.com,http://localhost,http://localhost:5173,http://[::1],https://[2001:db8::1]"
	if got := strings.Join(cfg.TrustedOrigins, ","); got != wantOrigins {
		t.Errorf("TrustedOrigins = %q, want %q", got, wantOrigins)
	}

	cfg, _, err = parse(t, baseEnv("SCYTALE_PUBLIC_URL=https://Scytale.Example.Com:8443"))
	if err != nil {
		t.Fatalf("Parse() with non-default port error = %v", err)
	}
	if got, want := cfg.PublicURL.String(), "https://scytale.example.com:8443"; got != want {
		t.Errorf("PublicURL with non-default port = %q, want %q", got, want)
	}

	cfg, _, err = parse(t, baseEnv("SCYTALE_PUBLIC_URL=HTTPS://[2001:0DB8:0000:0000:0000:0000:0000:0001]:443"))
	if err != nil {
		t.Fatalf("Parse() with uncompressed IPv6 PublicURL error = %v", err)
	}
	if got, want := cfg.PublicURL.String(), "https://[2001:db8::1]"; got != want {
		t.Errorf("IPv6 PublicURL = %q, want %q", got, want)
	}
}

func TestParseRejectsInvalidTrustedOrigins(t *testing.T) {
	for _, origin := range []string{
		"https://example.com/path",
		"https://example.com:bad",
		"ftp://example.com",
		"https://user@example.com",
		"https://example.com?x=1",
		"https://example.com?",
		"https://example.com#fragment",
		"https://[fe80::1%25eth0]",
	} {
		t.Run(origin, func(t *testing.T) {
			_, _, err := parse(t, baseEnv("SCYTALE_TRUSTED_ORIGINS="+origin))
			if err == nil {
				t.Fatal("Parse() error = nil, want invalid origin error")
			}
			if !strings.Contains(err.Error(), "SCYTALE_TRUSTED_ORIGINS") {
				t.Errorf("error %q does not name SCYTALE_TRUSTED_ORIGINS", err)
			}
			if strings.Contains(err.Error(), origin) {
				t.Errorf("error %q leaks the invalid origin value", err)
			}
		})
	}
}

func TestCanonicalOriginIsAcceptedByCrossOriginProtection(t *testing.T) {
	origins := map[string]string{
		"HTTPS://Scytale.Example.Com:443":                       "https://scytale.example.com",
		"http://LOCALHOST:80":                                   "http://localhost",
		"https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:443": "https://[2001:db8::1]",
		"http://[::1]:80":                                       "http://[::1]",
	}
	for raw, want := range origins {
		t.Run(raw, func(t *testing.T) {
			origin, err := config.CanonicalOrigin(raw)
			if err != nil {
				t.Fatalf("CanonicalOrigin(%q) error = %v", raw, err)
			}
			if origin != want {
				t.Errorf("CanonicalOrigin(%q) = %q, want %q", raw, origin, want)
			}
			protection := http.NewCrossOriginProtection()
			if err := protection.AddTrustedOrigin(origin); err != nil {
				t.Errorf("AddTrustedOrigin(%q) error = %v", origin, err)
			}
		})
	}

	for _, raw := range []string{
		"https://[fe80::1%25eth0]",
		"https://example.com?",
		"https://example.com?x=1",
		"https://example.com/path",
		"https://user@example.com",
	} {
		if origin, err := config.CanonicalOrigin(raw); err == nil {
			t.Errorf("CanonicalOrigin(%q) = %q, want an invalid origin error", raw, origin)
		}
	}
}

func TestParseWebSessionTTLBounds(t *testing.T) {
	cfg, _, err := parse(t, baseEnv(
		"SCYTALE_WEB_SESSION_IDLE_TTL=10m",
		"SCYTALE_WEB_SESSION_MAX_TTL=1s",
	))
	if err != nil {
		t.Fatalf("Parse() with minimum valid TTLs error = %v", err)
	}
	if cfg.WebSessionIdleTTL != 10*time.Minute || cfg.WebSessionMaxTTL != time.Second {
		t.Errorf("TTLs = %v/%v, want 10m/1s", cfg.WebSessionIdleTTL, cfg.WebSessionMaxTTL)
	}

	for _, tc := range []struct {
		name string
		env  string
	}{
		{"idle below minimum", "SCYTALE_WEB_SESSION_IDLE_TTL=9m59s"},
		{"idle at five minutes", "SCYTALE_WEB_SESSION_IDLE_TTL=5m"},
		{"idle not a duration", "SCYTALE_WEB_SESSION_IDLE_TTL=soon"},
		{"idle negative", "SCYTALE_WEB_SESSION_IDLE_TTL=-10m"},
		{"max sub-second", "SCYTALE_WEB_SESSION_MAX_TTL=999ms"},
		{"max zero", "SCYTALE_WEB_SESSION_MAX_TTL=0s"},
		{"max negative", "SCYTALE_WEB_SESSION_MAX_TTL=-1s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parse(t, baseEnv(tc.env))
			if err == nil {
				t.Fatal("Parse() error = nil, want TTL bound error")
			}
			setting := strings.SplitN(tc.env, "=", 2)[0]
			if !strings.Contains(err.Error(), setting) {
				t.Errorf("error %q does not name %s", err, setting)
			}
			value := strings.SplitN(tc.env, "=", 2)[1]
			if strings.Contains(err.Error(), value) {
				t.Errorf("error %q leaks the invalid TTL value %q", err, value)
			}
		})
	}

	_, _, err = parse(t, baseEnv(
		"SCYTALE_WEB_SESSION_IDLE_TTL=5m1s",
		"SCYTALE_WEB_SESSION_MAX_TTL=100ms",
	))
	if err == nil {
		t.Fatal("Parse() with two invalid TTLs error = nil, want both reported")
	}
	msg := err.Error()
	for _, setting := range []string{"SCYTALE_WEB_SESSION_IDLE_TTL", "SCYTALE_WEB_SESSION_MAX_TTL"} {
		if !strings.Contains(msg, setting) {
			t.Errorf("error %q does not name %s", msg, setting)
		}
	}
	for _, value := range []string{"5m1s", "100ms"} {
		if strings.Contains(msg, value) {
			t.Errorf("error %q leaks invalid value %q", msg, value)
		}
	}
}

func TestParseRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name string
		env  string
	}{
		{"database scheme", "SCYTALE_DATABASE_URL=https://example.com/db"},
		{"database empty", "SCYTALE_DATABASE_URL="},
		{"database sslmode", "SCYTALE_DATABASE_URL=postgres://u:p@localhost:5432/db?sslmode=bogus"},
		{"database port", "SCYTALE_DATABASE_URL=postgres://u:p@localhost:99999/db"},
		{"database connect timeout", "SCYTALE_DATABASE_URL=postgres://u:p@localhost:5432/db?connect_timeout=x"},
		{"database pool option", "SCYTALE_DATABASE_URL=postgres://u:p@localhost:5432/db?pool_max_conns=nope"},
		{"proxies", "SCYTALE_TRUSTED_PROXIES=not-a-cidr"},
		{"proxies empty entry", "SCYTALE_TRUSTED_PROXIES=10.0.0.0/8,"},
		{"origins", "SCYTALE_TRUSTED_ORIGINS=https://example.com/path"},
		{"cookie", "SCYTALE_COOKIE_SECURE=maybe"},
		{"auto migrate", "SCYTALE_AUTO_MIGRATE=maybe"},
		{"retention negative", "SCYTALE_AUDIT_RETENTION_DAYS=-1"},
		{"retention too small", "SCYTALE_AUDIT_RETENTION_DAYS=29"},
		{"retention not number", "SCYTALE_AUDIT_RETENTION_DAYS=abc"},
		{"listen addr", "SCYTALE_LISTEN_ADDR=not-an-address"},
		{"listen port", "SCYTALE_LISTEN_ADDR=:99999"},
		{"log level", "SCYTALE_LOG_LEVEL=trace"},
		{"idle ttl", "SCYTALE_WEB_SESSION_IDLE_TTL=0s"},
		{"max ttl", "SCYTALE_WEB_SESSION_MAX_TTL=nonsense"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := baseEnv(tc.env)
			if strings.HasPrefix(tc.env, "SCYTALE_DATABASE_URL=") {
				env = []string{tc.env, "SCYTALE_ROOT_KEY=" + testRootKeyHex, "SCYTALE_PUBLIC_URL=" + basePublic}
			}
			_, _, err := parse(t, env)
			if err == nil {
				t.Fatal("Parse() error = nil, want error")
			}
			setting := strings.SplitN(tc.env, "=", 2)[0]
			if !strings.Contains(err.Error(), setting) {
				t.Errorf("error %q does not name %s", err, setting)
			}
		})
	}
}

func TestParseRetentionBoundary(t *testing.T) {
	cfg, _, err := parse(t, baseEnv("SCYTALE_AUDIT_RETENTION_DAYS=30"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if cfg.AuditRetentionDays != 30 {
		t.Errorf("AuditRetentionDays = %d, want 30", cfg.AuditRetentionDays)
	}
}

func TestConfigFormattingNeverPrintsSecrets(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	database := (&url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword("scytale", markers.Password),
		Host:     "localhost:5432",
		Path:     "/scytale",
		RawQuery: "sslmode=disable",
	}).String()
	cfg, _, err := parse(t, []string{
		"SCYTALE_DATABASE_URL=" + database,
		"SCYTALE_PUBLIC_URL=" + basePublic,
		"SCYTALE_BOOTSTRAP_TOKEN=" + markers.Token,
		"SCYTALE_ROOT_KEY=" + hex.EncodeToString(markers.RootKey),
	})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	for name, formatted := range map[string]string{
		"%v":  fmt.Sprintf("%v", cfg),
		"%+v": fmt.Sprintf("%+v", cfg),
		"%#v": fmt.Sprintf("%#v", cfg),
	} {
		checker.Check(t, "formatted Config with "+name, formatted)
		if !strings.Contains(formatted, redact.Redacted) {
			t.Errorf("formatting Config with %s = %q, want %s", name, formatted, redact.Redacted)
		}
	}
}

func TestBootstrapTokenRequiredFollowsPublicURL(t *testing.T) {
	tests := []struct {
		name          string
		publicURL     string
		cookie        string
		wantBootstrap bool
	}{
		{"https non-loopback", "https://scytale.example.com", "", true},
		{"http non-loopback insecure", "http://scytale.example.com", "false", true},
		{"http localhost", "http://localhost:8080", "", false},
		{"http loopback IP", "http://127.0.0.1:8080", "", false},
		{"http ipv6 loopback", "http://[::1]:8080", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := []string{
				"SCYTALE_DATABASE_URL=" + baseDB,
				"SCYTALE_ROOT_KEY=" + testRootKeyHex,
				"SCYTALE_PUBLIC_URL=" + tc.publicURL,
			}
			if tc.cookie != "" {
				env = append(env, "SCYTALE_COOKIE_SECURE="+tc.cookie)
			}
			cfg, _, err := parse(t, env)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got := cfg.BootstrapTokenRequired(); got != tc.wantBootstrap {
				t.Errorf("BootstrapTokenRequired() = %v, want %v", got, tc.wantBootstrap)
			}
		})
	}
}

func TestParseAllowsMissingBootstrapTokenOnNonLoopback(t *testing.T) {
	cfg, _, err := parse(t, []string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_ROOT_KEY=" + testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
	})
	if err != nil {
		t.Fatalf("Parse() error = %v, missing bootstrap token must not stop startup", err)
	}
	if !cfg.BootstrapTokenRequired() {
		t.Error("BootstrapTokenRequired() = false, want true for a non-loopback public URL")
	}
	if !cfg.BootstrapToken.IsEmpty() {
		t.Error("BootstrapToken is not empty when SCYTALE_BOOTSTRAP_TOKEN is unset")
	}
}

func TestTestDatabaseURLReadsEnvironment(t *testing.T) {
	t.Setenv("SCYTALE_TEST_DATABASE_URL", "postgres://example/test")
	if got := config.TestDatabaseURL(); got != "postgres://example/test" {
		t.Errorf("TestDatabaseURL() = %q", got)
	}
}

func TestParseRootKeyFormats(t *testing.T) {
	raw := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	hexLower := hex.EncodeToString(raw)
	hexUpper := strings.ToUpper(hexLower)
	base64Padded := base64.StdEncoding.EncodeToString(raw)
	base64Raw := base64.RawStdEncoding.EncodeToString(raw)

	dir := t.TempDir()
	writeFile := func(name string, content []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rawKeyEndingNewline := append(bytes.Repeat([]byte{0x5a}, 31), '\n')
	baseEnvWithoutRootKey := func(extra ...string) []string {
		env := []string{
			"SCYTALE_DATABASE_URL=" + baseDB,
			"SCYTALE_PUBLIC_URL=" + basePublic,
		}
		return append(env, extra...)
	}

	tests := []struct {
		name string
		env  []string
		want []byte
	}{
		{"direct hex lower", baseEnvWithoutRootKey("SCYTALE_ROOT_KEY=" + hexLower), raw},
		{"direct hex upper", baseEnvWithoutRootKey("SCYTALE_ROOT_KEY=" + hexUpper), raw},
		{"direct base64 padded", baseEnvWithoutRootKey("SCYTALE_ROOT_KEY=" + base64Padded), raw},
		{"direct base64 unpadded", baseEnvWithoutRootKey("SCYTALE_ROOT_KEY=" + base64Raw), raw},
		{"file raw 32 bytes", baseEnvWithoutRootKey("SCYTALE_ROOT_KEY_FILE=" + writeFile("raw", raw)), raw},
		{"file raw 32 bytes ending newline", baseEnvWithoutRootKey("SCYTALE_ROOT_KEY_FILE=" + writeFile("raw-newline", rawKeyEndingNewline)), rawKeyEndingNewline},
		{"file hex text", baseEnvWithoutRootKey("SCYTALE_ROOT_KEY_FILE=" + writeFile("hex", []byte(hexLower+"\n"))), raw},
		{"file base64 text", baseEnvWithoutRootKey("SCYTALE_ROOT_KEY_FILE=" + writeFile("base64", []byte(base64Padded+"\n"))), raw},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, warnings, err := config.ParseServer(tc.env, os.ReadFile)
			if err != nil {
				t.Fatalf("ParseServer() error = %v", err)
			}
			if len(warnings) != 0 {
				t.Errorf("warnings = %v, want none", warnings)
			}
			if !bytes.Equal([]byte(cfg.RootKey.Reveal()), tc.want) {
				t.Errorf("RootKey = %x, want %x", []byte(cfg.RootKey.Reveal()), tc.want)
			}
		})
	}
}

func TestParseRootKeyErrorsNeverPrintKeyMaterial(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	dir := t.TempDir()
	malformedFile := filepath.Join(dir, "malformed")
	if err := os.WriteFile(malformedFile, []byte("not-a-root-key-"+hex.EncodeToString(markers.RootKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	shortFile := filepath.Join(dir, "short")
	if err := os.WriteFile(shortFile, markers.RootKey[:31], 0o600); err != nil {
		t.Fatal(err)
	}
	wrongLengthHex := hex.EncodeToString(markers.RootKey)[:62]
	wrongLengthBase64 := base64.StdEncoding.EncodeToString(markers.RootKey[:31])
	malformed := "zzzz-" + hex.EncodeToString(markers.RootKey)

	tests := []struct {
		name    string
		env     []string
		wantSet string
		wantMsg string
	}{
		{
			name:    "missing",
			env:     []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_PUBLIC_URL=" + basePublic},
			wantSet: "SCYTALE_ROOT_KEY",
			wantMsg: "SCYTALE_ROOT_KEY is required",
		},
		{
			name: "both forms",
			env: []string{
				"SCYTALE_DATABASE_URL=" + baseDB,
				"SCYTALE_PUBLIC_URL=" + basePublic,
				"SCYTALE_ROOT_KEY=" + hex.EncodeToString(markers.RootKey),
				"SCYTALE_ROOT_KEY_FILE=" + malformedFile,
			},
			wantSet: "SCYTALE_ROOT_KEY",
			wantMsg: "not both",
		},
		{
			name:    "empty direct",
			env:     []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_PUBLIC_URL=" + basePublic, "SCYTALE_ROOT_KEY="},
			wantSet: "SCYTALE_ROOT_KEY",
			wantMsg: "required",
		},
		{
			name:    "wrong length hex",
			env:     []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_PUBLIC_URL=" + basePublic, "SCYTALE_ROOT_KEY=" + wrongLengthHex},
			wantSet: "SCYTALE_ROOT_KEY",
			wantMsg: "32 bytes",
		},
		{
			name:    "wrong length base64",
			env:     []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_PUBLIC_URL=" + basePublic, "SCYTALE_ROOT_KEY=" + wrongLengthBase64},
			wantSet: "SCYTALE_ROOT_KEY",
			wantMsg: "32 bytes",
		},
		{
			name:    "malformed direct",
			env:     []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_PUBLIC_URL=" + basePublic, "SCYTALE_ROOT_KEY=" + malformed},
			wantSet: "SCYTALE_ROOT_KEY",
			wantMsg: "32 bytes",
		},
		{
			name:    "unreadable file",
			env:     []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_PUBLIC_URL=" + basePublic, "SCYTALE_ROOT_KEY_FILE=" + filepath.Join(dir, "missing-"+hex.EncodeToString(markers.RootKey))},
			wantSet: "SCYTALE_ROOT_KEY_FILE",
			wantMsg: "cannot read",
		},
		{
			name:    "malformed file",
			env:     []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_PUBLIC_URL=" + basePublic, "SCYTALE_ROOT_KEY_FILE=" + malformedFile},
			wantSet: "SCYTALE_ROOT_KEY_FILE",
			wantMsg: "must hold 32 raw bytes",
		},
		{
			name:    "short raw file",
			env:     []string{"SCYTALE_DATABASE_URL=" + baseDB, "SCYTALE_PUBLIC_URL=" + basePublic, "SCYTALE_ROOT_KEY_FILE=" + shortFile},
			wantSet: "SCYTALE_ROOT_KEY_FILE",
			wantMsg: "must hold 32 raw bytes",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := config.ParseServer(tc.env, os.ReadFile)
			if err == nil {
				t.Fatal("ParseServer() error = nil, want Root Key error")
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantSet) || !strings.Contains(msg, tc.wantMsg) {
				t.Errorf("error %q does not contain %q and %q", msg, tc.wantSet, tc.wantMsg)
			}
			checker.Check(t, "Root Key configuration error", msg)
		})
	}
}

func TestParseReportsRootKeyAndOtherProblemsTogether(t *testing.T) {
	_, _, err := config.ParseServer([]string{
		"SCYTALE_DATABASE_URL=not-a-url",
		"SCYTALE_PUBLIC_URL=not a url",
		"SCYTALE_ROOT_KEY=too-short",
	}, os.ReadFile)
	if err == nil {
		t.Fatal("ParseServer() error = nil, want multiple problems")
	}
	msg := err.Error()
	for _, setting := range []string{"SCYTALE_DATABASE_URL", "SCYTALE_PUBLIC_URL", "SCYTALE_ROOT_KEY"} {
		if !strings.Contains(msg, setting) {
			t.Errorf("error %q does not name %s", msg, setting)
		}
	}
}

func TestParseBootstrapUsesOnlyDatabaseLogLevelAndPasswordSettings(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	password := "  " + markers.Password + "  "
	cfg, warnings, err := config.ParseBootstrap([]string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_LOG_LEVEL=debug",
		"SCYTALE_BOOTSTRAP_PASSWORD=" + password,
		"SCYTALE_PUBLIC_URL=not-a-url",
		"SCYTALE_ROOT_KEY=not-a-key",
		"SCYTALE_AUTO_MIGRATE=maybe",
		"SCYTALE_AUDIT_RETENTION_DAYS=nonsense",
		"SCYTALE_COOKIE_SECURE=maybe",
	}, noFiles(t))
	if err != nil {
		t.Fatalf("ParseBootstrap() error = %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("ParseBootstrap() warnings = %v, want none", warnings)
	}
	if cfg.DatabaseURL.Reveal() != baseDB {
		t.Errorf("DatabaseURL = %q, want base URL", cfg.DatabaseURL.Reveal())
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %v, want debug", cfg.LogLevel)
	}
	if cfg.PasswordSetting != "SCYTALE_BOOTSTRAP_PASSWORD" {
		t.Errorf("PasswordSetting = %q, want SCYTALE_BOOTSTRAP_PASSWORD", cfg.PasswordSetting)
	}
	if cfg.Password.Reveal() != password {
		t.Errorf("Password = %q, want the exact environment value", cfg.Password.Reveal())
	}
	checker.Check(t, "formatted BootstrapConfig", fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg))
}

func TestParseBootstrapDefaultsAndRequiresADatabaseURL(t *testing.T) {
	cfg, warnings, err := config.ParseBootstrap([]string{"SCYTALE_DATABASE_URL=" + baseDB}, noFiles(t))
	if err != nil {
		t.Fatalf("ParseBootstrap() error = %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("ParseBootstrap() warnings = %v, want none", warnings)
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v, want info", cfg.LogLevel)
	}
	if cfg.PasswordSetting != "" || !cfg.Password.IsEmpty() {
		t.Errorf("PasswordSetting = %q for an environment without a password, want empty", cfg.PasswordSetting)
	}

	_, _, err = config.ParseBootstrap([]string{"SCYTALE_PUBLIC_URL=" + basePublic}, noFiles(t))
	if err == nil {
		t.Fatal("ParseBootstrap() error = nil, want missing SCYTALE_DATABASE_URL problem")
	}
	if !strings.Contains(err.Error(), "SCYTALE_DATABASE_URL") {
		t.Errorf("error %q does not name SCYTALE_DATABASE_URL", err)
	}
}

func TestParseBootstrapAcceptsDatabaseAndPasswordFileVariants(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	databaseFile := write("database-url", baseDB+"\n")

	cases := []struct {
		name     string
		password string
		want     string
	}{
		{name: "file with newline", password: "bootstrap password\n", want: "bootstrap password"},
		{name: "file with CRLF", password: "bootstrap password\r\n", want: "bootstrap password"},
		{name: "file keeps spaces", password: "  padded password  \n", want: "  padded password  "},
		{name: "file keeps extra newlines", password: "bootstrap password\n\n", want: "bootstrap password\n"},
		{name: "file without newline", password: "bootstrap password", want: "bootstrap password"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			passwordFile := write("password", tc.password)
			cfg, _, err := config.ParseBootstrap([]string{
				"SCYTALE_DATABASE_URL_FILE=" + databaseFile,
				"SCYTALE_BOOTSTRAP_PASSWORD_FILE=" + passwordFile,
			}, os.ReadFile)
			if err != nil {
				t.Fatalf("ParseBootstrap() error = %v", err)
			}
			if cfg.DatabaseURL.Reveal() != baseDB {
				t.Errorf("DatabaseURL = %q, want the file value", cfg.DatabaseURL.Reveal())
			}
			if cfg.PasswordSetting != "SCYTALE_BOOTSTRAP_PASSWORD_FILE" {
				t.Errorf("PasswordSetting = %q, want SCYTALE_BOOTSTRAP_PASSWORD_FILE", cfg.PasswordSetting)
			}
			if cfg.Password.Reveal() != tc.want {
				t.Errorf("Password = %q, want %q", cfg.Password.Reveal(), tc.want)
			}
		})
	}
}

func TestParseBootstrapRejectsBothPasswordFormsAndUnreadableFiles(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	missingPath := "/does/not/exist/" + markers.Token
	_, _, err := config.ParseBootstrap([]string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_BOOTSTRAP_PASSWORD=" + markers.Password,
		"SCYTALE_BOOTSTRAP_PASSWORD_FILE=" + missingPath,
	}, func(string) ([]byte, error) { return nil, os.ErrNotExist })
	if err == nil {
		t.Fatal("ParseBootstrap() error = nil, want both-forms problem")
	}
	for _, setting := range []string{"SCYTALE_BOOTSTRAP_PASSWORD", "SCYTALE_BOOTSTRAP_PASSWORD_FILE"} {
		if !strings.Contains(err.Error(), setting) {
			t.Errorf("error %q does not name %s", err, setting)
		}
	}
	checker.Check(t, "both password forms error", err.Error())

	unreadablePath := "/does/not/exist/" + markers.Key
	_, _, err = config.ParseBootstrap([]string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_BOOTSTRAP_PASSWORD_FILE=" + unreadablePath,
	}, func(string) ([]byte, error) { return nil, os.ErrNotExist })
	if err == nil {
		t.Fatal("ParseBootstrap() error = nil, want unreadable password file problem")
	}
	if !strings.Contains(err.Error(), "SCYTALE_BOOTSTRAP_PASSWORD_FILE") {
		t.Errorf("error %q does not name SCYTALE_BOOTSTRAP_PASSWORD_FILE", err)
	}
	checker.Check(t, "unreadable password file error", err.Error())
}

func TestParseBootstrapCapsPasswordFileRead(t *testing.T) {
	dirname := t.TempDir()
	path := filepath.Join(dirname, "password")
	content := []byte(strings.Repeat("a", 1<<20))
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.ParseBootstrap([]string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_BOOTSTRAP_PASSWORD_FILE=" + path,
	}, os.ReadFile)
	if err != nil {
		t.Fatalf("ParseBootstrap() error = %v", err)
	}
	got := len(cfg.Password.Reveal())
	if got <= 512 || got > 4097 {
		t.Errorf("password length from an oversized file = %d bytes, want it capped just above 512", got)
	}
}

func TestParseBootstrapReportsAllProblemsAtOnceWithoutValues(t *testing.T) {
	_, _, err := config.ParseBootstrap([]string{
		"SCYTALE_DATABASE_URL=postgres://user:" + secret + "@localhost:5432/db?pool_max_conns=nope",
		"SCYTALE_LOG_LEVEL=trace",
	}, noFiles(t))
	if err == nil {
		t.Fatal("ParseBootstrap() error = nil, want configuration problems")
	}
	for _, setting := range []string{"SCYTALE_DATABASE_URL", "SCYTALE_LOG_LEVEL"} {
		if !strings.Contains(err.Error(), setting) {
			t.Errorf("error %q does not name %s", err, setting)
		}
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "localhost") {
		t.Errorf("error %q leaks a setting value", err)
	}
}

func TestParseBootstrapUnknownSettingWarns(t *testing.T) {
	_, warnings, err := config.ParseBootstrap([]string{
		"SCYTALE_DATABASE_URL=" + baseDB,
		"SCYTALE_TYPO=priceless",
	}, noFiles(t))
	if err != nil {
		t.Fatalf("ParseBootstrap() error = %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "SCYTALE_TYPO") {
		t.Errorf("warnings = %v, want one naming SCYTALE_TYPO", warnings)
	}
}

func TestParseServerIgnoresBootstrapPasswordSetting(t *testing.T) {
	cfg, warnings, err := parse(t, baseEnv("SCYTALE_BOOTSTRAP_PASSWORD=server-never-uses-this"))
	if err != nil {
		t.Fatalf("ParseServer() error = %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("ParseServer() warnings = %v, want none for a known bootstrap setting", warnings)
	}
	if !cfg.BootstrapToken.IsEmpty() {
		t.Error("ParseServer() treated SCYTALE_BOOTSTRAP_PASSWORD as the bootstrap token")
	}
}
