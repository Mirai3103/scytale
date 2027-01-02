package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

const (
	bootstrapUser = "Ada Lovelace"
	bootstrapOrg  = "Acme Corp"
	bootstrapMail = "  Ada@Example.COM  "
)

func bootstrapCommandArgs(name, email, organization string, extra ...string) []string {
	args := []string{"bootstrap", "--name", name, "--email", email, "--organization", organization}
	return append(args, extra...)
}

func runBinaryWithStdin(t *testing.T, bin string, args, env []string, stdin string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // test runs the binary built from this package
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("binary timed out; stdout: %s; stderr: %s", stdout.String(), stderr.String())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run binary: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return code, stdout.String(), stderr.String()
}

func bootstrapLogEntry(t *testing.T, stderr, msg string) binaryLogEntry {
	t.Helper()
	for _, entry := range parseBinaryLogs(t, stderr) {
		if entry.Msg == msg {
			return entry
		}
	}
	t.Fatalf("no %q log entry in: %s", msg, stderr)
	return binaryLogEntry{}
}

func storedPasswordHash(t *testing.T, databaseURL, email string) string {
	t.Helper()
	pool := openAdminPool(t, databaseURL)
	var hash string
	if err := pool.QueryRow(context.Background(), `SELECT password_hash FROM users WHERE email = $1`, email).Scan(&hash); err != nil {
		t.Fatalf("read stored password hash: %v", err)
	}
	return hash
}

func assertPasswordHashIs(t *testing.T, encoded, password string) {
	t.Helper()
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" || parts[3] != "m=65536,t=2,p=1" {
		t.Fatalf("password_hash = %q, want argon2id PHC with m=65536,t=2,p=1", encoded)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		t.Fatalf("decode salt: %v", err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	if string(argon2.IDKey([]byte(password), salt, 2, 64*1024, 1, 32)) != string(key) {
		t.Errorf("stored hash does not match the exact password %d characters long", len(password))
	}
}

func TestBinaryBootstrapCommand(t *testing.T) {
	bin := buildServer(t)

	t.Run("bootstraps from the environment password with only its own settings", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		markers := testleak.NewMarkers(t)
		checker := testleak.NewChecker(markers)
		code, stdout, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, bootstrapMail, bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD="+markers.Password,
			"SCYTALE_PUBLIC_URL=not-a-url",
			"SCYTALE_ROOT_KEY=not-a-key",
			"SCYTALE_AUTO_MIGRATE=maybe",
			"SCYTALE_AUDIT_RETENTION_DAYS=nonsense",
		), "")
		if code != 0 {
			t.Fatalf("bootstrap exit = %d, want 0; stderr: %s", code, stderr)
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want empty", stdout)
		}
		entry := bootstrapLogEntry(t, stderr, "instance bootstrapped")
		if entry.OrganizationSlug != "acme-corp" || entry.UserID == "" || entry.OrganizationID == "" {
			t.Errorf("instance bootstrapped log = %+v, want user and organization IDs with slug acme-corp", entry)
		}
		checker.Check(t, "bootstrap stderr", stderr)

		pool := openAdminPool(t, databaseURL)
		ctx := context.Background()
		var email, name, passwordHash string
		var admin bool
		if err := pool.QueryRow(ctx, `SELECT email, name, password_hash, is_instance_admin FROM users`).Scan(&email, &name, &passwordHash, &admin); err != nil {
			t.Fatalf("read User: %v", err)
		}
		if email != "ada@example.com" || name != bootstrapUser || !admin {
			t.Errorf("User = %q/%q/%v, want ada@example.com/%s/true", email, name, admin, bootstrapUser)
		}
		assertPasswordHashIs(t, passwordHash, markers.Password)
		var slug, orgName string
		if err := pool.QueryRow(ctx, `SELECT slug, name FROM organizations`).Scan(&slug, &orgName); err != nil {
			t.Fatalf("read Organization: %v", err)
		}
		if slug != "acme-corp" || orgName != bootstrapOrg {
			t.Errorf("Organization = %q/%q, want acme-corp/%s", slug, orgName, bootstrapOrg)
		}
		var roleSlugs string
		if err := pool.QueryRow(ctx, `
			SELECT string_agg(r.slug, ',' ORDER BY r.slug)
			FROM organization_memberships m
			JOIN organization_membership_roles mr ON mr.organization_id = m.organization_id AND mr.membership_id = m.id
			JOIN organization_roles r ON r.organization_id = mr.organization_id AND r.id = mr.role_id`).Scan(&roleSlugs); err != nil {
			t.Fatalf("read Membership roles: %v", err)
		}
		if roleSlugs != "admin" {
			t.Errorf("Membership roles = %q, want admin", roleSlugs)
		}
		if !postgresInitialized(t, databaseURL) {
			t.Error("instance initialized = false, want true")
		}
		events := testaudit.Rows(t, pool)
		if len(events) != 2 {
			t.Fatalf("audit rows = %d, want 2", len(events))
		}
		for _, event := range events {
			if event.EventType != string(audit.TypeInstanceBootstrapped) && event.EventType != string(audit.TypeOrganizationCreated) {
				t.Errorf("unexpected audit event %q", event.EventType)
			}
			if event.ActorKind != "server_operator" {
				t.Errorf("%s actor = %q, want server_operator", event.EventType, event.ActorKind)
			}
		}
		testaudit.CheckLeaks(t, checker, events)
	})

	t.Run("reads the password from standard input and keeps spaces", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		const password = "  padded bootstrap password  " //nolint:gosec // test fixture, not a real credential
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg, "--password-stdin"), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
		), password+"\n")
		if code != 0 {
			t.Fatalf("bootstrap exit = %d, want 0; stderr: %s", code, stderr)
		}
		assertPasswordHashIs(t, storedPasswordHash(t, databaseURL, "ada@example.com"), password)
	})

	t.Run("reads the password from a file", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		const password = "  file bootstrap password  " //nolint:gosec // test fixture, not a real credential
		path := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(path, []byte(password+"\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg, "--password-file", path), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
		), "")
		if code != 0 {
			t.Fatalf("bootstrap exit = %d, want 0; stderr: %s", code, stderr)
		}
		assertPasswordHashIs(t, storedPasswordHash(t, databaseURL, "ada@example.com"), password)
	})

	t.Run("reads the password from the environment file setting", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		const password = "env file bootstrap password" //nolint:gosec // test fixture, not a real credential
		path := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(path, []byte(password+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD_FILE="+path,
		), "")
		if code != 0 {
			t.Fatalf("bootstrap exit = %d, want 0; stderr: %s", code, stderr)
		}
		assertPasswordHashIs(t, storedPasswordHash(t, databaseURL, "ada@example.com"), password)
	})

	t.Run("never accepts the password as a flag", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		markers := testleak.NewMarkers(t)
		checker := testleak.NewChecker(markers)
		code, stdout, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg, "--password", markers.Password), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
		), "")
		if code != 2 {
			t.Fatalf("bootstrap --password exit = %d, want 2; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "invalid arguments for bootstrap")
		if !strings.Contains(entry.Error, "the password is never accepted as a flag") {
			t.Errorf("error = %q, want it to say the password is never accepted as a flag", entry.Error)
		}
		checker.CheckAll(t, "bootstrap output", stdout, stderr)
		if postgresInitialized(t, databaseURL) {
			t.Error("instance initialized = true, want false")
		}
	})

	t.Run("requires a password source when stdin is not a terminal", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
		), "")
		if code != 2 {
			t.Fatalf("bootstrap without a password source exit = %d, want 2; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "invalid arguments for bootstrap")
		for _, want := range []string{"--password-stdin", "--password-file", "SCYTALE_BOOTSTRAP_PASSWORD", "SCYTALE_BOOTSTRAP_PASSWORD_FILE"} {
			if !strings.Contains(entry.Error, want) {
				t.Errorf("error %q does not name %s", entry.Error, want)
			}
		}
	})

	t.Run("rejects more than one password source", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		markers := testleak.NewMarkers(t)
		checker := testleak.NewChecker(markers)
		code, stdout, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg, "--password-stdin"), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD="+markers.Password,
		), markers.Password)
		if code != 2 {
			t.Fatalf("bootstrap with two password sources exit = %d, want 2; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "invalid arguments for bootstrap")
		for _, want := range []string{"--password-stdin", "SCYTALE_BOOTSTRAP_PASSWORD"} {
			if !strings.Contains(entry.Error, want) {
				t.Errorf("error %q does not name %s", entry.Error, want)
			}
		}
		if strings.Contains(entry.Error, "SCYTALE_BOOTSTRAP_PASSWORD_FILE") {
			t.Errorf("error %q names SCYTALE_BOOTSTRAP_PASSWORD_FILE although the direct setting was used", entry.Error)
		}
		checker.CheckAll(t, "bootstrap output", stdout, stderr)
	})

	t.Run("reports the broken password rule without echoing the password", func(t *testing.T) {
		cases := []struct {
			name   string
			suffix string
			want   string
			stdin  bool
		}{
			{name: "too short", want: "at least 12"},
			{name: "too long", suffix: strings.Repeat("p", 129), want: "at most 128"},
			{name: "control character", suffix: "\tinside", want: "control characters", stdin: true},
			{name: "invalid UTF-8", suffix: string([]byte{0xff}), want: "UTF-8", stdin: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				databaseURL := testdb.URL(t)
				markers := testleak.NewMarkers(t)
				password := markers.Password + tc.suffix
				checker := testleak.NewChecker(markers)
				if tc.name == "too short" {
					// Keep the password under the 12-character minimum and unique
					// to this run, then scan for it in raw and encoded forms.
					password = markers.Token[:10]
					checker = testleak.NewChecker(testleak.Markers{Password: password})
				}
				var (
					code   int
					stdout string
					stderr string
				)
				if tc.stdin {
					code, stdout, stderr = runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg, "--password-stdin"), cleanEnv(
						"SCYTALE_DATABASE_URL="+databaseURL,
					), password)
				} else {
					code, stdout, stderr = runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
						"SCYTALE_DATABASE_URL="+databaseURL,
						"SCYTALE_BOOTSTRAP_PASSWORD="+password,
					), "")
				}
				if code != 1 {
					t.Fatalf("bootstrap exit = %d, want 1; stderr: %s", code, stderr)
				}
				entry := bootstrapLogEntry(t, stderr, "bootstrap error")
				if !strings.Contains(entry.Error, tc.want) {
					t.Errorf("error %q does not name the rule %q", entry.Error, tc.want)
				}
				checker.CheckAll(t, "bootstrap output", stdout, stderr)
				if postgresInitialized(t, databaseURL) {
					t.Error("instance initialized = true, want false")
				}
			})
		}
	})

	t.Run("reports name and email rule violations", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		markers := testleak.NewMarkers(t)
		checker := testleak.NewChecker(markers)
		cases := []struct {
			name    string
			args    []string
			want    string
			notEcho string
		}{
			{name: "long user name", args: bootstrapCommandArgs(strings.Repeat("n", 65), "ada@example.com", bootstrapOrg), want: "1 to 64", notEcho: strings.Repeat("n", 65)},
			{name: "blank user name", args: bootstrapCommandArgs("   ", "ada@example.com", bootstrapOrg), want: "name must not be blank"},
			{name: "control character in user name", args: bootstrapCommandArgs("Ada\t"+markers.Token, "ada@example.com", bootstrapOrg), want: "name must not contain control characters"},
			{name: "long organization name", args: bootstrapCommandArgs(bootstrapUser, "ada@example.com", strings.Repeat("o", 65)), want: "organization name must be 1 to 64", notEcho: strings.Repeat("o", 65)},
			{name: "blank organization name", args: bootstrapCommandArgs(bootstrapUser, "ada@example.com", "   "), want: "organization name must not be blank"},
			{name: "control character in organization name", args: bootstrapCommandArgs(bootstrapUser, "ada@example.com", "Acme\t"+markers.Key), want: "organization name must not contain control characters"},
			{name: "malformed email", args: bootstrapCommandArgs(bootstrapUser, markers.Password, bootstrapOrg), want: "email must be a valid email address"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := runBinaryWithStdin(t, bin, tc.args, cleanEnv(
					"SCYTALE_DATABASE_URL="+databaseURL,
					"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
				), "")
				if code != 1 {
					t.Fatalf("bootstrap exit = %d, want 1; stderr: %s", code, stderr)
				}
				entry := bootstrapLogEntry(t, stderr, "bootstrap error")
				if !strings.Contains(entry.Error, tc.want) {
					t.Errorf("error %q does not name the rule %q", entry.Error, tc.want)
				}
				checker.CheckAll(t, "bootstrap output", stdout, stderr)
				if tc.notEcho != "" && strings.Contains(stderr, tc.notEcho) {
					t.Error("output echoes the rejected value")
				}
			})
		}
	})

	t.Run("stops on an empty schema without migrating", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
		), "")
		if code != 1 {
			t.Fatalf("bootstrap on empty schema exit = %d, want 1; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "bootstrap error")
		if !strings.Contains(entry.Error, "migrate") || !strings.Contains(entry.Error, "start the server") {
			t.Errorf("error = %q, want it to say to migrate or start the server", entry.Error)
		}
		pool := openAdminPool(t, databaseURL)
		var hasSchema bool
		if err := pool.QueryRow(context.Background(), `SELECT to_regclass('public.goose_db_version') IS NOT NULL OR to_regclass('public.users') IS NOT NULL`).Scan(&hasSchema); err != nil {
			t.Fatalf("check database objects: %v", err)
		}
		if hasSchema {
			t.Error("bootstrap created database objects; it must never migrate")
		}
	})

	t.Run("stops on an old schema without migrating", func(t *testing.T) {
		databaseURL := databaseAtVersionFive(t)
		pool := openAdminPool(t, databaseURL)
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
		), "")
		if code != 1 {
			t.Fatalf("bootstrap on old schema exit = %d, want 1; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "bootstrap error")
		if !strings.Contains(entry.Error, "migrate") || !strings.Contains(entry.Error, "start the server") {
			t.Errorf("error = %q, want it to say to migrate or start the server", entry.Error)
		}
		if got := latestAppliedVersion(t, pool); got != 5 {
			t.Errorf("schema version = %d after refusal, want 5 unchanged", got)
		}
	})

	t.Run("refuses a second bootstrap on an initialized Instance", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		env := cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
		)
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), env, "")
		if code != 0 {
			t.Fatalf("first bootstrap exit = %d, want 0; stderr: %s", code, stderr)
		}
		code, _, stderr = runBinaryWithStdin(t, bin, bootstrapCommandArgs("Other Person", "other@example.com", "Other Organization"), env, "")
		if code != 1 {
			t.Fatalf("second bootstrap exit = %d, want 1; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "bootstrap error")
		if !strings.Contains(entry.Error, "already initialized") {
			t.Errorf("error = %q, want already initialized", entry.Error)
		}
		pool := openAdminPool(t, databaseURL)
		var users, organizationCount int
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM users`).Scan(&users); err != nil {
			t.Fatalf("count users: %v", err)
		}
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM organizations`).Scan(&organizationCount); err != nil {
			t.Fatalf("count organizations: %v", err)
		}
		if users != 1 || organizationCount != 1 {
			t.Errorf("users/organizations = %d/%d after refused second bootstrap, want 1/1", users, organizationCount)
		}
	})

	t.Run("rejects unexpected arguments with exit code 2", func(t *testing.T) {
		code, _, stderr := runBinaryWithStdin(t, bin, []string{"bootstrap", "extra"}, cleanEnv(), "")
		if code != 2 {
			t.Fatalf("bootstrap extra exit = %d, want 2; stderr: %s", code, stderr)
		}
		entries := parseBinaryLogs(t, stderr)
		if len(entries) == 0 || entries[len(entries)-1].Msg != "invalid arguments for bootstrap" {
			t.Errorf("stderr = %s, want a JSON invalid arguments error", stderr)
		}
	})
}

// TestBinaryBootstrapMalformedFlagsNeverEchoValues checks that every rejected
// flag shape logs a static message: Go's flag package echoes user-supplied
// values in parse errors such as invalid boolean values and bad flag syntax,
// which must never reach the logs.
func TestBinaryBootstrapMalformedFlagsNeverEchoValues(t *testing.T) {
	bin := buildServer(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	valid := bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg)

	cases := []struct {
		name string
		args []string
		want string
	}{
		{name: "boolean flag given a value", args: append(append([]string{}, valid...), "--password-stdin="+markers.Password), want: "--password-stdin does not take a value"},
		{name: "triple dash flag with value", args: append(append([]string{}, valid...), "---password="+markers.Password), want: "invalid flag syntax"},
		{name: "triple dash flag without value", args: append(append([]string{}, valid...), "---"+markers.Token), want: "invalid flag syntax"},
		{name: "equals sign before the flag name", args: append(append([]string{}, valid...), "-="+markers.Password), want: "invalid flag syntax"},
		{name: "unknown long flag with value", args: append(append([]string{}, valid...), "--password="+markers.Password), want: "the password is never accepted as a flag"},
		{name: "unknown short flag with value", args: append(append([]string{}, valid...), "-password="+markers.Password), want: "the password is never accepted as a flag"},
		{name: "unknown flag name only", args: append(append([]string{}, valid...), "--password"), want: "the password is never accepted as a flag"},
		{name: "single dash attached password", args: append(append([]string{}, valid...), "-p"+markers.Password), want: "unknown flag for bootstrap"},
		{name: "single dash attached unknown flag", args: append(append([]string{}, valid...), "-x"+markers.Token), want: "unknown flag for bootstrap"},
		{name: "single dash letter only", args: append(append([]string{}, valid...), "-p"), want: "unknown flag for bootstrap"},
		{name: "single dash attached equals value", args: append(append([]string{}, valid...), "-p="+markers.Password), want: "unknown flag for bootstrap"},
		{name: "unknown long flag with token name", args: append(append([]string{}, valid...), "--"+markers.Token+"="+markers.Password), want: "unknown flag for bootstrap"},
		{name: "unknown flag before a value", args: append(append([]string{}, valid...), "--"+markers.Token, markers.Password), want: "unknown flag for bootstrap"},
		{name: "unexpected argument after boolean flag", args: append(append([]string{}, valid...), "--password-stdin", markers.Password), want: "unexpected arguments for bootstrap"},
		{name: "missing flag argument", args: []string{"bootstrap", "--name"}, want: "flag needs an argument: --name"},
		{name: "argument after terminator", args: append(append([]string{}, valid...), "--", markers.Token), want: "unexpected arguments for bootstrap"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runBinaryWithStdin(t, bin, tc.args, cleanEnv(), "")
			if code != 2 {
				t.Fatalf("bootstrap exit = %d, want 2; stderr: %s", code, stderr)
			}
			entry := bootstrapLogEntry(t, stderr, "invalid arguments for bootstrap")
			if !strings.Contains(entry.Error, tc.want) {
				t.Errorf("error = %q, want it to name %q", entry.Error, tc.want)
			}
			checker.CheckAll(t, "bootstrap output", stdout, stderr)
		})
	}
}

// TestBinaryBootstrapRejectsOversizedPasswordInput checks that an oversized
// stdin, file or environment password fails with the length rule instead of
// being read into memory in full, and never echoes the value.
func TestBinaryBootstrapRejectsOversizedPasswordInput(t *testing.T) {
	bin := buildServer(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	oversized := markers.Password + strings.Repeat("x", 1<<20)
	// A single environment entry above MAX_ARG_STRLEN (128 KiB on Linux) fails
	// execve before the binary runs, so the environment source uses a value
	// above the 512-byte password bound that still fits an environment entry.
	oversizedEnv := markers.Password + strings.Repeat("x", 8192)

	cases := []struct {
		name  string
		setup func(t *testing.T, databaseURL string) (args []string, env []string, stdin string)
	}{
		{
			name: "standard input",
			setup: func(*testing.T, string) ([]string, []string, string) {
				return bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg, "--password-stdin"), nil, oversized
			},
		},
		{
			name: "password file flag",
			setup: func(t *testing.T, _ string) ([]string, []string, string) {
				path := filepath.Join(t.TempDir(), "password")
				if err := os.WriteFile(path, []byte(oversized), 0o600); err != nil {
					t.Fatal(err)
				}
				return bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg, "--password-file", path), nil, ""
			},
		},
		{
			name: "password environment setting",
			setup: func(*testing.T, string) ([]string, []string, string) {
				return bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), []string{"SCYTALE_BOOTSTRAP_PASSWORD=" + oversizedEnv}, ""
			},
		},
		{
			name: "password environment file setting",
			setup: func(t *testing.T, _ string) ([]string, []string, string) {
				path := filepath.Join(t.TempDir(), "password")
				if err := os.WriteFile(path, []byte(oversized), 0o600); err != nil {
					t.Fatal(err)
				}
				return bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), []string{"SCYTALE_BOOTSTRAP_PASSWORD_FILE=" + path}, ""
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			databaseURL := testdb.URL(t)
			args, extraEnv, stdin := tc.setup(t, databaseURL)
			env := append(cleanEnv("SCYTALE_DATABASE_URL="+databaseURL), extraEnv...)
			code, stdout, stderr := runBinaryWithStdin(t, bin, args, env, stdin)
			if code != 1 {
				t.Fatalf("bootstrap exit = %d, want 1; stderr: %s", code, stderr)
			}
			entry := bootstrapLogEntry(t, stderr, "bootstrap error")
			if !strings.Contains(entry.Error, "at most 128") {
				t.Errorf("error = %q, want it to name the maximum password length", entry.Error)
			}
			checker.CheckAll(t, "bootstrap output", stdout, stderr)
			if postgresInitialized(t, databaseURL) {
				t.Error("instance initialized = true, want false")
			}
		})
	}
}

// TestBinaryBootstrapRejectsPasswordSourceUsageBeforeConnecting checks that
// password-source usage errors exit 2 before any database connection, and that
// a conflict names the actual sources the operator selected.
func TestBinaryBootstrapRejectsPasswordSourceUsageBeforeConnecting(t *testing.T) {
	bin := buildServer(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	const unreachableDB = "postgres://scytale:postgres@127.0.0.1:1/scytale?sslmode=disable&connect_timeout=1" //nolint:gosec // test fixture, not a real credential
	valid := bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg)

	writePasswordFile := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "password")
		if err := os.WriteFile(path, []byte(markers.Password+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	cases := []struct {
		name     string
		args     []string
		extraEnv func(t *testing.T) []string
		want     []string
		notWant  []string
	}{
		{
			name: "conflicting flags",
			args: append(append([]string{}, valid...), "--password-stdin", "--password-file", "/does/not/exist"),
			want: []string{"--password-stdin", "--password-file"},
		},
		{
			name: "empty password file flag",
			args: append(append([]string{}, valid...), "--password-file="),
			want: []string{"--password-file requires a path"},
		},
		{
			name: "missing password source without a terminal",
			args: valid,
			want: []string{"a password source is required", "--password-stdin", "--password-file", "SCYTALE_BOOTSTRAP_PASSWORD", "SCYTALE_BOOTSTRAP_PASSWORD_FILE"},
		},
		{
			name: "password stdin conflicts with the direct environment setting",
			args: append(append([]string{}, valid...), "--password-stdin"),
			extraEnv: func(*testing.T) []string {
				return []string{"SCYTALE_BOOTSTRAP_PASSWORD=" + markers.Password}
			},
			want:    []string{"--password-stdin", "SCYTALE_BOOTSTRAP_PASSWORD"},
			notWant: []string{"SCYTALE_BOOTSTRAP_PASSWORD_FILE"},
		},
		{
			name: "password file conflicts with the environment file setting",
			args: append(append([]string{}, valid...), "--password-file", "/does/not/exist"),
			extraEnv: func(t *testing.T) []string {
				return []string{"SCYTALE_BOOTSTRAP_PASSWORD_FILE=" + writePasswordFile(t)}
			},
			want:    []string{"--password-file", "SCYTALE_BOOTSTRAP_PASSWORD_FILE"},
			notWant: []string{"--password-stdin"},
		},
		{
			name: "password file conflicts with the direct environment setting",
			args: append(append([]string{}, valid...), "--password-file", "/does/not/exist"),
			extraEnv: func(*testing.T) []string {
				return []string{"SCYTALE_BOOTSTRAP_PASSWORD=" + markers.Password}
			},
			want:    []string{"--password-file", "SCYTALE_BOOTSTRAP_PASSWORD"},
			notWant: []string{"SCYTALE_BOOTSTRAP_PASSWORD_FILE"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := cleanEnv("SCYTALE_DATABASE_URL=" + unreachableDB)
			if tc.extraEnv != nil {
				env = append(env, tc.extraEnv(t)...)
			}
			code, stdout, stderr := runBinaryWithStdin(t, bin, tc.args, env, "")
			if code != 2 {
				t.Fatalf("bootstrap exit = %d, want 2; stderr: %s", code, stderr)
			}
			entry := bootstrapLogEntry(t, stderr, "invalid arguments for bootstrap")
			for _, want := range tc.want {
				if !strings.Contains(entry.Error, want) {
					t.Errorf("error = %q, want it to name %q", entry.Error, want)
				}
			}
			for _, notWant := range tc.notWant {
				if strings.Contains(entry.Error, notWant) {
					t.Errorf("error = %q must not name %q", entry.Error, notWant)
				}
			}
			if strings.Contains(entry.Error, "connect to database failed") {
				t.Errorf("error = %q, want the usage error before connecting", entry.Error)
			}
			checker.CheckAll(t, "bootstrap output", stdout, stderr)
		})
	}
}

// TestBinaryBootstrapUnreadablePasswordFilesNeverEchoPaths checks that an
// unreadable password file path, which may itself be sensitive, never reaches
// the logs.
func TestBinaryBootstrapUnreadablePasswordFilesNeverEchoPaths(t *testing.T) {
	bin := buildServer(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)

	t.Run("password file flag", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		missingPath := filepath.Join(t.TempDir(), "missing-"+markers.Token)
		code, stdout, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg, "--password-file", missingPath), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
		), "")
		if code != 2 {
			t.Fatalf("bootstrap exit = %d, want 2; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "invalid arguments for bootstrap")
		if !strings.Contains(entry.Error, "cannot read the password file") {
			t.Errorf("error = %q, want it to name the unreadable password file", entry.Error)
		}
		checker.CheckAll(t, "bootstrap output", stdout, stderr)
	})

	t.Run("password environment file setting", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		missingPath := filepath.Join(t.TempDir(), "missing-"+markers.Key)
		code, stdout, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD_FILE="+missingPath,
		), "")
		if code != 1 {
			t.Fatalf("bootstrap exit = %d, want 1; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "configuration error")
		if !strings.Contains(entry.Error, "SCYTALE_BOOTSTRAP_PASSWORD_FILE") {
			t.Errorf("error = %q, want it to name SCYTALE_BOOTSTRAP_PASSWORD_FILE", entry.Error)
		}
		checker.CheckAll(t, "bootstrap output", stdout, stderr)
	})
}

// TestBinaryBootstrapRefusesIncompatibleSchemas checks that bootstrap stops on
// a schema ahead of this build and on one requiring a newer release, and that
// a compatible ahead schema is accepted.
func TestBinaryBootstrapRefusesIncompatibleSchemas(t *testing.T) {
	t.Run("schema ahead of this build", func(t *testing.T) {
		bin := buildServer(t)
		databaseURL := testdb.URL(t)
		pool := openAdminPool(t, databaseURL)
		latest := latestAppliedVersion(t, pool)
		if _, err := pool.Exec(context.Background(), `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, latest+1); err != nil {
			t.Fatalf("record newer schema version: %v", err)
		}
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
		), "")
		if code != 1 {
			t.Fatalf("bootstrap exit = %d, want 1; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "bootstrap error")
		if !strings.Contains(entry.Error, "newer than") {
			t.Errorf("error = %q, want it to say the schema is newer than this build", entry.Error)
		}
		if got := latestAppliedVersion(t, pool); got != latest+1 {
			t.Errorf("schema version = %d, want %d unchanged", got, latest+1)
		}
	})

	t.Run("schema requires a newer release", func(t *testing.T) {
		bin := buildServerVersion(t, "0.0.9")
		databaseURL := testdb.URL(t)
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
		), "")
		if code != 1 {
			t.Fatalf("bootstrap exit = %d, want 1; stderr: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "bootstrap error")
		for _, want := range []string{"requires scytale-server release 0.1.0 or newer", "this build is 0.0.9"} {
			if !strings.Contains(entry.Error, want) {
				t.Errorf("error = %q, want it to contain %q", entry.Error, want)
			}
		}
	})

	t.Run("compatible ahead schema is accepted", func(t *testing.T) {
		bin := buildServerVersion(t, "1.0.0")
		databaseURL := testdb.URL(t)
		pool := openAdminPool(t, databaseURL)
		future := addTrackedFutureMigration(t, pool, "1.0.0")
		code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
		), "")
		if code != 0 {
			t.Fatalf("bootstrap on compatible ahead schema exit = %d, want 0; stderr: %s", code, stderr)
		}
		if got := latestAppliedVersion(t, pool); got != future {
			t.Errorf("schema version = %d, want %d untouched", got, future)
		}
		if !postgresInitialized(t, databaseURL) {
			t.Error("instance initialized = false, want true")
		}
	})
}

// TestBinaryBootstrapRequiresAuditLogOwnership checks that bootstrap refuses a
// database role that does not own the Audit Log table before creating any
// partition, with a clear message for both a superuser and an unprivileged
// role, and that the owning role succeeds and creates partitions owned by it.
func TestBinaryBootstrapRequiresAuditLogOwnership(t *testing.T) {
	bin := buildServer(t)
	ctx := context.Background()
	migrateRole, migratePassword := createBinaryTestRole(t, "bootstrap_migrator", true)
	serverRole, serverPassword := createBinaryTestRole(t, "bootstrap_server", false)
	otherRole, otherPassword := createBinaryTestRole(t, "bootstrap_other", false)
	databaseURL := testdb.EmptyURL(t)
	migrateURL := roleDatabaseURL(t, databaseURL, migrateRole, migratePassword)
	serverURL := roleDatabaseURL(t, databaseURL, serverRole, serverPassword)
	otherURL := roleDatabaseURL(t, databaseURL, otherRole, otherPassword)

	code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
		"SCYTALE_MIGRATE_DATABASE_URL="+migrateURL,
		"SCYTALE_DATABASE_URL="+serverURL,
	))
	if code != 0 {
		t.Fatalf("migrate exit = %d, want 0; logs: %s", code, stderr)
	}
	pool := openAdminPool(t, databaseURL)
	if got := testTableOwner(t, pool, "audit_log"); got != serverRole {
		t.Fatalf("audit_log owner after migrate = %q, want server role %q", got, serverRole)
	}
	for _, testRole := range []string{serverRole, otherRole} {
		role := pgx.Identifier{testRole}.Sanitize()
		for _, statement := range []string{
			"GRANT USAGE, CREATE ON SCHEMA public TO " + role,
			"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + role,
		} {
			if _, err := pool.Exec(ctx, statement); err != nil {
				t.Fatalf("grant %s privileges: %v", testRole, err)
			}
		}
	}
	const validPassword = "valid bootstrap password"

	t.Run("refuses a superuser that does not own the Audit Log", func(t *testing.T) {
		code, _, stderr := runBinary(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+migrateURL,
			"SCYTALE_BOOTSTRAP_PASSWORD="+validPassword,
		))
		if code != 1 {
			t.Fatalf("bootstrap as non-owner superuser exit = %d, want 1; logs: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "bootstrap error")
		for _, want := range []string{"must own", migrateRole, serverRole, "audit_log"} {
			if !strings.Contains(entry.Error, want) {
				t.Errorf("error = %q, want it to contain %q", entry.Error, want)
			}
		}
		assertNoBootstrapProgress(t, pool, databaseURL)
	})

	t.Run("refuses an unprivileged non-owner without a raw permission error", func(t *testing.T) {
		code, _, stderr := runBinary(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+otherURL,
			"SCYTALE_BOOTSTRAP_PASSWORD="+validPassword,
		))
		if code != 1 {
			t.Fatalf("bootstrap as unprivileged non-owner exit = %d, want 1; logs: %s", code, stderr)
		}
		entry := bootstrapLogEntry(t, stderr, "bootstrap error")
		for _, want := range []string{"must own", otherRole, serverRole} {
			if !strings.Contains(entry.Error, want) {
				t.Errorf("error = %q, want it to contain %q", entry.Error, want)
			}
		}
		for _, raw := range []string{"permission denied", "42501"} {
			if strings.Contains(entry.Error, raw) {
				t.Errorf("error = %q exposes a raw PostgreSQL permission error", entry.Error)
			}
		}
		assertNoBootstrapProgress(t, pool, databaseURL)
	})

	t.Run("succeeds as the owning role and creates partitions owned by it", func(t *testing.T) {
		code, _, stderr := runBinary(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
			"SCYTALE_DATABASE_URL="+serverURL,
			"SCYTALE_BOOTSTRAP_PASSWORD="+validPassword,
		))
		if code != 0 {
			t.Fatalf("bootstrap as owning role exit = %d, want 0; logs: %s", code, stderr)
		}
		partitions := auditPartitions(t, pool)
		if len(partitions) == 0 {
			t.Fatal("bootstrap as owning role created no audit partitions")
		}
		for _, partition := range partitions {
			if got := testTableOwner(t, pool, partition); got != serverRole {
				t.Errorf("owner of partition %s = %q, want server role %q", partition, got, serverRole)
			}
		}
		if !postgresInitialized(t, databaseURL) {
			t.Error("instance initialized = false, want true")
		}
	})
}

// databaseAtVersionFive returns a fresh test database after migrations 6 and 7
// (Users and tenancy) are removed, as a database migrated by an older build.
func databaseAtVersionFive(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	pool := openAdminPool(t, databaseURL)
	for _, table := range []string{"organization_membership_roles", "organization_memberships", "organization_roles", "organizations", "user_sessions", "users"} {
		if _, err := pool.Exec(ctx, `DROP TABLE `+table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	if _, err := pool.Exec(ctx, `DELETE FROM goose_db_version WHERE version_id >= 6`); err != nil {
		t.Fatalf("remove migration records: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM schema_release WHERE version >= 6`); err != nil {
		t.Fatalf("remove release records: %v", err)
	}
	return databaseURL
}

func assertNoBootstrapProgress(t *testing.T, pool *pgxpool.Pool, databaseURL string) {
	t.Helper()
	if partitions := auditPartitions(t, pool); len(partitions) != 0 {
		t.Errorf("bootstrap created audit partitions %v although ownership check failed", partitions)
	}
	if postgresInitialized(t, databaseURL) {
		t.Error("instance initialized = true, want false")
	}
	var users int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM users`).Scan(&users); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if users != 0 {
		t.Errorf("users = %d after refused bootstrap, want 0", users)
	}
}

func TestBinaryBootstrapConcurrentProcessesHaveOneWinner(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.URL(t)
	env := cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
	)
	type result struct {
		code   int
		stderr string
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for i, email := range []string{"one@example.com", "two@example.com"} {
		wg.Add(1)
		go func(i int, email string) {
			defer wg.Done()
			name := bootstrapUser
			if i == 1 {
				name = "Grace Hopper"
			}
			<-start
			code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(name, email, bootstrapOrg), env, "")
			results <- result{code: code, stderr: stderr}
		}(i, email)
	}
	close(start)
	wg.Wait()
	close(results)

	var successes, refusals int
	for result := range results {
		switch result.code {
		case 0:
			successes++
		case 1:
			entry := bootstrapLogEntry(t, result.stderr, "bootstrap error")
			if !strings.Contains(entry.Error, "already initialized") {
				t.Errorf("losing process error = %q, want already initialized", entry.Error)
			}
			refusals++
		default:
			t.Errorf("unexpected exit code %d; stderr: %s", result.code, result.stderr)
		}
	}
	if successes != 1 || refusals != 1 {
		t.Fatalf("concurrent bootstrap results = %d successes, %d refusals; want exactly one winner", successes, refusals)
	}
	pool := openAdminPool(t, databaseURL)
	ctx := context.Background()
	for table, want := range map[string]int{
		"users":                         1,
		"organizations":                 1,
		"organization_memberships":      1,
		"organization_membership_roles": 1,
	} {
		var got int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&got); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if got != want {
			t.Errorf("%s rows = %d, want %d", table, got, want)
		}
	}
	if events := testaudit.Rows(t, pool); len(events) != 2 {
		t.Errorf("audit rows = %d after the concurrent bootstrap, want 2", len(events))
	}
}

func TestBinaryBootstrapMakesInstanceStatusInitialized(t *testing.T) {
	bin := buildServer(t)
	databaseURL := testdb.URL(t)
	srv := launchServerWithEnv(t, bin, cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	))
	srv.waitLog(t, "server ready", 15*time.Second)
	baseURL := "http://" + srv.address

	if initialized := instanceStatusInitialized(t, baseURL); initialized {
		t.Fatal("instance status initialized = true before bootstrap, want false")
	}
	code, _, stderr := runBinaryWithStdin(t, bin, bootstrapCommandArgs(bootstrapUser, "ada@example.com", bootstrapOrg), cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_BOOTSTRAP_PASSWORD=valid bootstrap password",
	), "")
	if code != 0 {
		t.Fatalf("bootstrap exit = %d, want 0; stderr: %s", code, stderr)
	}
	if initialized := instanceStatusInitialized(t, baseURL); !initialized {
		t.Fatal("instance status initialized = false after bootstrap, want true")
	}
}

func instanceStatusInitialized(t *testing.T, baseURL string) bool {
	t.Helper()
	resp, err := http.Get(baseURL + "/api/v1/instance/status") //nolint:gosec // local test server address
	if err != nil {
		t.Fatalf("GET instance status: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET instance status = %d %s, want 200", resp.StatusCode, body)
	}
	var body struct {
		Initialized bool `json:"initialized"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode instance status: %v", err)
	}
	return body.Initialized
}

func postgresInitialized(t *testing.T, databaseURL string) bool {
	t.Helper()
	pool := openAdminPool(t, databaseURL)
	var initialized bool
	if err := pool.QueryRow(context.Background(), `SELECT initialized_at IS NOT NULL FROM instance`).Scan(&initialized); err != nil {
		t.Fatalf("read Instance state: %v", err)
	}
	return initialized
}
