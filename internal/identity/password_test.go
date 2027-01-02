package identity_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/identity"
	"golang.org/x/crypto/argon2"
)

func TestValidatePasswordRules(t *testing.T) {
	cases := []struct {
		name     string
		password string
		want     error
	}{
		{name: "twelve ASCII characters", password: "abcdefghijkl"},
		{name: "twelve multi-byte characters", password: strings.Repeat("é", 12)},
		{name: "128 characters", password: strings.Repeat("a", 128)},
		{name: "129 characters", password: strings.Repeat("a", 129), want: identity.ErrPasswordTooLong},
		{name: "eleven characters", password: "abcdefghijk", want: identity.ErrPasswordTooShort},
		{name: "empty", password: "", want: identity.ErrPasswordTooShort},
		{name: "newline", password: "abcdefghijkl\n", want: identity.ErrPasswordControlCharacter},
		{name: "tab", password: "abc\tdefghijkl", want: identity.ErrPasswordControlCharacter},
		{name: "NUL", password: "abcdefg\x00hijkl", want: identity.ErrPasswordControlCharacter},
		{name: "DEL", password: "abcdefg\x7fhijkl", want: identity.ErrPasswordControlCharacter},
		{name: "C1 control", password: "abcdefg\u0085hijkl", want: identity.ErrPasswordControlCharacter},
		{name: "invalid UTF-8", password: "abcdefghij" + string([]byte{0xff, 0xff}), want: identity.ErrPasswordInvalidUTF8},
		{name: "spaces around are kept", password: "  abcdefgh  "},
		{name: "ten characters with spaces is too short", password: "  abcdefgh", want: identity.ErrPasswordTooShort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := identity.ValidatePassword(tc.password)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("ValidatePassword() error = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidatePassword() error = %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), tc.password) && tc.password != "" {
				t.Errorf("error %q echoes the rejected password", err)
			}
		})
	}
}

func TestPasswordRuleErrorsNameTheRule(t *testing.T) {
	cases := []struct {
		password string
		want     string
	}{
		{"short", "at least 12"},
		{strings.Repeat("a", 129), "at most 128"},
		{"abcdefghijkl\n", "control characters"},
		{"abcdefghij" + string([]byte{0xff, 0xff}), "UTF-8"},
	}
	for _, tc := range cases {
		err := identity.ValidatePassword(tc.password)
		if err == nil {
			t.Fatalf("ValidatePassword(%q) error = nil, want a rule error", tc.password)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ValidatePassword() error = %q, want it to name %q", err, tc.want)
		}
	}
}

func decodePHC(t *testing.T, encoded string) (salt, key []byte) {
	t.Helper()
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		t.Fatalf("encoded password = %q, want a PHC argon2id string", encoded)
	}
	if parts[2] != "v=19" {
		t.Errorf("PHC version = %q, want v=19", parts[2])
	}
	if parts[3] != "m=65536,t=2,p=1" {
		t.Errorf("PHC parameters = %q, want m=65536,t=2,p=1", parts[3])
	}
	var err error
	salt, err = base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		t.Fatalf("decode PHC salt: %v", err)
	}
	key, err = base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		t.Fatalf("decode PHC hash: %v", err)
	}
	if len(salt) != 16 {
		t.Errorf("salt length = %d, want 16", len(salt))
	}
	if len(key) != 32 {
		t.Errorf("key length = %d, want 32", len(key))
	}
	return salt, key
}

func TestHashPasswordStoresArgon2idPHCWithSpecParameters(t *testing.T) {
	const password = "correct horse battery staple"
	encoded, err := identity.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	salt, key := decodePHC(t, encoded)
	derived := argon2.IDKey([]byte(password), salt, 2, 64*1024, 1, 32)
	if string(derived) != string(key) {
		t.Error("stored hash is not the Argon2id derivation of the password with m=64 MiB, t=2, p=1")
	}

	other, err := identity.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() second call error = %v", err)
	}
	if other == encoded {
		t.Error("two hashes of the same password are identical; want a fresh random salt each time")
	}
}

func TestHashPasswordNeverTrimsThePassword(t *testing.T) {
	const password = "  padded password kept  "
	encoded, err := identity.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	salt, key := decodePHC(t, encoded)
	if string(argon2.IDKey([]byte(password), salt, 2, 64*1024, 1, 32)) != string(key) {
		t.Error("stored hash does not match the exact password including surrounding spaces")
	}
	if string(argon2.IDKey([]byte(strings.TrimSpace(password)), salt, 2, 64*1024, 1, 32)) == string(key) {
		t.Error("stored hash matches the trimmed password; passwords must never be trimmed")
	}
}

func TestHashPasswordRejectsAPasswordBreakingTheRules(t *testing.T) {
	if _, err := identity.HashPassword("too short"); !errors.Is(err, identity.ErrPasswordTooShort) {
		t.Fatalf("HashPassword() error = %v, want ErrPasswordTooShort", err)
	}
}

func TestHashPasswordUsesRandomSalt(t *testing.T) {
	const password = "a long enough password"
	first, err := identity.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}
	salt1, _ := decodePHC(t, first)
	seen := map[string]bool{string(salt1): true}
	for range 4 {
		encoded, err := identity.HashPassword(password)
		if err != nil {
			t.Fatalf("HashPassword() error = %v", err)
		}
		salt, _ := decodePHC(t, encoded)
		if seen[string(salt)] {
			t.Fatal("HashPassword() repeated a salt")
		}
		seen[string(salt)] = true
	}
}
