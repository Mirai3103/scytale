package identity

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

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
		{name: "129 characters", password: strings.Repeat("a", 129), want: ErrPasswordTooLong},
		{name: "eleven characters", password: "abcdefghijk", want: ErrPasswordTooShort},
		{name: "empty", password: "", want: ErrPasswordTooShort},
		{name: "newline", password: "abcdefghijkl\n", want: ErrPasswordControlCharacter},
		{name: "tab", password: "abc\tdefghijkl", want: ErrPasswordControlCharacter},
		{name: "NUL", password: "abcdefg\x00hijkl", want: ErrPasswordControlCharacter},
		{name: "DEL", password: "abcdefg\x7fhijkl", want: ErrPasswordControlCharacter},
		{name: "C1 control", password: "abcdefg\u0085hijkl", want: ErrPasswordControlCharacter},
		{name: "invalid UTF-8", password: "abcdefghij" + string([]byte{0xff, 0xff}), want: ErrPasswordInvalidUTF8},
		{name: "spaces around are kept", password: "  abcdefgh  "},
		{name: "ten characters with spaces is too short", password: "  abcdefgh", want: ErrPasswordTooShort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePassword(tc.password)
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
		err := ValidatePassword(tc.password)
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
	encoded, err := hashPassword(password)
	if err != nil {
		t.Fatalf("hashPassword() error = %v", err)
	}
	salt, key := decodePHC(t, encoded)
	derived := argon2.IDKey([]byte(password), salt, 2, 64*1024, 1, 32)
	if string(derived) != string(key) {
		t.Error("stored hash is not the Argon2id derivation of the password with m=64 MiB, t=2, p=1")
	}

	other, err := hashPassword(password)
	if err != nil {
		t.Fatalf("hashPassword() second call error = %v", err)
	}
	if other == encoded {
		t.Error("two hashes of the same password are identical; want a fresh random salt each time")
	}
}

func TestHashPasswordNeverTrimsThePassword(t *testing.T) {
	const password = "  padded password kept  "
	encoded, err := hashPassword(password)
	if err != nil {
		t.Fatalf("hashPassword() error = %v", err)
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
	if _, err := hashPassword("too short"); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("hashPassword() error = %v, want ErrPasswordTooShort", err)
	}
}

func TestHashPasswordUsesRandomSalt(t *testing.T) {
	const password = "a long enough password"
	first, err := hashPassword(password)
	if err != nil {
		t.Fatalf("hashPassword() error = %v", err)
	}
	salt1, _ := decodePHC(t, first)
	seen := map[string]bool{string(salt1): true}
	for range 4 {
		encoded, err := hashPassword(password)
		if err != nil {
			t.Fatalf("hashPassword() error = %v", err)
		}
		salt, _ := decodePHC(t, encoded)
		if seen[string(salt)] {
			t.Fatal("hashPassword() repeated a salt")
		}
		seen[string(salt)] = true
	}
}

// phcString builds a PHC Argon2id string with explicit parameters for tests.
func phcString(password string, salt []byte, memory, iterations uint32, threads uint8, keyLen uint32) string {
	key := argon2.IDKey([]byte(password), salt, iterations, memory, threads, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, iterations, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
}

func TestVerifyPasswordMatchesOnlyTheExactPassword(t *testing.T) {
	const password = "correct horse battery staple"
	salt := bytes.Repeat([]byte{0x42}, argon2SaltLen)
	encoded := phcString(password, salt, argon2MemoryKiB, argon2Time, argon2Threads, argon2KeyLen)

	ok, rehash, err := verifyPassword(encoded, password)
	if err != nil {
		t.Fatalf("verifyPassword() error = %v", err)
	}
	if !ok {
		t.Error("verifyPassword() = false for the matching password, want true")
	}
	if rehash {
		t.Error("verifyPassword() rehash = true for current parameters, want false")
	}

	ok, _, err = verifyPassword(encoded, password+"!")
	if err != nil {
		t.Fatalf("verifyPassword(mismatch) error = %v", err)
	}
	if ok {
		t.Error("verifyPassword() = true for a wrong password, want false")
	}
}

func TestVerifyPasswordReportsRehashOnlyForIncreasedParameters(t *testing.T) {
	const password = "correct horse battery staple"
	salt := bytes.Repeat([]byte{0x11}, argon2SaltLen)
	cases := []struct {
		name    string
		memory  uint32
		time    uint32
		threads uint8
		rehash  bool
	}{
		{name: "current parameters", memory: argon2MemoryKiB, time: argon2Time, threads: argon2Threads, rehash: false},
		{name: "lower memory", memory: argon2MemoryKiB / 2, time: argon2Time, threads: argon2Threads, rehash: true},
		{name: "lower time", memory: argon2MemoryKiB, time: 1, threads: argon2Threads, rehash: true},
		{name: "higher memory does not rehash", memory: argon2MemoryKiB * 2, time: argon2Time, threads: argon2Threads, rehash: false},
		{name: "higher time does not rehash", memory: argon2MemoryKiB, time: 3, threads: argon2Threads, rehash: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := phcString(password, salt, tc.memory, tc.time, tc.threads, argon2KeyLen)
			ok, rehash, err := verifyPassword(encoded, password)
			if err != nil {
				t.Fatalf("verifyPassword() error = %v", err)
			}
			if !ok {
				t.Fatal("verifyPassword() = false, want true")
			}
			if rehash != tc.rehash {
				t.Errorf("verifyPassword() rehash = %v, want %v", rehash, tc.rehash)
			}
		})
	}
}

func TestVerifyPasswordRehashesShortSaltOrKey(t *testing.T) {
	const password = "correct horse battery staple"
	cases := []struct {
		name   string
		salt   []byte
		keyLen uint32
	}{
		{name: "short salt", salt: bytes.Repeat([]byte{0x44}, argon2SaltLen-1), keyLen: argon2KeyLen},
		{name: "short key", salt: bytes.Repeat([]byte{0x45}, argon2SaltLen), keyLen: argon2KeyLen - 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := phcString(password, tc.salt, argon2MemoryKiB, argon2Time, argon2Threads, tc.keyLen)
			ok, rehash, err := verifyPassword(encoded, password)
			if err != nil {
				t.Fatalf("verifyPassword() error = %v", err)
			}
			if !ok || !rehash {
				t.Errorf("verifyPassword() = %v/%v, want true/true for a shorter salt or key", ok, rehash)
			}
		})
	}
}

func TestVerifyPasswordRejectsMalformedOrOutOfBoundsHashes(t *testing.T) {
	salt := bytes.Repeat([]byte{0x22}, argon2SaltLen)
	key := bytes.Repeat([]byte{0x33}, argon2KeyLen)
	validSalt := base64.RawStdEncoding.EncodeToString(salt)
	validKey := base64.RawStdEncoding.EncodeToString(key)
	validParams := fmt.Sprintf("m=%d,t=%d,p=%d", argon2MemoryKiB, argon2Time, argon2Threads)

	cases := []struct {
		name    string
		encoded string
	}{
		{name: "empty", encoded: ""},
		{name: "not PHC", encoded: "plaintext"},
		{name: "wrong scheme", encoded: "$argon2i$v=19$" + validParams + "$" + validSalt + "$" + validKey},
		{name: "wrong version", encoded: "$argon2id$v=16$" + validParams + "$" + validSalt + "$" + validKey},
		{name: "missing field", encoded: "$argon2id$v=19$" + validParams + "$" + validSalt},
		{name: "extra field", encoded: "$argon2id$v=19$" + validParams + "$" + validSalt + "$" + validKey + "$extra"},
		{name: "bad params order", encoded: "$argon2id$v=19$t=2,m=65536,p=1$" + validSalt + "$" + validKey},
		{name: "missing param", encoded: "$argon2id$v=19$m=65536,t=2$" + validSalt + "$" + validKey},
		{name: "bad param number", encoded: "$argon2id$v=19$m=65536,t=two,p=1$" + validSalt + "$" + validKey},
		{name: "zero threads", encoded: "$argon2id$v=19$m=65536,t=2,p=0$" + validSalt + "$" + validKey},
		{name: "zero time", encoded: "$argon2id$v=19$m=65536,t=0,p=1$" + validSalt + "$" + validKey},
		{name: "memory too small for threads", encoded: "$argon2id$v=19$m=8,t=2,p=2$" + validSalt + "$" + validKey},
		{name: "memory over bound", encoded: "$argon2id$v=19$m=" + strconv.FormatUint(uint64(maxArgon2MemoryKiB)+1, 10) + ",t=2,p=1$" + validSalt + "$" + validKey},
		{name: "time over bound", encoded: "$argon2id$v=19$m=65536,t=" + strconv.FormatUint(uint64(maxArgon2Time)+1, 10) + ",p=1$" + validSalt + "$" + validKey},
		{name: "threads over bound", encoded: "$argon2id$v=19$m=65536,t=2,p=" + strconv.FormatUint(uint64(maxArgon2Threads)+1, 10) + "$" + validSalt + "$" + validKey},
		{name: "padded salt", encoded: "$argon2id$v=19$" + validParams + "$" + base64.StdEncoding.EncodeToString(salt) + "$" + validKey},
		{name: "bad base64 salt", encoded: "$argon2id$v=19$" + validParams + "$not-base64!$" + validKey},
		{name: "salt too short", encoded: "$argon2id$v=19$" + validParams + "$" + base64.RawStdEncoding.EncodeToString(salt[:minSaltLen-1]) + "$" + validKey},
		{name: "salt too long", encoded: "$argon2id$v=19$" + validParams + "$" + base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, maxSaltLen+1)) + "$" + validKey},
		{name: "key too short", encoded: "$argon2id$v=19$" + validParams + "$" + validSalt + "$" + base64.RawStdEncoding.EncodeToString(key[:minKeyLen-1])},
		{name: "key too long", encoded: "$argon2id$v=19$" + validParams + "$" + validSalt + "$" + base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, maxKeyLen+1))},
		{name: "encoded too long", encoded: "$argon2id$v=19$" + validParams + "$" + strings.Repeat("A", maxPHCEncodedLength)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, rehash, err := verifyPassword(tc.encoded, "a long enough password")
			if err == nil {
				t.Fatalf("verifyPassword() error = nil (ok=%v rehash=%v), want a parse error", ok, rehash)
			}
			if ok || rehash {
				t.Errorf("verifyPassword() = %v/%v on a malformed hash, want false/false", ok, rehash)
			}
		})
	}
}

func TestDummyPasswordHashIsWellFormedAndNeverMatches(t *testing.T) {
	ok, rehash, err := verifyPassword(dummyPasswordHash, "any password that is long enough")
	if err != nil {
		t.Fatalf("verifyPassword(dummy) error = %v, want a well-formed dummy hash", err)
	}
	if ok {
		t.Error("verifyPassword(dummy) matched a password, want false")
	}
	if rehash {
		t.Error("dummy hash must use current parameters so it does not trigger a rehash")
	}
}

func TestHashPasswordUsesCurrentParametersThatDoNotRequireRehash(t *testing.T) {
	encoded, err := hashPassword("a long enough password")
	if err != nil {
		t.Fatalf("hashPassword() error = %v", err)
	}
	ok, rehash, err := verifyPassword(encoded, "a long enough password")
	if err != nil || !ok || rehash {
		t.Fatalf("verifyPassword(hashPassword()) = %v/%v/%v, want true/false/nil", ok, rehash, err)
	}
}
