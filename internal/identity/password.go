package identity

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	// PasswordMinLength and PasswordMaxLength bound a password in Unicode
	// characters (#35). Passwords are never trimmed.
	PasswordMinLength = 12
	PasswordMaxLength = 128

	// Argon2id parameters (#35, #23): 64 MiB memory, 2 iterations, 1 thread,
	// with a 16-byte salt and a 32-byte key stored in PHC format.
	argon2MemoryKiB = 64 * 1024
	argon2Time      = 2
	argon2Threads   = 1
	argon2SaltLen   = 16
	argon2KeyLen    = 32

	// Bounds for parsing a stored PHC string. A hash written by this server
	// stays well inside them; a corrupt or tampered row cannot make the
	// verifier allocate unlimited memory, spin unlimited iterations or decode
	// an unbounded string.
	maxPHCEncodedLength = 512
	maxArgon2MemoryKiB  = 512 * 1024
	maxArgon2Time       = 16
	maxArgon2Threads    = 16
	minSaltLen          = 8
	maxSaltLen          = 64
	minKeyLen           = 16
	maxKeyLen           = 64
	minArgon2MemoryKiB  = 8
)

// dummyPasswordHash is a well-formed Argon2id PHC hash using the current
// parameters. Verifying an unknown email against it performs the same work as
// verifying a real User, so response timing does not reveal whether the
// account exists, and it never matches a password.
var dummyPasswordHash = func() string {
	salt := make([]byte, argon2SaltLen)
	key := make([]byte, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2MemoryKiB, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
}()

// Password rule errors name the rule a rejected password broke. They never
// include the submitted value.
var (
	ErrPasswordTooShort         = fmt.Errorf("password must be at least %d characters", PasswordMinLength)
	ErrPasswordTooLong          = fmt.Errorf("password must be at most %d characters", PasswordMaxLength)
	ErrPasswordControlCharacter = errors.New("password must not contain control characters")
	ErrPasswordInvalidUTF8      = errors.New("password must be valid UTF-8")
)

// ValidatePassword reports whether password satisfies the password policy:
// 12-128 Unicode characters with no control characters. Surrounding whitespace
// is part of the password and is never trimmed.
func ValidatePassword(password string) error {
	// A valid password is at most PasswordMaxLength runes of at most 4 UTF-8
	// bytes each. Checking the byte length first makes an oversized input
	// deterministically TooLong even when a bounded read cut it mid-sequence.
	if len(password) > PasswordMaxLength*utf8.UTFMax {
		return ErrPasswordTooLong
	}
	if !utf8.ValidString(password) {
		return ErrPasswordInvalidUTF8
	}
	length := utf8.RuneCountInString(password)
	if length < PasswordMinLength {
		return ErrPasswordTooShort
	}
	if length > PasswordMaxLength {
		return ErrPasswordTooLong
	}
	for _, r := range password {
		if unicode.IsControl(r) {
			return ErrPasswordControlCharacter
		}
	}
	return nil
}

// hashPassword validates password and returns its Argon2id hash in PHC string
// format:
//
//	$argon2id$v=19$m=65536,t=2,p=1$<salt>$<hash>
//
// The salt is 16 random bytes and the key 32 bytes, both in unpadded standard
// base64 (PHC B64). The password is hashed exactly as given. It stays
// unexported until the sign-in flow adds its concurrency limiter and context.
func hashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)
	encoded := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2MemoryKiB, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
	return encoded, nil
}

// storedPasswordHash is a parsed Argon2id PHC string.
type storedPasswordHash struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

// parsePasswordHash parses an Argon2id PHC string within the verifier's bounds.
// Every failure is a fixed message that never includes any part of the input.
func parsePasswordHash(encoded string) (storedPasswordHash, error) {
	if encoded == "" || len(encoded) > maxPHCEncodedLength {
		return storedPasswordHash{}, errors.New("password hash is malformed")
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return storedPasswordHash{}, errors.New("password hash is malformed")
	}
	versionText, ok := strings.CutPrefix(parts[2], "v=")
	if !ok {
		return storedPasswordHash{}, errors.New("password hash version is missing")
	}
	version, err := strconv.Atoi(versionText)
	if err != nil || version != argon2.Version {
		return storedPasswordHash{}, errors.New("password hash version is unsupported")
	}
	params := strings.Split(parts[3], ",")
	if len(params) != 3 {
		return storedPasswordHash{}, errors.New("password hash parameters are malformed")
	}
	memory, ok := parsePHCParam(params[0], "m=")
	if !ok {
		return storedPasswordHash{}, errors.New("password hash memory parameter is invalid")
	}
	iterations, ok := parsePHCParam(params[1], "t=")
	if !ok {
		return storedPasswordHash{}, errors.New("password hash time parameter is invalid")
	}
	threads, ok := parsePHCParam(params[2], "p=")
	if !ok {
		return storedPasswordHash{}, errors.New("password hash thread parameter is invalid")
	}
	if memory > maxArgon2MemoryKiB || iterations < 1 || iterations > maxArgon2Time || threads < 1 || threads > maxArgon2Threads {
		return storedPasswordHash{}, errors.New("password hash parameters are out of bounds")
	}
	if memory < minArgon2MemoryKiB || memory < 8*threads {
		return storedPasswordHash{}, errors.New("password hash memory parameter is out of bounds")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < minSaltLen || len(salt) > maxSaltLen {
		return storedPasswordHash{}, errors.New("password hash salt is invalid")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < minKeyLen || len(key) > maxKeyLen {
		return storedPasswordHash{}, errors.New("password hash key is invalid")
	}
	return storedPasswordHash{
		memory:  uint32(memory),
		time:    uint32(iterations),
		threads: uint8(threads),
		salt:    salt,
		key:     key,
	}, nil
}

// parsePHCParam parses one "name=value" PHC parameter with its expected prefix.
func parsePHCParam(raw, prefix string) (uint32, bool) {
	value, ok := strings.CutPrefix(raw, prefix)
	if !ok || value == "" {
		return 0, false
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(parsed), true
}

// verifyPassword checks password against an Argon2id PHC hash in constant time
// and reports whether the stored parameters are below the current ones and the
// hash should be replaced on a successful login. A parse error means the
// stored hash cannot be used; callers must treat it as a failed verification.
func verifyPassword(encoded, password string) (ok bool, rehash bool, err error) {
	stored, err := parsePasswordHash(encoded)
	if err != nil {
		return false, false, err
	}
	keyLen := uint32(len(stored.key)) //nolint:gosec // key length is bounded by maxKeyLen
	derived := argon2.IDKey([]byte(password), stored.salt, stored.time, stored.memory, stored.threads, keyLen)
	if subtle.ConstantTimeCompare(derived, stored.key) != 1 {
		return false, false, nil
	}
	return true, passwordHashNeedsRehash(stored), nil
}

// passwordHashNeedsRehash reports whether the stored hash uses parameters below
// the current ones or a shorter salt or key than the current parameters
// produce. Only increased parameters trigger a rehash on login.
func passwordHashNeedsRehash(stored storedPasswordHash) bool {
	return stored.memory < argon2MemoryKiB ||
		stored.time < argon2Time ||
		stored.threads < argon2Threads ||
		len(stored.salt) < argon2SaltLen ||
		len(stored.key) < argon2KeyLen
}
