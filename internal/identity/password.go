package identity

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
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
)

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
