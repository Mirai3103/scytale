package keyring

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/Mirai3103/scytale/internal/redact"
)

const (
	rootKeySize = 32
	kekIDInfo   = "scytale/v1/kek-id"
	kekIDPrefix = "local:"
	kekIDBytes  = 8
)

// ErrInvalidRootKey reports a Root Key that is not 32 bytes.
var ErrInvalidRootKey = errors.New("root key must be 32 bytes")

// RootKey is the instance-level key encryption key. Its bytes are unexported
// and every formatting or logging representation is redacted.
type RootKey struct {
	bytes [rootKeySize]byte
	kekID string
}

// NewRootKey parses 32 raw Root Key bytes and derives its kek_id.
//
// kek_id is "local:" followed by the lowercase hex encoding of 8 bytes from
// HKDF-SHA256 with the Root Key as input keying material, no salt, and the
// ASCII info "scytale/v1/kek-id". It is the deterministic fingerprint stored
// in every DEK row and named in a missing-key startup error; it is safe to
// log and never reveals Root Key bytes.
func NewRootKey(raw []byte) (RootKey, error) {
	if len(raw) != rootKeySize {
		return RootKey{}, ErrInvalidRootKey
	}
	var key RootKey
	copy(key.bytes[:], raw)
	fingerprint, err := hkdf.Key(sha256.New, key.bytes[:], nil, kekIDInfo, kekIDBytes)
	if err != nil {
		return RootKey{}, fmt.Errorf("derive Root Key fingerprint: %w", err)
	}
	key.kekID = kekIDPrefix + hex.EncodeToString(fingerprint)
	return key, nil
}

// KEKID returns the Root Key's deterministic fingerprint.
func (k RootKey) KEKID() string {
	return k.kekID
}

// String implements fmt.Stringer without revealing the Root Key.
func (RootKey) String() string {
	return redact.Redacted
}

// GoString implements fmt.GoStringer without revealing the Root Key.
func (RootKey) GoString() string {
	return redact.Redacted
}

// Format implements fmt.Formatter without revealing the Root Key.
func (RootKey) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redact.Redacted)
}

// LogValue implements slog.LogValuer without revealing the Root Key.
func (RootKey) LogValue() slog.Value {
	return slog.StringValue(redact.Redacted)
}

// GenerateRootKey returns a new Root Key in its canonical text form: the
// standard base64 encoding of 32 bytes from crypto/rand (44 characters,
// including padding). The value is accepted by both SCYTALE_ROOT_KEY and a
// SCYTALE_ROOT_KEY_FILE file.
func GenerateRootKey() (string, error) {
	raw := make([]byte, rootKeySize)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate Root Key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}
