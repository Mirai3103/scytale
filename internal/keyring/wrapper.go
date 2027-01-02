package keyring

import (
	"context"
	"errors"
	"fmt"

	"github.com/Mirai3103/scytale/internal/keyring/aad"
)

const wrapInfo = "scytale/v1/wrap"

// ErrInvalidDEK reports a DEK that is not 32 bytes.
var ErrInvalidDEK = errors.New("DEK must be 32 bytes")

// KeyWrapper wraps and unwraps Data Encryption Keys. Keys are looked up by
// kek_id, the Root Key's deterministic fingerprint, so adding a previous Root
// Key during rotation changes no stored data. The local implementation uses
// Root Key bytes directly; an external KMS can implement the same interface.
//
// WrapDEK and UnwrapDEK take the ordered wrapping AAD fields from their
// caller; the keyring service builds purpose and dek_version now and adds
// org_id and project_id for Project DEKs later. The local implementation binds
// the 37-byte envelope header prefix plus those fields, and an external KMS
// provider receives the same AAD context.
type KeyWrapper interface {
	// CurrentKEKID returns the kek_id new DEKs are wrapped under.
	CurrentKEKID() string
	// HasKey reports whether a key with kekID is held by the keyring.
	HasKey(kekID string) bool
	// WrapDEK wraps dek under kekID with dekVersion and the caller's ordered
	// wrapping AAD fields.
	WrapDEK(ctx context.Context, dek []byte, kekID string, dekVersion uint32, fields ...aad.Field) ([]byte, error)
	// UnwrapDEK unwraps wrapped under kekID with dekVersion and the caller's
	// ordered wrapping AAD fields.
	UnwrapDEK(ctx context.Context, wrapped []byte, kekID string, dekVersion uint32, fields ...aad.Field) ([]byte, error)
}

// MissingKeyError reports that no Root Key in the keyring has the kek_id a DEK
// row requires. It names only the fingerprint, never key material.
type MissingKeyError struct {
	KEKID string
}

func (e *MissingKeyError) Error() string {
	return "no Root Key held for kek_id " + e.KEKID
}

// LocalKeyWrapper implements KeyWrapper with the Root Keys held in memory.
type LocalKeyWrapper struct {
	current string
	keys    map[string]RootKey
}

// NewLocalKeyWrapper returns a KeyWrapper holding current and, during Root
// Key rotation, the previous Root Keys.
func NewLocalKeyWrapper(current RootKey, previous ...RootKey) (*LocalKeyWrapper, error) {
	if current.kekID == "" || current.bytes == nil {
		return nil, ErrInvalidRootKey
	}
	wrapper := &LocalKeyWrapper{
		current: current.kekID,
		keys:    make(map[string]RootKey, 1+len(previous)),
	}
	wrapper.keys[current.kekID] = current
	for _, key := range previous {
		if key.kekID == "" || key.bytes == nil {
			return nil, ErrInvalidRootKey
		}
		if _, exists := wrapper.keys[key.kekID]; exists {
			continue
		}
		wrapper.keys[key.kekID] = key
	}
	return wrapper, nil
}

// CurrentKEKID returns the kek_id new DEKs are wrapped under.
func (w *LocalKeyWrapper) CurrentKEKID() string {
	return w.current
}

// HasKey reports whether a Root Key with kekID is held in memory.
func (w *LocalKeyWrapper) HasKey(kekID string) bool {
	_, ok := w.keys[kekID]
	return ok
}

// WrapDEK wraps dek under kekID with the caller's ordered wrapping AAD fields.
func (w *LocalKeyWrapper) WrapDEK(_ context.Context, dek []byte, kekID string, dekVersion uint32, fields ...aad.Field) ([]byte, error) {
	key, ok := w.keys[kekID]
	if !ok {
		return nil, &MissingKeyError{KEKID: kekID}
	}
	if len(dek) != keySize {
		return nil, ErrInvalidDEK
	}
	wrapped, err := seal(key.bytes[:], wrapInfo, dekVersion, dek, fields)
	if err != nil {
		return nil, fmt.Errorf("wrap DEK: %w", err)
	}
	return wrapped, nil
}

// UnwrapDEK unwraps wrapped under kekID using the caller's ordered wrapping
// AAD fields. A wrong kek_id, a modified envelope, an AAD mismatch, or a
// payload envelope passed instead of a wrapped DEK all fail authentication.
func (w *LocalKeyWrapper) UnwrapDEK(_ context.Context, wrapped []byte, kekID string, dekVersion uint32, fields ...aad.Field) ([]byte, error) {
	key, ok := w.keys[kekID]
	if !ok {
		return nil, &MissingKeyError{KEKID: kekID}
	}
	dek, envelopeVersion, err := open(key.bytes[:], wrapInfo, wrapped, fields)
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK: %w", err)
	}
	if envelopeVersion != dekVersion {
		return nil, ErrInvalidDEK
	}
	if len(dek) != keySize {
		return nil, ErrInvalidDEK
	}
	return dek, nil
}
