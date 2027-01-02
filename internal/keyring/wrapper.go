package keyring

import (
	"context"
	"crypto/rand"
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
type KeyWrapper interface {
	// CurrentKEKID returns the kek_id new DEKs are wrapped under.
	CurrentKEKID() string
	// WrapDEK wraps dek for purpose and dekVersion under kekID.
	WrapDEK(ctx context.Context, kekID, purpose string, dekVersion uint32, dek []byte) ([]byte, error)
	// UnwrapDEK unwraps a wrapped DEK for purpose and dekVersion under kekID.
	UnwrapDEK(ctx context.Context, kekID, purpose string, dekVersion uint32, wrapped []byte) ([]byte, error)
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
	if current.kekID == "" {
		return nil, ErrInvalidRootKey
	}
	wrapper := &LocalKeyWrapper{
		current: current.kekID,
		keys:    make(map[string]RootKey, 1+len(previous)),
	}
	wrapper.keys[current.kekID] = current
	for _, key := range previous {
		if key.kekID == "" {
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

// WrapDEK wraps dek under kekID with the wrapping domain's AAD fields:
// purpose, then dek_version.
func (w *LocalKeyWrapper) WrapDEK(_ context.Context, kekID, purpose string, dekVersion uint32, dek []byte) ([]byte, error) {
	key, ok := w.keys[kekID]
	if !ok {
		return nil, &MissingKeyError{KEKID: kekID}
	}
	if len(dek) != keySize {
		return nil, ErrInvalidDEK
	}
	wrapped, err := seal(key.bytes[:], wrapInfo, dekVersion, dek, wrapAAD(purpose, dekVersion), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("wrap DEK: %w", err)
	}
	return wrapped, nil
}

// UnwrapDEK unwraps wrapped under kekID. A wrong kek_id, a modified envelope,
// an AAD mismatch, or a payload envelope passed instead of a wrapped DEK all
// fail authentication.
func (w *LocalKeyWrapper) UnwrapDEK(_ context.Context, kekID, purpose string, dekVersion uint32, wrapped []byte) ([]byte, error) {
	key, ok := w.keys[kekID]
	if !ok {
		return nil, &MissingKeyError{KEKID: kekID}
	}
	dek, envelopeVersion, err := open(key.bytes[:], wrapInfo, wrapped, wrapAAD(purpose, dekVersion))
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

// wrapAAD is the fixed wrapping AAD field order: purpose, dek_version. Project
// DEKs add org_id and project_id between purpose and dek_version in milestone 2.
func wrapAAD(purpose string, dekVersion uint32) []aad.Field {
	return []aad.Field{aad.Text(purpose), aad.Uint32(dekVersion)}
}
