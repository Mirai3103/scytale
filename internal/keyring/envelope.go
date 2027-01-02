package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/Mirai3103/scytale/internal/keyring/aad"
)

const (
	formatVersion1 = byte(1)

	formatVersionOffset = 0
	dekVersionOffset    = 1
	saltOffset          = 5
	nonceOffset         = 37
	headerSize          = 49 // 1 + 4 + 32 + 12

	keySize   = 32
	saltSize  = 32
	nonceSize = 12
	tagSize   = 16

	minEnvelopeSize = headerSize + tagSize

	payloadInfo = "scytale/v1/payload"
)

// Envelope errors never include key material or plaintext.
var (
	// ErrInvalidEnvelope reports a truncated envelope.
	ErrInvalidEnvelope = errors.New("invalid envelope")
	// ErrUnsupportedFormatVersion reports an envelope whose format_version is
	// not 1.
	ErrUnsupportedFormatVersion = errors.New("unsupported envelope format version")
	// ErrDecrypt reports that envelope authentication failed.
	ErrDecrypt = errors.New("envelope authentication failed")
	// ErrInvalidKey reports a key that is not 32 bytes.
	ErrInvalidKey = errors.New("key must be 32 bytes")
)

// EncryptPayload encrypts plaintext under a Data Encryption Key using the v1
// payload domain and returns a version 1 envelope:
//
//	[format_version:1B][dek_version:4B][hkdf_salt:32B][gcm_nonce:12B][ciphertext+16B tag]
//
// Integers are big-endian. The per-encryption AES-256-GCM subkey is derived
// with HKDF-SHA256 over key and the random salt using the ASCII info
// "scytale/v1/payload". The 49-byte header is bound into the AAD together with
// fields, each length-prefixed by the aad package. dekVersion is stored in the
// header and is also the version the caller must supply when decrypting.
func EncryptPayload(key []byte, dekVersion uint32, plaintext []byte, fields ...aad.Field) ([]byte, error) {
	return seal(key, payloadInfo, dekVersion, plaintext, fields, rand.Reader)
}

// DecryptPayload authenticates and decrypts a payload envelope. It returns the
// plaintext and the dek_version from the envelope header. Changing any header
// byte, ciphertext byte, tag byte, AAD field or field order fails
// authentication. Unknown format versions are rejected before decryption.
func DecryptPayload(key []byte, envelope []byte, fields ...aad.Field) ([]byte, uint32, error) {
	return open(key, payloadInfo, envelope, fields)
}

// seal builds one envelope. random supplies the salt and nonce; production
// callers use crypto/rand.Reader and tests use a fixed reader only to generate
// permanent sample vectors.
func seal(key []byte, info string, dekVersion uint32, plaintext []byte, fields []aad.Field, random io.Reader) ([]byte, error) {
	if len(key) != keySize {
		return nil, ErrInvalidKey
	}
	var header [headerSize]byte
	header[formatVersionOffset] = formatVersion1
	binary.BigEndian.PutUint32(header[dekVersionOffset:saltOffset], dekVersion)
	if _, err := io.ReadFull(random, header[saltOffset:nonceOffset]); err != nil {
		return nil, fmt.Errorf("generate HKDF salt: %w", err)
	}
	if _, err := io.ReadFull(random, header[nonceOffset:headerSize]); err != nil {
		return nil, fmt.Errorf("generate GCM nonce: %w", err)
	}

	aead, err := newAEAD(key, header[saltOffset:nonceOffset], info)
	if err != nil {
		return nil, err
	}
	additionalData := aad.Encode(header[:], fields...)
	sealed := aead.Seal(nil, header[nonceOffset:headerSize], plaintext, additionalData)
	envelope := make([]byte, 0, headerSize+len(sealed))
	envelope = append(envelope, header[:]...)
	envelope = append(envelope, sealed...)
	return envelope, nil
}

// open authenticates and decrypts one envelope. It never panics on malformed
// input.
func open(key []byte, info string, envelope []byte, fields []aad.Field) ([]byte, uint32, error) {
	if len(key) != keySize {
		return nil, 0, ErrInvalidKey
	}
	if len(envelope) < minEnvelopeSize {
		return nil, 0, ErrInvalidEnvelope
	}
	if version := envelope[formatVersionOffset]; version != formatVersion1 {
		return nil, 0, fmt.Errorf("%w: %d", ErrUnsupportedFormatVersion, version)
	}
	dekVersion := binary.BigEndian.Uint32(envelope[dekVersionOffset:saltOffset])
	header := envelope[:headerSize]
	aead, err := newAEAD(key, header[saltOffset:nonceOffset], info)
	if err != nil {
		return nil, 0, err
	}
	additionalData := aad.Encode(header, fields...)
	plaintext, err := aead.Open(nil, header[nonceOffset:headerSize], envelope[headerSize:], additionalData)
	if err != nil {
		return nil, 0, ErrDecrypt
	}
	return plaintext, dekVersion, nil
}

// newAEAD derives a one-time 256-bit AES-GCM key for one envelope.
func newAEAD(key, salt []byte, info string) (cipher.AEAD, error) {
	subkey, err := hkdf.Key(sha256.New, key, salt, info, keySize)
	if err != nil {
		return nil, fmt.Errorf("derive encryption subkey: %w", err)
	}
	defer clear(subkey)
	block, err := aes.NewCipher(subkey)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create AES-GCM: %w", err)
	}
	return aead, nil
}
