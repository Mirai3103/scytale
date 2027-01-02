package keyring_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/keyring"
	"github.com/Mirai3103/scytale/internal/keyring/aad"
)

// The vectors in testdata/v1_vectors.json are permanent. Each was produced
// once by sealing the plaintext with the version 1 layout using the exact
// inputs recorded beside it in the file:
//
//   - payload-hello: key_hex
//     101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f,
//     dek_version 7, salt_hex
//     000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f,
//     nonce_hex 202122232425262728292a2b, plaintext_hex
//     68656c6c6f2073637974616c65 ("hello scytale"), aad_fields
//     Text("system"), Uint32(1), Text("smtp-password"), HKDF info
//     "scytale/v1/payload".
//   - payload-empty: key_hex
//     303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f,
//     dek_version 1, salt_hex aa*32, nonce_hex bb*12, empty plaintext,
//     aad_fields Text("system"), HKDF info "scytale/v1/payload".
//   - wrap-system-dek: root key_hex
//     505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f
//     (kek_id local:3be6e0f5f7ca1401), purpose "system", dek_version 1,
//     salt_hex cc*32, nonce_hex dd*12, plaintext_hex
//     707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f,
//     aad_fields Text("system"), Uint32(1), HKDF info "scytale/v1/wrap".
//
// Generation used AES-256-GCM with the recorded fixed salt and nonce, the
// HKDF-SHA256 subkey and AAD = aad.Encode(37-byte prefix, fields...). The
// 37-byte prefix is [format_version][dek_version BE][hkdf_salt]; the recorded
// nonce is appended next, so the envelope is
// [01][dek_version BE][salt][nonce][ciphertext+16B tag]. Production sealing
// uses cipher.NewGCMWithRandomNonce with the same 37-byte prefix as dst, which
// yields prefix || random nonce || ciphertext+tag; its Open extracts and
// authenticates that nonce. The recorded nonces make these permanent samples
// deterministic while producing the same ciphertext and tag for that nonce.
// Never regenerate these vectors after merge: v1 is a permanent on-disk
// format.

type vectorField struct {
	Type   string  `json:"type"`
	Text   string  `json:"text,omitempty"`
	Uint32 *uint32 `json:"uint32,omitempty"`
}

type envelopeVector struct {
	Name          string        `json:"name"`
	Kind          string        `json:"kind"`
	KeyHex        string        `json:"key_hex"`
	KEKID         string        `json:"kek_id,omitempty"`
	Purpose       string        `json:"purpose,omitempty"`
	DEKVersion    uint32        `json:"dek_version"`
	FormatVersion int           `json:"format_version"`
	SaltHex       string        `json:"salt_hex"`
	NonceHex      string        `json:"nonce_hex"`
	PlaintextHex  string        `json:"plaintext_hex"`
	AADFields     []vectorField `json:"aad_fields"`
	EnvelopeHex   string        `json:"envelope_hex"`
}

type vectorFile struct {
	Vectors []envelopeVector `json:"vectors"`
}

func loadVectors(tb testing.TB) []envelopeVector {
	tb.Helper()
	data, err := os.ReadFile("testdata/v1_vectors.json")
	if err != nil {
		tb.Fatalf("read v1 vectors: %v", err)
	}
	var file vectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		tb.Fatalf("decode v1 vectors: %v", err)
	}
	if len(file.Vectors) == 0 {
		tb.Fatal("v1 vectors file has no vectors")
	}
	return file.Vectors
}

func mustHex(tb testing.TB, value string) []byte {
	tb.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		tb.Fatalf("decode hex %q: %v", value, err)
	}
	return decoded
}

func (v envelopeVector) key(tb testing.TB) []byte {
	tb.Helper()
	return mustHex(tb, v.KeyHex)
}

func (v envelopeVector) envelope(tb testing.TB) []byte {
	tb.Helper()
	return mustHex(tb, v.EnvelopeHex)
}

func (v envelopeVector) plaintext(tb testing.TB) []byte {
	tb.Helper()
	return mustHex(tb, v.PlaintextHex)
}

func (v envelopeVector) fields(tb testing.TB) []aad.Field {
	tb.Helper()
	return fieldsFromSpec(tb, v.AADFields)
}

func fieldsFromSpec(tb testing.TB, specs []vectorField) []aad.Field {
	tb.Helper()
	fields := make([]aad.Field, 0, len(specs))
	for _, spec := range specs {
		switch spec.Type {
		case "text":
			fields = append(fields, aad.Text(spec.Text))
		case "uint32":
			if spec.Uint32 == nil {
				tb.Fatalf("uint32 field %+v has no value", spec)
			}
			fields = append(fields, aad.Uint32(*spec.Uint32))
		default:
			tb.Fatalf("unknown vector field type %q", spec.Type)
		}
	}
	return fields
}

// decrypt applies the operation the vector was produced for: payload vectors
// use DecryptPayload and wrap vectors unwrap through KeyWrapper.
func (v envelopeVector) decrypt(tb testing.TB, key, envelope []byte, fields []aad.Field) ([]byte, uint32, error) {
	tb.Helper()
	if v.Kind == "payload" {
		return keyring.DecryptPayload(key, envelope, fields...)
	}
	rootKey, err := keyring.NewRootKey(key)
	if err != nil {
		tb.Fatalf("NewRootKey: %v", err)
	}
	wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
	if err != nil {
		tb.Fatalf("NewLocalKeyWrapper: %v", err)
	}
	dek, err := wrapper.UnwrapDEK(context.Background(), envelope, rootKey.KEKID(), v.DEKVersion, fields...)
	return dek, v.DEKVersion, err
}

func TestPermanentV1VectorsDecrypt(t *testing.T) {
	t.Parallel()
	for _, vector := range loadVectors(t) {
		t.Run(vector.Name, func(t *testing.T) {
			t.Parallel()
			if vector.FormatVersion != 1 {
				t.Fatalf("vector format_version = %d, want 1", vector.FormatVersion)
			}
			envelope := vector.envelope(t)
			key := vector.key(t)
			fields := vector.fields(t)
			plaintext := vector.plaintext(t)

			if len(envelope) < 65 {
				t.Fatalf("vector envelope is %d bytes, shorter than 65", len(envelope))
			}
			if got := envelope[0]; got != 1 {
				t.Errorf("format_version byte = %d, want 1", got)
			}
			if got := binary.BigEndian.Uint32(envelope[1:5]); got != vector.DEKVersion {
				t.Errorf("dek_version = %d, want %d", got, vector.DEKVersion)
			}
			if got := hex.EncodeToString(envelope[5:37]); got != vector.SaltHex {
				t.Errorf("salt = %s, want %s", got, vector.SaltHex)
			}
			if got := hex.EncodeToString(envelope[37:49]); got != vector.NonceHex {
				t.Errorf("nonce = %s, want %s", got, vector.NonceHex)
			}
			if got := len(envelope) - 49; got != len(plaintext)+16 {
				t.Errorf("ciphertext+tag length = %d, want %d", got, len(plaintext)+16)
			}
			if vector.Kind == "wrap" {
				rootKey, err := keyring.NewRootKey(key)
				if err != nil {
					t.Fatalf("NewRootKey: %v", err)
				}
				if got := rootKey.KEKID(); got != vector.KEKID {
					t.Errorf("kek_id = %q, want permanent %q", got, vector.KEKID)
				}
			}

			got, version, err := vector.decrypt(t, key, envelope, fields)
			if err != nil {
				t.Fatalf("decrypt v1 sample: %v", err)
			}
			if version != vector.DEKVersion {
				t.Errorf("decrypted dek_version = %d, want %d", version, vector.DEKVersion)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("decrypted plaintext = %x, want %x", got, plaintext)
			}
		})
	}
}

func TestPermanentV1VectorsRejectEveryTamperedByte(t *testing.T) {
	t.Parallel()
	for _, vector := range loadVectors(t) {
		t.Run(vector.Name, func(t *testing.T) {
			t.Parallel()
			envelope := vector.envelope(t)
			key := vector.key(t)
			fields := vector.fields(t)
			for i := range envelope {
				tampered := bytes.Clone(envelope)
				tampered[i] ^= 0x01
				if _, _, err := vector.decrypt(t, key, tampered, fields); err == nil {
					t.Fatalf("envelope byte %d (%s) accepts tampering", i, envelopePart(i, len(envelope)))
				}
			}
			truncated := bytes.Clone(envelope)
			if _, _, err := vector.decrypt(t, key, truncated[:len(truncated)-1], fields); err == nil {
				t.Fatal("truncated envelope decrypted")
			}
			extended := append(bytes.Clone(envelope), 0x00)
			if _, _, err := vector.decrypt(t, key, extended, fields); err == nil {
				t.Fatal("extended envelope decrypted")
			}
			for _, badVersion := range []byte{0, 2, 0xff} {
				bad := bytes.Clone(envelope)
				bad[0] = badVersion
				if _, _, err := vector.decrypt(t, key, bad, fields); err == nil {
					t.Fatalf("format_version %d accepted", badVersion)
				}
			}
		})
	}
}

func envelopePart(index, envelopeLen int) string {
	switch {
	case index == 0:
		return "format_version"
	case index < 5:
		return "dek_version"
	case index < 37:
		return "hkdf_salt"
	case index < 49:
		return "gcm_nonce"
	case index < envelopeLen-16:
		return "ciphertext"
	default:
		return "tag"
	}
}

func TestPermanentV1VectorsRejectEveryAADChange(t *testing.T) {
	t.Parallel()
	for _, vector := range loadVectors(t) {
		if vector.Kind != "payload" {
			// Wrapping AAD fields are purpose and dek_version; their changes
			// are covered by TestPermanentV1WrappingVectorRejectsOtherPurposeOrVersion.
			continue
		}
		t.Run(vector.Name, func(t *testing.T) {
			t.Parallel()
			envelope := vector.envelope(t)
			key := vector.key(t)
			specs := vector.AADFields
			fields := fieldsFromSpec(t, specs)
			if len(fields) == 0 {
				t.Fatal("vector has no AAD fields")
			}

			for i, spec := range specs {
				mutated := fieldsFromSpec(t, specs)
				switch spec.Type {
				case "text":
					mutated[i] = aad.Text(spec.Text + "x")
				case "uint32":
					mutated[i] = aad.Uint32(*spec.Uint32 + 1)
				}
				if _, _, err := vector.decrypt(t, key, envelope, mutated); err == nil {
					t.Fatalf("changing AAD field %d (%+v) still authenticated", i, spec)
				}
			}

			for i := range specs {
				mutated := append([]vectorField(nil), specs[:i]...)
				mutated = append(mutated, specs[i+1:]...)
				if _, _, err := vector.decrypt(t, key, envelope, fieldsFromSpec(t, mutated)); err == nil {
					t.Fatalf("dropping AAD field %d still authenticated", i)
				}
			}

			reversed := make([]vectorField, len(specs))
			for i, spec := range specs {
				reversed[len(specs)-1-i] = spec
			}
			if len(specs) > 1 {
				if _, _, err := vector.decrypt(t, key, envelope, fieldsFromSpec(t, reversed)); err == nil {
					t.Fatal("reordering AAD fields still authenticated")
				}
			}

			extra := append(append([]aad.Field(nil), fields...), aad.Text("extra"))
			if _, _, err := vector.decrypt(t, key, envelope, extra); err == nil {
				t.Fatal("adding an AAD field still authenticated")
			}
		})
	}
}

func TestPermanentV1WrappingVectorRejectsOtherPurposeOrVersion(t *testing.T) {
	t.Parallel()
	for _, vector := range loadVectors(t) {
		if vector.Kind != "wrap" {
			continue
		}
		rootKey, err := keyring.NewRootKey(vector.key(t))
		if err != nil {
			t.Fatalf("NewRootKey: %v", err)
		}
		wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
		if err != nil {
			t.Fatalf("NewLocalKeyWrapper: %v", err)
		}
		envelope := vector.envelope(t)
		otherPurpose := []aad.Field{aad.Text("project"), aad.Uint32(vector.DEKVersion)}
		if _, err := wrapper.UnwrapDEK(context.Background(), envelope, rootKey.KEKID(), vector.DEKVersion, otherPurpose...); err == nil {
			t.Fatal("wrapped DEK unwrapped under a different purpose")
		}
		otherVersion := vector.DEKVersion + 1
		if _, err := wrapper.UnwrapDEK(context.Background(), envelope, rootKey.KEKID(), otherVersion, wrapFields(vector.Purpose, otherVersion)...); err == nil {
			t.Fatal("wrapped DEK unwrapped under a different dek_version")
		}
	}
}

func TestEnvelopeRoundTripAndLayout(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x42}, 32)
	fields := []aad.Field{aad.Text("system"), aad.Uint32(3)}
	envelope, err := keyring.EncryptPayload(key, 3, []byte("payload"), fields...)
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}
	if envelope[0] != 1 {
		t.Errorf("format_version = %d, want 1", envelope[0])
	}
	if got := binary.BigEndian.Uint32(envelope[1:5]); got != 3 {
		t.Errorf("dek_version = %d, want 3", got)
	}
	if got := len(envelope); got != 49+len("payload")+16 {
		t.Errorf("envelope length = %d, want %d", got, 49+len("payload")+16)
	}
	second, err := keyring.EncryptPayload(key, 3, []byte("payload"), fields...)
	if err != nil {
		t.Fatalf("second EncryptPayload: %v", err)
	}
	if bytes.Equal(envelope, second) {
		t.Fatal("two encryptions of the same plaintext produced the same envelope")
	}
	plaintext, version, err := keyring.DecryptPayload(key, envelope, fields...)
	if err != nil {
		t.Fatalf("DecryptPayload: %v", err)
	}
	if version != 3 || string(plaintext) != "payload" {
		t.Errorf("DecryptPayload = %q, version %d; want payload, 3", plaintext, version)
	}
}

func TestEmptyPlaintextRoundTrips(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x17}, 32)
	envelope, err := keyring.EncryptPayload(key, 1, nil)
	if err != nil {
		t.Fatalf("EncryptPayload(nil): %v", err)
	}
	if len(envelope) != 49+16 {
		t.Fatalf("empty-plaintext envelope length = %d, want 65", len(envelope))
	}
	plaintext, _, err := keyring.DecryptPayload(key, envelope)
	if err != nil {
		t.Fatalf("DecryptPayload(empty): %v", err)
	}
	if len(plaintext) != 0 {
		t.Errorf("decrypted plaintext = %x, want empty", plaintext)
	}
}

func TestPayloadAndWrappingUseDifferentHKDFInfo(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x5a}, 32)
	rootKey, err := keyring.NewRootKey(key)
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
	if err != nil {
		t.Fatalf("NewLocalKeyWrapper: %v", err)
	}
	fields := []aad.Field{aad.Text("system"), aad.Uint32(1)}

	payloadEnvelope, err := keyring.EncryptPayload(key, 1, make([]byte, 32), fields...)
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}
	if _, err := wrapper.UnwrapDEK(context.Background(), payloadEnvelope, rootKey.KEKID(), 1, fields...); err == nil {
		t.Fatal("payload envelope unwrapped as a wrapped DEK")
	}

	dek := bytes.Repeat([]byte{0x33}, 32)
	wrapped, err := wrapper.WrapDEK(context.Background(), dek, rootKey.KEKID(), 1, fields...)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if _, _, err := keyring.DecryptPayload(key, wrapped, fields...); err == nil {
		t.Fatal("wrapped DEK envelope decrypted as a payload")
	}
}

func TestDecryptRejectsInvalidEnvelopes(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x6b}, 32)
	fields := []aad.Field{aad.Text("system")}
	valid, err := keyring.EncryptPayload(key, 1, []byte("plaintext"), fields...)
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}

	tests := []struct {
		name     string
		key      []byte
		envelope []byte
		wantErr  error
	}{
		{"nil", key, nil, keyring.ErrInvalidEnvelope},
		{"short header", key, valid[:48], keyring.ErrInvalidEnvelope},
		{"tag missing", key, valid[:len(valid)-16], keyring.ErrInvalidEnvelope},
		{"truncated", key, valid[:len(valid)-1], keyring.ErrDecrypt},
		{"extended", key, append(bytes.Clone(valid), 0x00), keyring.ErrDecrypt},
		{"bad version 0", key, append([]byte{0}, valid[1:]...), keyring.ErrUnsupportedFormatVersion},
		{"bad version 2", key, append([]byte{2}, valid[1:]...), keyring.ErrUnsupportedFormatVersion},
		{"bad tag", key, flipLastByte(valid), keyring.ErrDecrypt},
		{"wrong key", bytes.Repeat([]byte{0x6c}, 32), valid, keyring.ErrDecrypt},
		{"short key", key[:31], valid, keyring.ErrInvalidKey},
		{"long key", append(bytes.Clone(key), 0x00), valid, keyring.ErrInvalidKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := keyring.DecryptPayload(tc.key, tc.envelope, fields...); !errors.Is(err, tc.wantErr) {
				t.Errorf("DecryptPayload error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func flipLastByte(input []byte) []byte {
	mutated := bytes.Clone(input)
	mutated[len(mutated)-1] ^= 0x01
	return mutated
}

func TestPayloadAADLengthPrefixDisambiguation(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x11}, 32)
	envelope, err := keyring.EncryptPayload(key, 1, []byte("value"), aad.Text("a"), aad.Text("bc"))
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}
	if _, _, err := keyring.DecryptPayload(key, envelope, aad.Text("ab"), aad.Text("c")); err == nil {
		t.Fatal("decrypted with a different field split of the same concatenated text")
	}
}

func TestEnvelopeErrorsDoNotEchoEnvelopeBytes(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x99}, 32)
	envelope, err := keyring.EncryptPayload(key, 1, []byte("secret plaintext"))
	if err != nil {
		t.Fatalf("EncryptPayload: %v", err)
	}
	_, _, err = keyring.DecryptPayload(bytes.Repeat([]byte{0x98}, 32), envelope)
	if err == nil {
		t.Fatal("wrong key decrypted")
	}
	for _, forbidden := range []string{hex.EncodeToString(envelope), "secret plaintext"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Errorf("error %q leaks envelope or plaintext", err.Error())
		}
	}
}
