package keyring_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/Mirai3103/scytale/internal/keyring"
	"github.com/Mirai3103/scytale/internal/keyring/aad"
)

// FuzzDecryptPayload checks that the payload envelope decoder never panics on
// arbitrary input and that any envelope it accepts satisfies the v1 layout and
// round-trips through EncryptPayload/DecryptPayload.
func FuzzDecryptPayload(f *testing.F) {
	fields := []aad.Field{aad.Text("system"), aad.Uint32(1), aad.Text("smtp-password")}
	for _, vector := range loadVectors(f) {
		if vector.Kind == "payload" {
			f.Add(vector.key(f), vector.envelope(f))
		}
	}
	for _, vector := range loadVectors(f) {
		if vector.Kind != "payload" {
			continue
		}
		key := vector.key(f)
		envelope := vector.envelope(f)
		f.Add(key, envelope[:len(envelope)-1])
		f.Add(key, append(bytes.Clone(envelope), 0x00))
		badVersion := bytes.Clone(envelope)
		badVersion[0] = 2
		f.Add(key, badVersion)
		f.Add(key, []byte(nil))
		f.Add([]byte("short key"), envelope)
		break
	}

	f.Fuzz(func(t *testing.T, key []byte, envelope []byte) {
		plaintext, version, err := keyring.DecryptPayload(key, envelope, fields...)
		if err != nil {
			return
		}
		if len(key) != 32 {
			t.Fatalf("decoded with a %d-byte key", len(key))
		}
		if envelope[0] != 1 {
			t.Fatalf("decoded a format_version %d envelope", envelope[0])
		}
		if got := binary.BigEndian.Uint32(envelope[1:5]); got != version {
			t.Fatalf("returned dek_version %d, header has %d", version, got)
		}
		reencrypted, err := keyring.EncryptPayload(key, version, plaintext, fields...)
		if err != nil {
			t.Fatalf("re-encrypt accepted plaintext: %v", err)
		}
		again, againVersion, err := keyring.DecryptPayload(key, reencrypted, fields...)
		if err != nil {
			t.Fatalf("decrypt re-encrypted plaintext: %v", err)
		}
		if againVersion != version || !bytes.Equal(again, plaintext) {
			t.Fatalf("round trip changed plaintext or version")
		}
	})
}

// FuzzUnwrapDEK checks that the wrapped-DEK decoder never panics on arbitrary
// input and that any envelope it accepts satisfies the v1 layout and
// round-trips through KeyWrapper.
func FuzzUnwrapDEK(f *testing.F) {
	rootKey := bytes.Repeat([]byte{0x51}, 32)
	for _, vector := range loadVectors(f) {
		if vector.Kind != "wrap" {
			continue
		}
		envelope := vector.envelope(f)
		f.Add(vector.key(f), envelope)
		f.Add(vector.key(f), envelope[:len(envelope)-1])
		f.Add(vector.key(f), append(bytes.Clone(envelope), 0x00))
		badVersion := bytes.Clone(envelope)
		badVersion[0] = 0
		f.Add(vector.key(f), badVersion)
		f.Add(vector.key(f), []byte(nil))
		f.Add(rootKey, envelope) // wrong key for the sample
		break
	}

	f.Fuzz(func(t *testing.T, rawRootKey []byte, envelope []byte) {
		if len(rawRootKey) != 32 {
			return
		}
		rootKey, err := keyring.NewRootKey(rawRootKey)
		if err != nil {
			t.Fatalf("NewRootKey(32 bytes): %v", err)
		}
		wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
		if err != nil {
			t.Fatalf("NewLocalKeyWrapper: %v", err)
		}
		if len(envelope) < 5 {
			// Deciding the version needs a header; the decoder must reject it.
			if _, err := wrapper.UnwrapDEK(context.Background(), rootKey.KEKID(), "system", 1, envelope); err == nil {
				t.Fatal("accepted an envelope shorter than its header")
			}
			return
		}
		version := binary.BigEndian.Uint32(envelope[1:5])
		dek, err := wrapper.UnwrapDEK(context.Background(), rootKey.KEKID(), "system", version, envelope)
		if err != nil {
			return
		}
		if len(dek) != 32 {
			t.Fatalf("unwrapped DEK has %d bytes, want 32", len(dek))
		}
		if envelope[0] != 1 {
			t.Fatalf("unwrapped a format_version %d envelope", envelope[0])
		}
		rewrapped, err := wrapper.WrapDEK(context.Background(), rootKey.KEKID(), "system", version, dek)
		if err != nil {
			t.Fatalf("re-wrap unwrapped DEK: %v", err)
		}
		again, err := wrapper.UnwrapDEK(context.Background(), rootKey.KEKID(), "system", version, rewrapped)
		if err != nil {
			t.Fatalf("unwrap re-wrapped DEK: %v", err)
		}
		if !bytes.Equal(again, dek) {
			t.Fatal("round trip changed the DEK")
		}
	})
}
