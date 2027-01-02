package keyring_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/keyring"
)

// FuzzDecryptPayload checks that the payload envelope decoder never panics on
// arbitrary input and that any envelope it accepts satisfies the v1 layout and
// round-trips through EncryptPayload/DecryptPayload.
func FuzzDecryptPayload(f *testing.F) {
	fields := payloadHelloFields()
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
			if _, err := wrapper.UnwrapDEK(context.Background(), envelope, rootKey.KEKID(), 1, systemWrapFields(1)...); err == nil {
				t.Fatal("accepted an envelope shorter than its header")
			}
			return
		}
		version := binary.BigEndian.Uint32(envelope[1:5])
		fields := systemWrapFields(version)
		dek, err := wrapper.UnwrapDEK(context.Background(), envelope, rootKey.KEKID(), version, fields...)
		if err != nil {
			return
		}
		if len(dek) != 32 {
			t.Fatalf("unwrapped DEK has %d bytes, want 32", len(dek))
		}
		if envelope[0] != 1 {
			t.Fatalf("unwrapped a format_version %d envelope", envelope[0])
		}
		rewrapped, err := wrapper.WrapDEK(context.Background(), dek, rootKey.KEKID(), version, fields...)
		if err != nil {
			t.Fatalf("re-wrap unwrapped DEK: %v", err)
		}
		again, err := wrapper.UnwrapDEK(context.Background(), rewrapped, rootKey.KEKID(), version, fields...)
		if err != nil {
			t.Fatalf("unwrap re-wrapped DEK: %v", err)
		}
		if !bytes.Equal(again, dek) {
			t.Fatal("round trip changed the DEK")
		}
	})
}

type fuzzCorpusEntry struct {
	name   string
	inputs [][]byte
}

func loadFuzzCorpus(t *testing.T, target string) []fuzzCorpusEntry {
	t.Helper()
	dir := filepath.Join("testdata", "fuzz", target)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s corpus: %v", target, err)
	}
	var out []fuzzCorpusEntry
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name())) //nolint:gosec // reads committed fuzz corpus files from testdata
		if err != nil {
			t.Fatalf("read %s/%s: %v", target, entry.Name(), err)
		}
		lines := strings.Split(strings.TrimRight(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n"), "\n")
		if len(lines) < 2 || lines[0] != "go test fuzz v1" {
			t.Fatalf("%s/%s is not a go test fuzz v1 corpus file", target, entry.Name())
		}
		inputs := make([][]byte, 0, len(lines)-1)
		for _, line := range lines[1:] {
			if !strings.HasPrefix(line, "[]byte(") || !strings.HasSuffix(line, ")") {
				t.Fatalf("%s/%s has unsupported corpus input %q", target, entry.Name(), line)
			}
			literal := line[len("[]byte(") : len(line)-1]
			decoded, err := strconv.Unquote(literal)
			if err != nil {
				t.Fatalf("%s/%s has invalid []byte literal: %v", target, entry.Name(), err)
			}
			inputs = append(inputs, []byte(decoded))
		}
		out = append(out, fuzzCorpusEntry{name: entry.Name(), inputs: inputs})
	}
	return out
}

func vectorForTest(t *testing.T, name string) envelopeVector {
	t.Helper()
	for _, vector := range loadVectors(t) {
		if vector.Name == name {
			return vector
		}
	}
	t.Fatalf("v1 vectors have no %q vector", name)
	return envelopeVector{}
}

func TestCommittedFuzzCorpusReachesValidDecryptPaths(t *testing.T) {
	t.Parallel()
	hello := vectorForTest(t, "payload-hello")
	payloadExpectations := map[string]error{
		"valid-payload-hello": nil,
		"bad-tag":             keyring.ErrDecrypt,
		"bad-version":         keyring.ErrUnsupportedFormatVersion,
		"empty":               keyring.ErrInvalidEnvelope,
		"extended":            keyring.ErrDecrypt,
		"truncated":           keyring.ErrDecrypt,
		"wrong-key":           keyring.ErrDecrypt,
	}
	seenPayload := make(map[string]bool, len(payloadExpectations))
	for _, entry := range loadFuzzCorpus(t, "FuzzDecryptPayload") {
		if len(entry.inputs) != 2 {
			t.Fatalf("FuzzDecryptPayload/%s has %d inputs, want 2", entry.name, len(entry.inputs))
		}
		wantErr, known := payloadExpectations[entry.name]
		if !known {
			t.Errorf("unexpected FuzzDecryptPayload corpus file %q", entry.name)
			continue
		}
		seenPayload[entry.name] = true
		plaintext, version, err := keyring.DecryptPayload(entry.inputs[0], entry.inputs[1], payloadHelloFields()...)
		if wantErr == nil {
			if err != nil {
				t.Fatalf("FuzzDecryptPayload/%s does not decrypt: %v", entry.name, err)
			}
			if version != hello.DEKVersion {
				t.Errorf("FuzzDecryptPayload/%s version = %d, want %d", entry.name, version, hello.DEKVersion)
			}
			if !bytes.Equal(plaintext, hello.plaintext(t)) {
				t.Errorf("FuzzDecryptPayload/%s plaintext = %q, want %q", entry.name, plaintext, hello.plaintext(t))
			}
			if !bytes.Equal(entry.inputs[0], hello.key(t)) {
				t.Errorf("FuzzDecryptPayload/%s does not use the payload-hello key", entry.name)
			}
		} else if !errors.Is(err, wantErr) {
			t.Errorf("FuzzDecryptPayload/%s error = %v, want %v", entry.name, err, wantErr)
		}
	}
	for name := range payloadExpectations {
		if !seenPayload[name] {
			t.Errorf("missing FuzzDecryptPayload corpus file %q", name)
		}
	}

	wrap := vectorForTest(t, "wrap-system-dek")
	wrapExpectations := map[string]error{
		"valid-wrap-system-dek": nil,
		"bad-format-version":    keyring.ErrUnsupportedFormatVersion,
		"empty":                 keyring.ErrInvalidEnvelope,
		"extended":              keyring.ErrDecrypt,
		"truncated":             keyring.ErrDecrypt,
		"wrong-key":             keyring.ErrDecrypt,
	}
	seenWrap := make(map[string]bool, len(wrapExpectations))
	for _, entry := range loadFuzzCorpus(t, "FuzzUnwrapDEK") {
		if len(entry.inputs) != 2 {
			t.Fatalf("FuzzUnwrapDEK/%s has %d inputs, want 2", entry.name, len(entry.inputs))
		}
		wantErr, known := wrapExpectations[entry.name]
		if !known {
			t.Errorf("unexpected FuzzUnwrapDEK corpus file %q", entry.name)
			continue
		}
		seenWrap[entry.name] = true
		rootKey, err := keyring.NewRootKey(entry.inputs[0])
		if err != nil {
			t.Fatalf("FuzzUnwrapDEK/%s NewRootKey: %v", entry.name, err)
		}
		wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
		if err != nil {
			t.Fatalf("FuzzUnwrapDEK/%s NewLocalKeyWrapper: %v", entry.name, err)
		}
		dek, err := wrapper.UnwrapDEK(context.Background(), entry.inputs[1], rootKey.KEKID(), wrap.DEKVersion, wrap.fields(t)...)
		if wantErr == nil {
			if err != nil {
				t.Fatalf("FuzzUnwrapDEK/%s does not unwrap: %v", entry.name, err)
			}
			if !bytes.Equal(dek, wrap.plaintext(t)) {
				t.Errorf("FuzzUnwrapDEK/%s DEK = %x, want %x", entry.name, dek, wrap.plaintext(t))
			}
			if rootKey.KEKID() != wrap.KEKID {
				t.Errorf("FuzzUnwrapDEK/%s kek_id = %q, want %q", entry.name, rootKey.KEKID(), wrap.KEKID)
			}
		} else if !errors.Is(err, wantErr) {
			t.Errorf("FuzzUnwrapDEK/%s error = %v, want %v", entry.name, err, wantErr)
		}
	}
	for name := range wrapExpectations {
		if !seenWrap[name] {
			t.Errorf("missing FuzzUnwrapDEK corpus file %q", name)
		}
	}
}
