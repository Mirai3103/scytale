package keyring_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"testing"

	"github.com/Mirai3103/scytale/internal/keyring"
	"github.com/Mirai3103/scytale/internal/keyring/aad"
)

func TestNewRootKeyDerivesDeterministicKEKID(t *testing.T) {
	t.Parallel()
	// Permanent expectations from the v1 wrap sample's Root Key 5051..6f.
	raw := mustHex(t, "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f")
	key, err := keyring.NewRootKey(raw)
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	const want = "local:3be6e0f5f7ca1401"
	if got := key.KEKID(); got != want {
		t.Fatalf("KEKID() = %q, want permanent %q", got, want)
	}
	again, err := keyring.NewRootKey(bytes.Clone(raw))
	if err != nil {
		t.Fatalf("NewRootKey(copy): %v", err)
	}
	if again.KEKID() != key.KEKID() {
		t.Fatal("same Root Key bytes produced different kek_id values")
	}
	pattern := regexp.MustCompile(`^local:[0-9a-f]{16}$`)
	if !pattern.MatchString(key.KEKID()) {
		t.Errorf("kek_id %q does not match local:<16 hex>", key.KEKID())
	}

	other, err := keyring.NewRootKey(bytes.Repeat([]byte{0x01}, 32))
	if err != nil {
		t.Fatalf("NewRootKey(other): %v", err)
	}
	if other.KEKID() == key.KEKID() {
		t.Fatal("different Root Keys produced the same kek_id")
	}
}

func TestNewRootKeyRejectsWrongLengths(t *testing.T) {
	t.Parallel()
	for _, size := range []int{0, 1, 16, 31, 33, 64} {
		raw := bytes.Repeat([]byte{0x42}, size)
		if _, err := keyring.NewRootKey(raw); !errors.Is(err, keyring.ErrInvalidRootKey) {
			t.Errorf("NewRootKey(%d bytes) error = %v, want ErrInvalidRootKey", size, err)
		}
	}
}

func TestRootKeyFormattingNeverPrintsKeyMaterial(t *testing.T) {
	t.Parallel()
	raw := mustHex(t, "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f")
	key, err := keyring.NewRootKey(raw)
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	forms := []string{
		fmt.Sprintf("%v", key),
		fmt.Sprintf("%+v", key),
		fmt.Sprintf("%#v", key),
		fmt.Sprintf("%s", key),
		key.LogValue().String(),
	}
	secrets := []string{
		string(raw),
		hex.EncodeToString(raw),
		base64.StdEncoding.EncodeToString(raw),
		"3be6e0f5f7ca1401", // the derived fingerprint is the only safe value
	}
	for _, formatted := range forms {
		for _, secret := range secrets {
			if bytes.Contains([]byte(formatted), []byte(secret)) {
				t.Errorf("formatted Root Key %q leaks %q", formatted, secret)
			}
		}
	}
}

func TestGenerateRootKeyProducesCanonicalBase64(t *testing.T) {
	t.Parallel()
	first, err := keyring.GenerateRootKey()
	if err != nil {
		t.Fatalf("GenerateRootKey: %v", err)
	}
	second, err := keyring.GenerateRootKey()
	if err != nil {
		t.Fatalf("second GenerateRootKey: %v", err)
	}
	if first == second {
		t.Fatal("two generated Root Keys are identical")
	}
	if len(first) != 44 {
		t.Errorf("generated Root Key length = %d, want 44 base64 characters", len(first))
	}
	raw, err := base64.StdEncoding.DecodeString(first)
	if err != nil {
		t.Fatalf("generated Root Key is not standard base64: %v", err)
	}
	if len(raw) != 32 {
		t.Errorf("decoded Root Key = %d bytes, want 32", len(raw))
	}
	if _, err := keyring.NewRootKey(raw); err != nil {
		t.Errorf("NewRootKey(decoded generated key): %v", err)
	}
}

func TestLocalKeyWrapperRoundTrip(t *testing.T) {
	t.Parallel()
	rootKey, err := keyring.NewRootKey(bytes.Repeat([]byte{0x21}, 32))
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
	if err != nil {
		t.Fatalf("NewLocalKeyWrapper: %v", err)
	}
	if wrapper.CurrentKEKID() != rootKey.KEKID() {
		t.Errorf("CurrentKEKID() = %q, want %q", wrapper.CurrentKEKID(), rootKey.KEKID())
	}
	dek := bytes.Repeat([]byte{0x77}, 32)
	wrapped, err := wrapper.WrapDEK(context.Background(), dek, rootKey.KEKID(), 1, systemWrapFields(1)...)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if len(wrapped) != 49+32+16 {
		t.Errorf("wrapped DEK length = %d, want %d", len(wrapped), 49+32+16)
	}
	if wrapped[0] != 1 || wrapped[1] != 0 || wrapped[4] != 1 {
		t.Errorf("wrapped DEK header = %x, want format 1 and dek_version 1", wrapped[:5])
	}
	second, err := wrapper.WrapDEK(context.Background(), dek, rootKey.KEKID(), 1, systemWrapFields(1)...)
	if err != nil {
		t.Fatalf("second WrapDEK: %v", err)
	}
	if bytes.Equal(wrapped, second) {
		t.Fatal("wrapping the same DEK twice produced the same envelope")
	}
	got, err := wrapper.UnwrapDEK(context.Background(), wrapped, rootKey.KEKID(), 1, systemWrapFields(1)...)
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatalf("UnwrapDEK = %x, want %x", got, dek)
	}
}

func TestLocalKeyWrapperErrors(t *testing.T) {
	t.Parallel()
	firstKey, err := keyring.NewRootKey(bytes.Repeat([]byte{0x01}, 32))
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	secondKey, err := keyring.NewRootKey(bytes.Repeat([]byte{0x02}, 32))
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	wrapper, err := keyring.NewLocalKeyWrapper(firstKey, secondKey)
	if err != nil {
		t.Fatalf("NewLocalKeyWrapper: %v", err)
	}
	dek := bytes.Repeat([]byte{0x33}, 32)
	wrapped, err := wrapper.WrapDEK(context.Background(), dek, firstKey.KEKID(), 1, systemWrapFields(1)...)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if !wrapper.HasKey(firstKey.KEKID()) {
		t.Fatal("HasKey(first) = false, want true")
	}
	if wrapper.HasKey("local:0000000000000000") {
		t.Fatal("HasKey(unknown) = true, want false")
	}

	if _, err := wrapper.WrapDEK(context.Background(), dek, "local:0000000000000000", 1, systemWrapFields(1)...); err == nil {
		t.Fatal("WrapDEK under an unknown kek_id succeeded")
	} else {
		var missing *keyring.MissingKeyError
		if !errors.As(err, &missing) {
			t.Errorf("WrapDEK unknown kek_id error = %T, want *MissingKeyError", err)
		} else if missing.KEKID != "local:0000000000000000" {
			t.Errorf("MissingKeyError.KEKID = %q", missing.KEKID)
		}
	}
	if _, err := wrapper.UnwrapDEK(context.Background(), wrapped, "local:0000000000000000", 1, systemWrapFields(1)...); err == nil {
		t.Fatal("UnwrapDEK under an unknown kek_id succeeded")
	} else {
		var missing *keyring.MissingKeyError
		if !errors.As(err, &missing) || missing.KEKID != "local:0000000000000000" {
			t.Errorf("UnwrapDEK unknown kek_id error = %v, want MissingKeyError naming the kek_id", err)
		}
	}
	if _, err := wrapper.UnwrapDEK(context.Background(), wrapped, secondKey.KEKID(), 1, systemWrapFields(1)...); err == nil {
		t.Fatal("UnwrapDEK with a held but wrong kek_id succeeded")
	}
	if _, err := wrapper.WrapDEK(context.Background(), make([]byte, 31), firstKey.KEKID(), 1, systemWrapFields(1)...); !errors.Is(err, keyring.ErrInvalidDEK) {
		t.Errorf("WrapDEK(31 bytes) error = %v, want ErrInvalidDEK", err)
	}
	if _, err := wrapper.UnwrapDEK(context.Background(), wrapped, firstKey.KEKID(), 2, systemWrapFields(2)...); err == nil {
		t.Fatal("UnwrapDEK under a different dek_version succeeded")
	}
	if _, err := wrapper.UnwrapDEK(context.Background(), wrapped, firstKey.KEKID(), 1, wrapFields("project", 1)...); err == nil {
		t.Fatal("UnwrapDEK under a different purpose succeeded")
	}
}

func TestLocalKeyWrapperBindsCallerSuppliedAADFields(t *testing.T) {
	t.Parallel()
	rootKey, err := keyring.NewRootKey(bytes.Repeat([]byte{0x23}, 32))
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
	if err != nil {
		t.Fatalf("NewLocalKeyWrapper: %v", err)
	}
	dek := bytes.Repeat([]byte{0x45}, 32)
	scope := []aad.Field{aad.Text("project"), aad.Text("org-1"), aad.Text("project-1"), aad.Uint32(1)}
	wrapped, err := wrapper.WrapDEK(context.Background(), dek, rootKey.KEKID(), 1, scope...)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if got, err := wrapper.UnwrapDEK(context.Background(), wrapped, rootKey.KEKID(), 1, scope...); err != nil {
		t.Fatalf("UnwrapDEK same AAD: %v", err)
	} else if !bytes.Equal(got, dek) {
		t.Fatalf("UnwrapDEK = %x, want %x", got, dek)
	}
	otherScope := []aad.Field{aad.Text("project"), aad.Text("org-2"), aad.Text("project-1"), aad.Uint32(1)}
	if _, err := wrapper.UnwrapDEK(context.Background(), wrapped, rootKey.KEKID(), 1, otherScope...); err == nil {
		t.Fatal("UnwrapDEK succeeded with a different caller AAD field")
	}
	if _, err := wrapper.UnwrapDEK(context.Background(), wrapped, rootKey.KEKID(), 1, systemWrapFields(1)...); err == nil {
		t.Fatal("UnwrapDEK succeeded with the System DEK AAD fields for a scoped row")
	}
}
