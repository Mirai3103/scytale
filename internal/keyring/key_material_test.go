package keyring_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/keyring"
	"github.com/Mirai3103/scytale/internal/testleak"
)

type rootKeyFieldHolder struct {
	value keyring.RootKey
}

type dekFieldHolder struct {
	value keyring.DEK
}

type wrapperFieldHolder struct {
	value *keyring.LocalKeyWrapper
}

func TestKeyMaterialInUnexportedFieldsNeverPrintsKeyBytes(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	rootKey, err := keyring.NewRootKey(markers.RootKey)
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	wrapper, err := keyring.NewLocalKeyWrapper(rootKey)
	if err != nil {
		t.Fatalf("NewLocalKeyWrapper: %v", err)
	}
	fake := &fakeWrapper{delegate: wrapper, unwrapOverride: markers.DEK}
	service := keyring.New(pool, fake, keyring.Options{CacheTTL: time.Nanosecond, CacheMaxEntries: 4})
	if _, err := service.EnsureSystemDEK(ctx); err != nil {
		t.Fatalf("EnsureSystemDEK: %v", err)
	}
	time.Sleep(time.Millisecond)
	dek, err := service.SystemDEK(ctx)
	if err != nil {
		t.Fatalf("SystemDEK: %v", err)
	}
	if !bytes.Equal(dek.Key(), markers.DEK) {
		t.Fatal("test setup did not plant the DEK marker")
	}

	holders := []struct {
		name  string
		value any
	}{
		{"RootKey in unexported field", rootKeyFieldHolder{value: rootKey}},
		{"DEK in unexported field", dekFieldHolder{value: dek}},
		{"LocalKeyWrapper in unexported field", wrapperFieldHolder{value: wrapper}},
		{"LocalKeyWrapper", wrapper},
		{"Service", service},
	}
	for _, holder := range holders {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			got := fmt.Sprintf(format, holder.value)
			checker.Check(t, holder.name+" with "+format, got)
			assertNoDecimalOrTypedByteList(t, holder.name+" with "+format, got, markers.RootKey)
			assertNoDecimalOrTypedByteList(t, holder.name+" with "+format, got, markers.DEK)
		}
	}
}

func assertNoDecimalOrTypedByteList(t *testing.T, name, formatted string, key []byte) {
	t.Helper()
	decimalList := fmt.Sprintf("%v", key)
	typedList := strings.TrimPrefix(fmt.Sprintf("%#v", key), "[]byte")
	if strings.Contains(formatted, decimalList) || strings.Contains(formatted, typedList) {
		t.Errorf("%s prints key bytes as an array: %q", name, formatted)
	}
}
