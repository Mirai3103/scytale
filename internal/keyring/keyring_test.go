package keyring_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/keyring"
	"github.com/Mirai3103/scytale/internal/keyring/aad"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := postgres.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatalf("open test pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping test database: %v", err)
	}
	return pool
}

func newRootKey(t *testing.T, fill byte) keyring.RootKey {
	t.Helper()
	key, err := keyring.NewRootKey(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	return key
}

func newWrapper(t *testing.T, key keyring.RootKey, previous ...keyring.RootKey) *keyring.LocalKeyWrapper {
	t.Helper()
	wrapper, err := keyring.NewLocalKeyWrapper(key, previous...)
	if err != nil {
		t.Fatalf("NewLocalKeyWrapper: %v", err)
	}
	return wrapper
}

func TestEnsureSystemDEKCreatesSingletonAndUnwraps(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)
	rootKey := newRootKey(t, 0x0a)
	wrapper := newWrapper(t, rootKey)
	service := keyring.New(pool, wrapper, keyring.Options{})

	if _, err := service.SystemDEK(ctx); !errors.Is(err, keyring.ErrSystemDEKMissing) {
		t.Fatalf("SystemDEK() before Ensure error = %v, want ErrSystemDEKMissing", err)
	}

	dek, err := service.EnsureSystemDEK(ctx)
	if err != nil {
		t.Fatalf("EnsureSystemDEK: %v", err)
	}
	if dek.Purpose != keyring.SystemPurpose {
		t.Errorf("Purpose = %q, want %q", dek.Purpose, keyring.SystemPurpose)
	}
	if dek.Version != 1 {
		t.Errorf("Version = %d, want 1", dek.Version)
	}
	if dek.KEKID != rootKey.KEKID() {
		t.Errorf("KEKID = %q, want %q", dek.KEKID, rootKey.KEKID())
	}
	if len(dek.Key()) != 32 {
		t.Fatalf("Key() length = %d, want 32", len(dek.Key()))
	}
	if _, err := uuid.Parse(dek.ID); err != nil {
		t.Errorf("ID %q is not a UUID: %v", dek.ID, err)
	}

	var (
		count       int
		id          uuid.UUID
		purpose     string
		kekID       string
		dekVersion  int64
		wrapped     []byte
		wrappedSize int
	)
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM deks`).Scan(&count); err != nil {
		t.Fatalf("count deks: %v", err)
	}
	if count != 1 {
		t.Fatalf("deks row count = %d, want 1", count)
	}
	if err := pool.QueryRow(ctx, `SELECT id, purpose, kek_id, dek_version, wrapped_dek, octet_length(wrapped_dek) FROM deks`).
		Scan(&id, &purpose, &kekID, &dekVersion, &wrapped, &wrappedSize); err != nil {
		t.Fatalf("read stored DEK: %v", err)
	}
	if id.String() != dek.ID || purpose != keyring.SystemPurpose || kekID != rootKey.KEKID() || dekVersion != 1 {
		t.Errorf("stored row = id %s purpose %q kek_id %q version %d", id, purpose, kekID, dekVersion)
	}
	if wrappedSize < 65 {
		t.Errorf("wrapped_dek is %d bytes, want at least 65", wrappedSize)
	}
	unwrapped, err := wrapper.UnwrapDEK(ctx, wrapped, kekID, 1, wrapFields(purpose, 1)...)
	if err != nil {
		t.Fatalf("UnwrapDEK stored row: %v", err)
	}
	if !bytes.Equal(unwrapped, dek.Key()) {
		t.Error("stored wrapped DEK unwraps to a different key")
	}

	// A fresh service (empty cache) reads the same stored DEK.
	other := keyring.New(pool, wrapper, keyring.Options{})
	again, err := other.EnsureSystemDEK(ctx)
	if err != nil {
		t.Fatalf("second EnsureSystemDEK: %v", err)
	}
	if again.ID != dek.ID || !bytes.Equal(again.Key(), dek.Key()) {
		t.Error("second EnsureSystemDEK returned a different DEK")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM deks`).Scan(&count); err != nil {
		t.Fatalf("count deks: %v", err)
	}
	if count != 1 {
		t.Errorf("deks row count after second ensure = %d, want 1", count)
	}

	got, err := other.SystemDEK(ctx)
	if err != nil {
		t.Fatalf("SystemDEK: %v", err)
	}
	if got.ID != dek.ID || !bytes.Equal(got.Key(), dek.Key()) {
		t.Error("SystemDEK returned a different DEK")
	}
}

func TestEnsureSystemDEKConcurrentReplicasCreateOneDEK(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	rootKey := newRootKey(t, 0x1b)

	const replicas = 4
	pools := make([]*pgxpool.Pool, replicas)
	for i := range pools {
		pool, err := postgres.Open(ctx, databaseURL)
		if err != nil {
			t.Fatalf("open replica pool %d: %v", i, err)
		}
		t.Cleanup(pool.Close)
		pools[i] = pool
	}

	start := make(chan struct{})
	results := make([]keyring.DEK, replicas)
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	for i := range replicas {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			service := keyring.New(pools[index], newWrapper(t, rootKey), keyring.Options{})
			results[index], errs[index] = service.EnsureSystemDEK(ctx)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := range replicas {
		if errs[i] != nil {
			t.Fatalf("replica %d EnsureSystemDEK: %v", i, errs[i])
		}
		if !bytes.Equal(results[i].Key(), results[0].Key()) {
			t.Errorf("replica %d unwrapped a different System DEK", i)
		}
	}
	var count int
	if err := pools[0].QueryRow(ctx, `SELECT count(*) FROM deks`).Scan(&count); err != nil {
		t.Fatalf("count deks: %v", err)
	}
	if count != 1 {
		t.Errorf("deks row count = %d, want exactly one System DEK", count)
	}
}

func TestEnsureSystemDEKWithWrongRootKeyNamesMissingKEKID(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	firstKey, err := keyring.NewRootKey(markers.RootKey)
	if err != nil {
		t.Fatalf("NewRootKey(first): %v", err)
	}
	wrongKey, err := keyring.NewRootKey(markers.DEK)
	if err != nil {
		t.Fatalf("NewRootKey(wrong): %v", err)
	}
	if _, err := keyring.New(pool, newWrapper(t, firstKey), keyring.Options{}).EnsureSystemDEK(ctx); err != nil {
		t.Fatalf("EnsureSystemDEK(first): %v", err)
	}

	wrongService := keyring.New(pool, newWrapper(t, wrongKey), keyring.Options{})
	for range 2 {
		_, err = wrongService.EnsureSystemDEK(ctx)
		if err == nil {
			t.Fatal("EnsureSystemDEK with a wrong Root Key succeeded")
		}
		var missing *keyring.MissingKeyError
		if !errors.As(err, &missing) {
			t.Fatalf("error = %T (%v), want *MissingKeyError", err, err)
		}
		if missing.KEKID != firstKey.KEKID() {
			t.Errorf("MissingKeyError.KEKID = %q, want %q", missing.KEKID, firstKey.KEKID())
		}
		if !strings.Contains(err.Error(), firstKey.KEKID()) {
			t.Errorf("error %q does not name the missing kek_id %q", err, firstKey.KEKID())
		}
		checker.Check(t, "wrong Root Key error", err.Error())
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM deks`).Scan(&count); err != nil {
		t.Fatalf("count deks: %v", err)
	}
	if count != 1 {
		t.Errorf("deks row count = %d, want 1 after a failed ensure", count)
	}
}

func TestEnsureSystemDEKConfirmsEveryKEKIDInUse(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)
	currentKey := newRootKey(t, 0x21)
	otherKey := newRootKey(t, 0x22)
	if _, err := keyring.New(pool, newWrapper(t, currentKey), keyring.Options{}).EnsureSystemDEK(ctx); err != nil {
		t.Fatalf("EnsureSystemDEK(current): %v", err)
	}

	// Add a synthetic Project DEK row bound under different AAD (purpose and
	// scope fields) and wrapped by a Root Key this server does not hold.
	otherDEK := bytes.Repeat([]byte{0x44}, 32)
	projectFields := []aad.Field{
		aad.Text("project"), aad.Text("org-1"), aad.Text("project-1"), aad.Uint32(1),
	}
	wrapped, err := newWrapper(t, otherKey).WrapDEK(ctx, otherDEK, otherKey.KEKID(), 1, projectFields...)
	if err != nil {
		t.Fatalf("WrapDEK(other): %v", err)
	}
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO deks (id, purpose, kek_id, dek_version, wrapped_dek) VALUES ($1, 'project', $2, 1, $3)`,
		id, otherKey.KEKID(), wrapped); err != nil {
		t.Fatalf("insert other DEK row: %v", err)
	}

	_, err = keyring.New(pool, newWrapper(t, currentKey), keyring.Options{}).EnsureSystemDEK(ctx)
	if err == nil {
		t.Fatal("EnsureSystemDEK succeeded without a key for every kek_id in use")
	}
	var missing *keyring.MissingKeyError
	if !errors.As(err, &missing) {
		t.Fatalf("error = %T (%v), want *MissingKeyError", err, err)
	}
	if missing.KEKID != otherKey.KEKID() {
		t.Errorf("MissingKeyError.KEKID = %q, want %q", missing.KEKID, otherKey.KEKID())
	}

	// Holding both keys lets startup succeed and returns the original System
	// DEK even though the Project row's AAD is not the System DEK AAD.
	fake := &fakeWrapper{delegate: newWrapper(t, currentKey, otherKey)}
	both := keyring.New(pool, fake, keyring.Options{})
	dek, err := both.EnsureSystemDEK(ctx)
	if err != nil {
		t.Fatalf("EnsureSystemDEK with both keys: %v", err)
	}
	if dek.KEKID != currentKey.KEKID() {
		t.Errorf("System DEK KEKID = %q, want %q", dek.KEKID, currentKey.KEKID())
	}
	if _, unwraps := fake.counts(); unwraps != 1 {
		t.Errorf("startup unwraps = %d, want 1 (only the System DEK)", unwraps)
	}
}

type fakeWrapper struct {
	delegate *keyring.LocalKeyWrapper

	mu             sync.Mutex
	wrapCalls      int
	unwrapCalls    int
	unwrapErr      error
	unwrapOverride []byte
}

func (f *fakeWrapper) CurrentKEKID() string {
	return f.delegate.CurrentKEKID()
}

func (f *fakeWrapper) HasKey(kekID string) bool {
	return f.delegate.HasKey(kekID)
}

func (f *fakeWrapper) WrapDEK(ctx context.Context, dek []byte, kekID string, dekVersion uint32, fields ...aad.Field) ([]byte, error) {
	f.mu.Lock()
	f.wrapCalls++
	f.mu.Unlock()
	return f.delegate.WrapDEK(ctx, dek, kekID, dekVersion, fields...)
}

func (f *fakeWrapper) UnwrapDEK(ctx context.Context, wrapped []byte, kekID string, dekVersion uint32, fields ...aad.Field) ([]byte, error) {
	f.mu.Lock()
	f.unwrapCalls++
	err := f.unwrapErr
	override := f.unwrapOverride
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if override != nil {
		return bytes.Clone(override), nil
	}
	return f.delegate.UnwrapDEK(ctx, wrapped, kekID, dekVersion, fields...)
}

func (f *fakeWrapper) counts() (wraps, unwraps int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.wrapCalls, f.unwrapCalls
}

func (f *fakeWrapper) setUnwrap(err error, override []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unwrapErr = err
	f.unwrapOverride = override
}

func TestSystemDEKCacheTTLAndFailedUnwrapsNotCached(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)
	rootKey := newRootKey(t, 0x31)
	fake := &fakeWrapper{delegate: newWrapper(t, rootKey)}
	now := time.Unix(1000, 0)
	service := keyring.New(pool, fake, keyring.Options{
		CacheTTL:        time.Minute,
		CacheMaxEntries: 4,
		Now:             func() time.Time { return now },
	})

	created, err := service.EnsureSystemDEK(ctx)
	if err != nil {
		t.Fatalf("EnsureSystemDEK: %v", err)
	}
	if _, unwraps := fake.counts(); unwraps != 0 {
		t.Errorf("unwraps after create = %d, want 0", unwraps)
	}

	// EnsureSystemDEK populated the cache.
	got, err := service.SystemDEK(ctx)
	if err != nil {
		t.Fatalf("SystemDEK: %v", err)
	}
	if !bytes.Equal(got.Key(), created.Key()) {
		t.Fatal("SystemDEK returned a different key")
	}
	if _, unwraps := fake.counts(); unwraps != 0 {
		t.Errorf("unwraps on cache hit = %d, want 0", unwraps)
	}

	// After the TTL the row is unwrapped again and returns the same key.
	now = now.Add(2 * time.Minute)
	got, err = service.SystemDEK(ctx)
	if err != nil {
		t.Fatalf("SystemDEK after expiry: %v", err)
	}
	if !bytes.Equal(got.Key(), created.Key()) {
		t.Fatal("SystemDEK after expiry returned a different key")
	}
	if _, unwraps := fake.counts(); unwraps != 1 {
		t.Errorf("unwraps after TTL expiry = %d, want 1", unwraps)
	}
	if _, err := service.SystemDEK(ctx); err != nil {
		t.Fatalf("SystemDEK second call: %v", err)
	}
	if _, unwraps := fake.counts(); unwraps != 1 {
		t.Errorf("unwraps after re-cache = %d, want 1", unwraps)
	}

	// A failed unwrap is not cached: the next call tries again.
	now = now.Add(2 * time.Minute)
	fake.setUnwrap(errors.New("unavailable"), nil)
	if _, err := service.SystemDEK(ctx); err == nil {
		t.Fatal("SystemDEK succeeded while unwrap failed")
	}
	if _, unwraps := fake.counts(); unwraps != 2 {
		t.Errorf("unwraps after failed unwrap = %d, want 2", unwraps)
	}
	fake.setUnwrap(nil, nil)
	if _, err := service.SystemDEK(ctx); err != nil {
		t.Fatalf("SystemDEK after unwrap recovered: %v", err)
	}
	if _, unwraps := fake.counts(); unwraps != 3 {
		t.Errorf("unwraps after recovery = %d, want 3 (failure was not cached)", unwraps)
	}

	// A wrong-length unwrapped value is rejected and not cached.
	now = now.Add(2 * time.Minute)
	fake.setUnwrap(nil, bytes.Repeat([]byte{0x01}, 16))
	if _, err := service.SystemDEK(ctx); !errors.Is(err, keyring.ErrInvalidDEK) {
		t.Fatalf("SystemDEK with wrong-length DEK error = %v, want ErrInvalidDEK", err)
	}
	fake.setUnwrap(nil, nil)
	if got, err := service.SystemDEK(ctx); err != nil || !bytes.Equal(got.Key(), created.Key()) {
		t.Fatalf("SystemDEK after bad length = %v, %v; want original key", got, err)
	}
}

func TestDeksKEKIDCheckAllowsProviderPrefixes(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("uuid.NewV7: %v", err)
	}
	wrapped := bytes.Repeat([]byte{0x71}, 65)
	if _, err := pool.Exec(ctx, `INSERT INTO deks (id, purpose, kek_id, dek_version, wrapped_dek) VALUES ($1, 'project', 'aws:kms-key-1', 1, $2)`, id, wrapped); err != nil {
		t.Fatalf("insert provider-prefixed kek_id: %v", err)
	}
	for _, bad := range []string{"local:", "noseparator", ":missing-provider"} {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatalf("uuid.NewV7: %v", err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO deks (id, purpose, kek_id, dek_version, wrapped_dek) VALUES ($1, 'project', $2, 1, $3)`, id, bad, wrapped); err == nil {
			t.Errorf("insert with malformed kek_id %q succeeded", bad)
		}
	}
}

func TestSystemDEKFormattingAndErrorsNeverPrintKeyMaterial(t *testing.T) {
	ctx := context.Background()
	pool := newTestPool(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	rootKey, err := keyring.NewRootKey(markers.RootKey)
	if err != nil {
		t.Fatalf("NewRootKey: %v", err)
	}
	fake := &fakeWrapper{delegate: newWrapper(t, rootKey), unwrapOverride: markers.DEK}
	now := time.Unix(1000, 0)
	service := keyring.New(pool, fake, keyring.Options{
		CacheTTL:        time.Minute,
		CacheMaxEntries: 4,
		Now:             func() time.Time { return now },
	})

	if _, err := service.EnsureSystemDEK(ctx); err != nil {
		t.Fatalf("EnsureSystemDEK: %v", err)
	}
	now = now.Add(2 * time.Minute)
	dek, err := service.SystemDEK(ctx)
	if err != nil {
		t.Fatalf("SystemDEK: %v", err)
	}
	if !bytes.Equal(dek.Key(), markers.DEK) {
		t.Fatal("test setup did not plant the System DEK marker")
	}
	for name, formatted := range map[string]string{
		"%v":  fmt.Sprintf("%v", dek),
		"%+v": fmt.Sprintf("%+v", dek),
		"%#v": fmt.Sprintf("%#v", dek),
		"log": dek.LogValue().String(),
	} {
		checker.Check(t, "formatted DEK with "+name, formatted)
	}

	now = now.Add(2 * time.Minute)
	fake.setUnwrap(errors.New("unavailable"), nil)
	_, err = service.SystemDEK(ctx)
	if err == nil {
		t.Fatal("SystemDEK succeeded while unwrap failed")
	}
	checker.Check(t, "SystemDEK unwrap error", err.Error())
}
