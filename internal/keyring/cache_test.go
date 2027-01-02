package keyring

import (
	"testing"
	"time"
)

func TestDEKCacheExpiresEntries(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	cache := newDEKCache(time.Minute, 4, func() time.Time { return now })
	key := [keySize]byte{1, 2, 3}
	cache.put("dek-1", key)

	got, ok := cache.get("dek-1")
	if !ok || got != key {
		t.Fatalf("get() before expiry = %v, %v; want cached key", got, ok)
	}
	now = now.Add(time.Minute)
	if _, ok := cache.get("dek-1"); ok {
		t.Fatal("get() at expiry returned a cached key")
	}
}

func TestDEKCacheEvictsOldestEntryWhenFull(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	cache := newDEKCache(time.Minute, 2, func() time.Time { return now })
	first := [keySize]byte{1}
	second := [keySize]byte{2}
	third := [keySize]byte{3}
	cache.put("dek-1", first)
	now = now.Add(time.Second)
	cache.put("dek-2", second)
	now = now.Add(time.Second)
	cache.put("dek-3", third)

	if _, ok := cache.get("dek-1"); ok {
		t.Error("oldest entry was not evicted when the cache was full")
	}
	if got, ok := cache.get("dek-2"); !ok || got != second {
		t.Error("second entry was evicted instead of the oldest")
	}
	if got, ok := cache.get("dek-3"); !ok || got != third {
		t.Error("newest entry is missing")
	}
}

func TestDEKCachePurgesExpiredEntriesBeforeEvicting(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	cache := newDEKCache(time.Minute, 1, func() time.Time { return now })
	cache.put("dek-1", [keySize]byte{1})
	now = now.Add(2 * time.Minute)
	cache.put("dek-2", [keySize]byte{2})

	if _, ok := cache.get("dek-1"); ok {
		t.Error("expired entry survived")
	}
	if _, ok := cache.get("dek-2"); !ok {
		t.Error("new entry missing")
	}
}

func TestDEKCacheReplacesExistingEntry(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	cache := newDEKCache(time.Minute, 1, func() time.Time { return now })
	cache.put("dek-1", [keySize]byte{1})
	now = now.Add(30 * time.Second)
	cache.put("dek-1", [keySize]byte{2})
	now = now.Add(30 * time.Second)
	if got, ok := cache.get("dek-1"); !ok || got != ([keySize]byte{2}) {
		t.Fatalf("get() = %v, %v; want replaced key", got, ok)
	}
}
