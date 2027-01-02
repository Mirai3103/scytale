package keyring

import (
	"sync"
	"time"
)

const (
	defaultCacheTTL        = time.Minute
	defaultCacheMaxEntries = 64
)

type cacheEntry struct {
	key       [keySize]byte
	expiresAt time.Time
}

// dekCache is a bounded, per-process cache of unwrapped DEKs. Entries expire
// after ttl and the earliest-expiring entry is evicted when full. Cache
// contents are never persisted or logged, key bytes are cleared when an entry
// is removed or replaced where Go allows it, and callers must not rely on a
// hit for correctness.
type dekCache struct {
	mu         sync.Mutex
	entries    map[string]cacheEntry
	maxEntries int
	ttl        time.Duration
	now        func() time.Time
}

func newDEKCache(ttl time.Duration, maxEntries int, now func() time.Time) *dekCache {
	if ttl <= 0 {
		ttl = defaultCacheTTL
	}
	if maxEntries <= 0 {
		maxEntries = defaultCacheMaxEntries
	}
	if now == nil {
		now = time.Now
	}
	return &dekCache{
		entries:    make(map[string]cacheEntry, maxEntries),
		maxEntries: maxEntries,
		ttl:        ttl,
		now:        now,
	}
}

func (c *dekCache) get(id string) ([keySize]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[id]
	if !ok {
		return [keySize]byte{}, false
	}
	if !c.now().Before(entry.expiresAt) {
		c.removeLocked(id)
		return [keySize]byte{}, false
	}
	return entry.key, true
}

func (c *dekCache) put(id string, key [keySize]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for entryID, entry := range c.entries {
		if !now.Before(entry.expiresAt) {
			clear(entry.key[:])
			c.entries[entryID] = entry
			delete(c.entries, entryID)
		}
	}
	if _, exists := c.entries[id]; !exists && len(c.entries) >= c.maxEntries {
		evictID := ""
		var evictAt time.Time
		for entryID, entry := range c.entries {
			if evictID == "" || entry.expiresAt.Before(evictAt) {
				evictID = entryID
				evictAt = entry.expiresAt
			}
		}
		if evictID != "" {
			c.removeLocked(evictID)
		}
	}
	if existing, exists := c.entries[id]; exists {
		clear(existing.key[:])
		c.entries[id] = existing
	}
	c.entries[id] = cacheEntry{key: key, expiresAt: now.Add(c.ttl)}
}

// removeLocked clears an entry's key bytes in the map slot before deleting it.
func (c *dekCache) removeLocked(id string) {
	entry, ok := c.entries[id]
	if !ok {
		return
	}
	clear(entry.key[:])
	c.entries[id] = entry
	delete(c.entries, id)
}
