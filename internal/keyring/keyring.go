// Package keyring owns Scytale's encryption envelopes, Root Key fingerprint,
// KeyWrapper seam, DEK storage and the in-memory unwrapped-DEK cache.
//
// The version 1 envelope layout is permanent:
//
//	[format_version:1B][dek_version:4B][hkdf_salt:32B][gcm_nonce:12B][ciphertext+16B tag]
//
// Integers are big-endian. The 49-byte header is bound into the AAD together
// with ordered, length-prefixed fields (see internal/keyring/aad). Wrapping
// uses HKDF info "scytale/v1/wrap" and payload encryption uses
// "scytale/v1/payload", so a ciphertext from one domain never authenticates in
// the other.
package keyring

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"time"

	"github.com/Mirai3103/scytale/internal/keyring/internal/db"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// SystemPurpose is the purpose of the instance-level System DEK.
	SystemPurpose = "system"
	// systemDEKVersion is the first (and until rotation the only) version of
	// the System DEK.
	systemDEKVersion uint32 = 1

	// ensureSystemDEKLockKey is the pg_advisory_xact_lock key that serializes
	// System DEK creation across replicas starting together. It is distinct
	// from the migration session lock key.
	ensureSystemDEKLockKey int64 = 0x7363796b65797231 // "scy keyr1"
)

// ErrSystemDEKMissing reports that no System DEK has been created yet.
var ErrSystemDEKMissing = errors.New("system DEK is missing")

// DEK is an unwrapped Data Encryption Key with its stored identity. Its bytes
// are unexported and every formatting or logging representation is redacted.
type DEK struct {
	ID      string
	Purpose string
	Version uint32
	KEKID   string
	key     [keySize]byte
}

// Key returns a copy of the unwrapped key bytes.
func (d DEK) Key() []byte {
	key := make([]byte, keySize)
	copy(key, d.key[:])
	return key
}

// String implements fmt.Stringer without revealing the key.
func (DEK) String() string {
	return redact.Redacted
}

// GoString implements fmt.GoStringer without revealing the key.
func (DEK) GoString() string {
	return redact.Redacted
}

// Format implements fmt.Formatter without revealing the key.
func (DEK) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redact.Redacted)
}

// LogValue implements slog.LogValuer without revealing the key.
func (DEK) LogValue() slog.Value {
	return slog.StringValue(redact.Redacted)
}

// Options configures a Service's in-memory DEK cache. Zero values use the
// defaults: a one-minute lifetime, at most 64 entries, and time.Now.
type Options struct {
	CacheTTL        time.Duration
	CacheMaxEntries int
	Now             func() time.Time
}

// Service owns DEK storage and the per-process unwrapped-DEK cache.
type Service struct {
	pool    *pgxpool.Pool
	wrapper KeyWrapper
	cache   *dekCache
}

// New returns a Service backed by pool and the given KeyWrapper.
func New(pool *pgxpool.Pool, wrapper KeyWrapper, opts Options) *Service {
	return &Service{
		pool:    pool,
		wrapper: wrapper,
		cache:   newDEKCache(opts.CacheTTL, opts.CacheMaxEntries, opts.Now),
	}
}

// EnsureSystemDEK creates the System DEK when none exists, confirms a Root Key
// is held for every kek_id in use by any DEK row, and returns the unwrapped
// System DEK. It runs in one transaction holding a transaction-scoped advisory
// lock, so replicas starting together serialize and only one System DEK row is
// created. The unwrapped key is cached only after the transaction commits.
func (s *Service) EnsureSystemDEK(ctx context.Context) (DEK, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return DEK{}, fmt.Errorf("begin System DEK transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, ensureSystemDEKLockKey); err != nil {
		return DEK{}, fmt.Errorf("lock DEK table: %w", err)
	}
	queries := db.New(tx)
	rows, err := queries.ListDEKs(ctx)
	if err != nil {
		return DEK{}, fmt.Errorf("read DEKs: %w", err)
	}

	var (
		systemDEK   DEK
		foundSystem bool
	)
	for _, row := range rows {
		// Unwrapping every row confirms a Root Key is held for every kek_id
		// in use and that the row still authenticates.
		dek, err := s.unwrapRow(ctx, row)
		if err != nil {
			return DEK{}, err
		}
		if row.Purpose == SystemPurpose {
			systemDEK = dek
			foundSystem = true
		}
	}

	if !foundSystem {
		systemDEK, err = s.createSystemDEK(ctx, queries)
		if err != nil {
			return DEK{}, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return DEK{}, fmt.Errorf("commit System DEK transaction: %w", err)
	}
	s.cache.put(systemDEK.ID, systemDEK.key)
	return systemDEK, nil
}

// createSystemDEK generates a fresh 32-byte DEK, wraps it under the current
// Root Key and inserts its row inside tx.
func (s *Service) createSystemDEK(ctx context.Context, queries *db.Queries) (DEK, error) {
	raw := make([]byte, keySize)
	if _, err := rand.Read(raw); err != nil {
		return DEK{}, fmt.Errorf("generate System DEK: %w", err)
	}
	defer clear(raw)

	kekID := s.wrapper.CurrentKEKID()
	wrapped, err := s.wrapper.WrapDEK(ctx, kekID, SystemPurpose, systemDEKVersion, raw)
	if err != nil {
		return DEK{}, fmt.Errorf("wrap System DEK: %w", err)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return DEK{}, fmt.Errorf("generate DEK identifier: %w", err)
	}
	row := db.InsertDEKParams{
		ID:         pgtype.UUID{Bytes: id, Valid: true},
		Purpose:    SystemPurpose,
		KekID:      kekID,
		DekVersion: int64(systemDEKVersion),
		WrappedDek: wrapped,
	}
	if err := queries.InsertDEK(ctx, row); err != nil {
		return DEK{}, fmt.Errorf("store System DEK: %w", err)
	}
	dek := newDEK(db.Dek{
		ID:         row.ID,
		Purpose:    row.Purpose,
		KekID:      row.KekID,
		DekVersion: row.DekVersion,
		WrappedDek: row.WrappedDek,
	}, raw)
	return dek, nil
}

// SystemDEK returns the unwrapped System DEK. The stored row is always read
// first; the cache only avoids unwrapping again, so a fresh, expired or
// evicted cache never changes the answer.
func (s *Service) SystemDEK(ctx context.Context) (DEK, error) {
	queries := db.New(s.pool)
	row, err := queries.GetDEKByPurpose(ctx, SystemPurpose)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DEK{}, ErrSystemDEKMissing
		}
		return DEK{}, fmt.Errorf("read System DEK: %w", err)
	}
	id := uuid.UUID(row.ID.Bytes).String()
	if cached, ok := s.cache.get(id); ok {
		dek := newDEK(row, cached[:])
		return dek, nil
	}
	dek, err := s.unwrapRow(ctx, row)
	if err != nil {
		return DEK{}, err
	}
	s.cache.put(id, dek.key)
	return dek, nil
}

// unwrapRow unwraps one stored DEK row through the KeyWrapper. A missing
// Root Key surfaces as *MissingKeyError naming the kek_id.
func (s *Service) unwrapRow(ctx context.Context, row db.Dek) (DEK, error) {
	if row.DekVersion <= 0 || row.DekVersion > math.MaxUint32 {
		return DEK{}, fmt.Errorf("%w: stored dek_version is out of range", ErrInvalidDEK)
	}
	version := uint32(row.DekVersion)
	key, err := s.wrapper.UnwrapDEK(ctx, row.KekID, row.Purpose, version, row.WrappedDek)
	if err != nil {
		return DEK{}, fmt.Errorf("unwrap %s DEK: %w", row.Purpose, err)
	}
	if len(key) != keySize {
		return DEK{}, fmt.Errorf("unwrap %s DEK: %w", row.Purpose, ErrInvalidDEK)
	}
	return newDEK(row, key), nil
}

func newDEK(row db.Dek, key []byte) DEK {
	dek := DEK{
		ID:      uuid.UUID(row.ID.Bytes).String(),
		Purpose: row.Purpose,
		Version: uint32(row.DekVersion), //nolint:gosec // callers validate the stored dek_version fits uint32
		KEKID:   row.KekID,
	}
	copy(dek.key[:], key)
	return dek
}
