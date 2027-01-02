package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SchemaState describes how the database schema relates to this server build.
type SchemaState int

const (
	// SchemaStateCurrent means the newest embedded migration is applied and
	// this server release may use the schema.
	SchemaStateCurrent SchemaState = iota
	// SchemaStateBehind means the database has not applied every embedded
	// migration.
	SchemaStateBehind
	// SchemaStateAhead means the database applied a migration this build does
	// not embed, such as after a mistaken rollback to an older binary.
	SchemaStateAhead
	// SchemaStateNeedsNewerRelease means the schema records an oldest usable
	// release newer than this server's release.
	SchemaStateNeedsNewerRelease
)

// SchemaInfo is the result of comparing the database schema with the
// migrations embedded in this build and with the running release.
type SchemaInfo struct {
	State           SchemaState
	AppliedVersion  int64
	LatestVersion   int64
	RequiredRelease string
}

type schemaReleaseRecord struct {
	version int64
	name    string
	minimum Release
}

// InspectSchema compares the database schema with the embedded migrations and
// with release. A schema ahead of the embedded set or requiring a newer
// release is reported regardless of auto-migration; callers decide what to do
// about SchemaBehind.
//
// When the schema_release table exists, every embedded migration at or below
// the applied version must have recorded its minimum release.
func InspectSchema(ctx context.Context, pool *pgxpool.Pool, release Release) (SchemaInfo, error) {
	latest, err := latestVersion()
	if err != nil {
		return SchemaInfo{}, err
	}
	applied, err := appliedVersion(ctx, pool)
	if err != nil {
		return SchemaInfo{}, err
	}
	info := SchemaInfo{AppliedVersion: applied, LatestVersion: latest}
	if applied > latest {
		info.State = SchemaStateAhead
		return info, nil
	}

	records, tracked, err := schemaReleaseRecords(ctx, pool, applied)
	if err != nil {
		return SchemaInfo{}, err
	}
	if tracked {
		if err := verifyTrackedRecords(records, applied); err != nil {
			return SchemaInfo{}, err
		}
	}
	required := newestRequiredRelease(records)
	if required != nil {
		info.RequiredRelease = required.String()
		if !release.AtLeast(*required) {
			info.State = SchemaStateNeedsNewerRelease
			return info, nil
		}
	}
	if applied == latest {
		info.State = SchemaStateCurrent
	} else {
		info.State = SchemaStateBehind
	}
	return info, nil
}

// SchemaCurrent reports whether the database has exactly the newest embedded
// migration applied. Readiness uses it: an old schema and a newer schema both
// make the server not ready.
func SchemaCurrent(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	latest, err := latestVersion()
	if err != nil {
		return false, err
	}
	applied, err := appliedVersion(ctx, pool)
	if err != nil {
		return false, err
	}
	return applied == latest, nil
}

// schemaReleaseRecords reads the release records for applied migrations.
// tracked is false when the database predates the schema_release table.
func schemaReleaseRecords(ctx context.Context, pool *pgxpool.Pool, applied int64) ([]schemaReleaseRecord, bool, error) {
	if applied <= 0 {
		return nil, false, nil
	}
	rows, err := pool.Query(ctx, `SELECT version, migration, minimum_release FROM schema_release WHERE version <= $1 ORDER BY version`, applied)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == undefinedTableCode {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read schema release records: %w", err)
	}
	defer rows.Close()
	var records []schemaReleaseRecord
	for rows.Next() {
		var (
			version   int64
			migration string
			minimum   string
		)
		if err := rows.Scan(&version, &migration, &minimum); err != nil {
			return nil, false, fmt.Errorf("read schema release records: %w", err)
		}
		parsed, err := ParseRelease(minimum)
		if err != nil || !parsed.released {
			return nil, false, fmt.Errorf("schema version %d records an invalid minimum release", version)
		}
		records = append(records, schemaReleaseRecord{version: version, name: migration, minimum: parsed})
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("read schema release records: %w", err)
	}
	return records, true, nil
}

// verifyTrackedRecords checks that every embedded migration at or below the
// applied version has its matching schema_release record.
func verifyTrackedRecords(records []schemaReleaseRecord, applied int64) error {
	files, err := embeddedMigrationFiles()
	if err != nil {
		return err
	}
	byVersion := make(map[int64]schemaReleaseRecord, len(records))
	for _, record := range records {
		byVersion[record.version] = record
	}
	for _, file := range files {
		if file.version > applied {
			continue
		}
		record, ok := byVersion[file.version]
		if !ok {
			return fmt.Errorf("migration %s does not record its minimum release in schema_release", file.name)
		}
		if record.name != file.name {
			return fmt.Errorf("schema_release version %d names migration %q, want %q", file.version, record.name, file.name)
		}
	}
	return nil
}

// newestRequiredRelease returns the newest minimum release recorded for the
// applied migrations, or nil when there are none.
func newestRequiredRelease(records []schemaReleaseRecord) *Release {
	var newest *Release
	for _, record := range records {
		if newest == nil || newest.OlderThan(record.minimum) {
			minimum := record.minimum
			newest = &minimum
		}
	}
	return newest
}
