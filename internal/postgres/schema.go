package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// schemaReleaseIntroducedVersion is the migration that creates the
// schema_release table. Before it, release tracking does not exist; from it on,
// the table must exist and record every applied migration.
const schemaReleaseIntroducedVersion int64 = 3

// SchemaState describes how the database schema relates to this server build.
type SchemaState int

const (
	// SchemaStateCurrent means the newest embedded migration is applied and
	// this server release may use the schema.
	SchemaStateCurrent SchemaState = iota
	// SchemaStateBehind means the database has not applied every embedded
	// migration.
	SchemaStateBehind
	// SchemaStateCompatibleAhead means the database applied migrations this
	// build does not embed, but it is a released build, every applied version
	// is tracked, and the recorded minimum release is this build or older.
	SchemaStateCompatibleAhead
	// SchemaStateAhead means the database applied migrations this build cannot
	// verify: either a development build (no release identity) sees a schema
	// with unembedded migrations, or an applied migration has no
	// schema_release row.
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

// querier is the query surface shared by *pgxpool.Pool and *pgx.Conn.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// InspectSchema compares the database schema with the embedded migrations and
// with release. A schema ahead of the embedded set or requiring a newer
// release is reported regardless of auto-migration; callers decide what to do
// about SchemaStateBehind.
//
// When the database is at or beyond schemaReleaseIntroducedVersion, the
// schema_release table must exist. For schemas newer than the embedded set,
// every applied migration must have a schema_release row and the build must
// be a released identity that satisfies the newest recorded minimum release;
// otherwise the schema is not usable.
func InspectSchema(ctx context.Context, pool *pgxpool.Pool, release Release) (SchemaInfo, error) {
	latest, err := latestVersion()
	if err != nil {
		return SchemaInfo{}, err
	}
	versions, err := appliedVersions(ctx, pool)
	if err != nil {
		return SchemaInfo{}, err
	}
	applied := int64(0)
	if len(versions) > 0 {
		applied = versions[len(versions)-1]
	}
	info := SchemaInfo{AppliedVersion: applied, LatestVersion: latest}

	records, tracked, err := schemaReleaseRecords(ctx, pool, applied)
	if err != nil {
		return SchemaInfo{}, err
	}
	if applied > latest {
		if !tracked {
			info.State = SchemaStateAhead
			return info, nil
		}
		if !allAppliedTracked(records, versions) {
			info.State = SchemaStateAhead
			return info, nil
		}
		if err := verifyTrackedRecords(records, latest); err != nil {
			return SchemaInfo{}, err
		}
		required := newestRequiredRelease(records)
		if required != nil {
			info.RequiredRelease = required.String()
			if !release.AtLeast(*required) {
				info.State = SchemaStateNeedsNewerRelease
				return info, nil
			}
		}
		if !release.released {
			info.State = SchemaStateAhead
			return info, nil
		}
		info.State = SchemaStateCompatibleAhead
		return info, nil
	}

	if tracked {
		if err := verifyTrackedRecords(records, applied); err != nil {
			return SchemaInfo{}, err
		}
		required := newestRequiredRelease(records)
		if required != nil {
			info.RequiredRelease = required.String()
			if !release.AtLeast(*required) {
				info.State = SchemaStateNeedsNewerRelease
				return info, nil
			}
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
// migration applied. Readiness uses InspectSchema instead: a released build
// can be ready on a compatible schema ahead of its embedded migrations.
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

// appliedVersions returns the applied goose migration versions greater than
// zero, ordered by version. A missing goose_db_version table means no
// migrations have been applied.
func appliedVersions(ctx context.Context, q querier) ([]int64, error) {
	rows, err := q.Query(ctx, `SELECT version_id FROM goose_db_version WHERE is_applied AND version_id > 0 ORDER BY version_id`)
	if err != nil {
		if isUndefinedTable(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read schema version: %w", err)
	}
	defer rows.Close()
	var versions []int64
	for rows.Next() {
		var version int64
		if err := rows.Scan(&version); err != nil {
			if isUndefinedTable(err) {
				return nil, nil
			}
			return nil, fmt.Errorf("read schema version: %w", err)
		}
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		if isUndefinedTable(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read schema version: %w", err)
	}
	return versions, nil
}

func isUndefinedTable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == undefinedTableCode
}

// schemaReleaseRecords reads the release records for applied migrations.
// tracked is false only when the database predates the schema_release table.
// A database at or beyond schemaReleaseIntroducedVersion must have the table;
// a missing table there is an error rather than silently disabling release
// checks.
func schemaReleaseRecords(ctx context.Context, q querier, applied int64) ([]schemaReleaseRecord, bool, error) {
	if applied <= 0 {
		return nil, false, nil
	}
	rows, err := q.Query(ctx, `SELECT version, migration, minimum_release FROM schema_release WHERE version <= $1 ORDER BY version`, applied)
	if err != nil {
		if isUndefinedTable(err) {
			return missingReleaseRecords(applied)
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
			if isUndefinedTable(err) {
				return missingReleaseRecords(applied)
			}
			return nil, false, fmt.Errorf("read schema release records: %w", err)
		}
		parsed, err := ParseRelease(minimum)
		if err != nil || !parsed.released {
			return nil, false, fmt.Errorf("schema version %d records an invalid minimum release", version)
		}
		records = append(records, schemaReleaseRecord{version: version, name: migration, minimum: parsed})
	}
	if err := rows.Err(); err != nil {
		if isUndefinedTable(err) {
			return missingReleaseRecords(applied)
		}
		return nil, false, fmt.Errorf("read schema release records: %w", err)
	}
	return records, true, nil
}

func missingReleaseRecords(applied int64) ([]schemaReleaseRecord, bool, error) {
	if applied < schemaReleaseIntroducedVersion {
		return nil, false, nil
	}
	return nil, false, fmt.Errorf("schema_release table is missing at schema version %d", applied)
}

// allAppliedTracked reports whether every applied goose migration version has
// a schema_release record.
func allAppliedTracked(records []schemaReleaseRecord, versions []int64) bool {
	tracked := make(map[int64]struct{}, len(records))
	for _, record := range records {
		tracked[record.version] = struct{}{}
	}
	for _, version := range versions {
		if _, ok := tracked[version]; !ok {
			return false
		}
	}
	return true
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
		if newest == nil || newest.olderThan(record.minimum) {
			minimum := record.minimum
			newest = &minimum
		}
	}
	return newest
}
