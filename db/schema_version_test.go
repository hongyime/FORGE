package db

import (
	"context"
	"testing"
)

func TestSchemaHashGatesReapply(t *testing.T) {
	d := isolatedOutcomeDB(t)
	ctx := context.Background()
	migs, err := loadMigrations()
	if err != nil || len(migs) != 1 {
		t.Fatalf("loadMigrations: migs=%v err=%v", migs, err)
	}
	wantHash := migs[0].hash

	readHash := func() string {
		t.Helper()
		var hash string
		if err := d.QueryRow(`SELECT hash FROM schema_version WHERE version = $1`, schemaVersion).Scan(&hash); err != nil {
			t.Fatalf("read stored schema hash: %v", err)
		}
		return hash
	}
	if got := readHash(); got != wantHash {
		t.Fatalf("fresh DB stored hash = %q, want current schema hash", got)
	}

	if _, err := d.Exec(`UPDATE schema_version SET hash = 'bogus' WHERE version = $1`, schemaVersion); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if schemaIsCurrent(ctx, conn) {
		t.Fatal("corrupted hash must not classify as current")
	}
	if err := applySchemaOnce(ctx, conn); err != nil {
		t.Fatalf("applySchemaOnce after hash corruption: %v", err)
	}
	if got := readHash(); got != wantHash {
		t.Fatalf("hash after re-apply = %q, want current schema hash", got)
	}
	if !schemaIsCurrent(ctx, conn) {
		t.Fatal("re-applied schema must classify as current")
	}
	// A second apply with a matching hash is a no-op success.
	if err := applySchemaOnce(ctx, conn); err != nil {
		t.Fatalf("applySchemaOnce when current: %v", err)
	}
}

// TestMigrationLegacyLedgerBackfills is the N-1 -> N upgrade drill: a
// database created before the migration ledger (single version=2 whole-file
// hash row) must upgrade in place -- v1 row backfilled, legacy row removed,
// existing data untouched.
func TestMigrationLegacyLedgerBackfills(t *testing.T) {
	d := isolatedOutcomeDB(t)
	ctx := context.Background()
	migs, err := loadMigrations()
	if err != nil || len(migs) != 1 {
		t.Fatalf("loadMigrations: migs=%v err=%v", migs, err)
	}
	if err := d.SetSetting("migration_sentinel_v1", "alive"); err != nil {
		t.Fatalf("SetSetting sentinel: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM schema_version WHERE version = $1`, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO schema_version(version, hash) VALUES($1, $2)`, legacySchemaVersion, migs[0].hash); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if schemaIsCurrent(ctx, conn) {
		t.Fatal("legacy ledger must not classify as current")
	}
	if err := applySchemaOnce(ctx, conn); err != nil {
		t.Fatalf("applySchemaOnce legacy upgrade: %v", err)
	}
	var hash string
	if err := d.QueryRow(`SELECT hash FROM schema_version WHERE version = 1`).Scan(&hash); err != nil {
		t.Fatalf("read backfilled v1 row: %v", err)
	}
	if hash != migs[0].hash {
		t.Fatalf("backfilled hash = %q, want %q", hash, migs[0].hash)
	}
	var legacyRows int
	if err := d.QueryRow(`SELECT count(*) FROM schema_version WHERE version = $1`, legacySchemaVersion).Scan(&legacyRows); err != nil {
		t.Fatal(err)
	}
	if legacyRows != 0 {
		t.Fatalf("legacy row not removed after backfill: %d rows", legacyRows)
	}
	if !schemaIsCurrent(ctx, conn) {
		t.Fatal("upgraded ledger must classify as current")
	}
	v, ok, err := d.GetSetting("migration_sentinel_v1")
	if err != nil || !ok || v != "alive" {
		t.Fatalf("sentinel lost in upgrade: %q ok=%v err=%v", v, ok, err)
	}
}
