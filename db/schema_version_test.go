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
