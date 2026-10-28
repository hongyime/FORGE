package db

import (
	"hash/fnv"
	"testing"
	"time"
)

func iocTestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	h := fnv.New32a()
	_, _ = h.Write([]byte(t.Name()))
	taskID := int64(900000000 + h.Sum32()%100000000)
	wipeIOC(t, d, taskID)
	t.Cleanup(func() { wipeIOC(t, d, taskID) })
	return d, taskID
}

func wipeIOC(t *testing.T, d *DB, taskID int64) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM ioc_entities WHERE task_id = $1`, taskID); err != nil {
		t.Logf("cleanup ioc_entities: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM ioc_rejected_pivots WHERE task_id = $1`, taskID); err != nil {
		t.Logf("cleanup ioc_rejected_pivots: %v", err)
	}
}

func TestUpsertIOCEntityDedup(t *testing.T) {
	d, taskID := iocTestDB(t)

	id1, err := d.UpsertIOCEntity(IOCEntityInput{
		TaskID: taskID, Type: "domain", Value: "www.Example.COM", Canonical: "www.example.com",
		Attrs: map[string]any{"registrar": "acme"}, Source: "asset", SourceRef: "asset:1", Confidence: 0.6,
		RawValue: "www.Example.COM",
	})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := d.UpsertIOCEntity(IOCEntityInput{
		TaskID: taskID, Type: "domain", Value: "www.Example.COM", Canonical: "www.example.com",
		Attrs: map[string]any{"asn": "AS13335"}, Source: "rdap", SourceRef: "rdap:1", Confidence: 0.9,
	})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("duplicate upsert created a second row: %d != %d", id1, id2)
	}

	rows, err := d.ListIOCEntities(taskID, "domain", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 row after duplicate upsert, got %d", len(rows))
	}
	got := rows[0]
	if got.Canonical != "www.example.com" {
		t.Fatalf("canonical = %q", got.Canonical)
	}
	if got.Confidence != 0.9 {
		t.Fatalf("confidence should keep the higher value, got %v", got.Confidence)
	}
	if got.Source != "rdap" {
		t.Fatalf("latest non-empty source should win, got %q", got.Source)
	}
	if got.Attrs["registrar"] != "acme" || got.Attrs["asn"] != "AS13335" {
		t.Fatalf("attrs should merge, got %#v", got.Attrs)
	}
}

func TestUpsertIOCEntityFirstSeenKeepsEarliest(t *testing.T) {
	d, taskID := iocTestDB(t)

	if _, err := d.UpsertIOCEntity(IOCEntityInput{
		TaskID: taskID, Type: "ip", Value: "203.0.113.9", Canonical: "203.0.113.9", Confidence: 0.5,
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListIOCEntities(taskID, "ip", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(rows))
	}
	firstSeen := rows[0].FirstSeen
	lastSeen := rows[0].LastSeen

	time.Sleep(20 * time.Millisecond)
	if _, err := d.UpsertIOCEntity(IOCEntityInput{
		TaskID: taskID, Type: "ip", Value: "203.0.113.9", Canonical: "203.0.113.9", Confidence: 0.5,
	}); err != nil {
		t.Fatal(err)
	}
	rows, err = d.ListIOCEntities(taskID, "ip", 10)
	if err != nil {
		t.Fatal(err)
	}
	got := rows[0]
	if !got.FirstSeen.Equal(firstSeen) {
		t.Fatalf("first_seen moved: %v -> %v", firstSeen, got.FirstSeen)
	}
	if !got.LastSeen.After(lastSeen) {
		t.Fatalf("last_seen should advance: %v -> %v", lastSeen, got.LastSeen)
	}
}

func TestListIOCEntitiesTypeFilter(t *testing.T) {
	d, taskID := iocTestDB(t)

	for _, in := range []IOCEntityInput{
		{TaskID: taskID, Type: "domain", Value: "a.example", Canonical: "a.example"},
		{TaskID: taskID, Type: "email", Value: "bob@example.com", Canonical: "bob@example.com"},
	} {
		if _, err := d.UpsertIOCEntity(in); err != nil {
			t.Fatal(err)
		}
	}

	all, err := d.ListIOCEntities(taskID, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(all))
	}
	emails, err := d.ListIOCEntities(taskID, "email", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(emails) != 1 || emails[0].Value != "bob@example.com" {
		t.Fatalf("type filter returned %#v", emails)
	}
}

func TestRejectedPivotRecord(t *testing.T) {
	d, taskID := iocTestDB(t)

	if err := d.RecordRejectedPivot(taskID, "domain", "cdn.example.com", "cdn_or_shared_host"); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordRejectedPivot(taskID, "domain", "cdn.example.com", "still_cdn"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListRejectedPivots(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("duplicate rejection should update, got %d rows", len(rows))
	}
	if rows[0].Reason != "still_cdn" {
		t.Fatalf("reason = %q, want latest", rows[0].Reason)
	}
}

func TestUpsertIOCEntityRejectsMissingFields(t *testing.T) {
	d, _ := iocTestDB(t)
	if _, err := d.UpsertIOCEntity(IOCEntityInput{Type: "domain", Value: "x.example"}); err == nil {
		t.Fatal("expected an error for a missing task id")
	}
	if _, err := d.UpsertIOCEntity(IOCEntityInput{TaskID: 1, Type: "domain"}); err == nil {
		t.Fatal("expected an error for a missing value")
	}
}
