package db

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestCapabilityCheckCRUD(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	created, err := d.CreateCapabilityCheck(CapabilityCheck{
		Technique: "cve", CheckID: "CVE-2026-0001", ReadOnly: true,
		Status: CapabilityCheckTested, Duration: 1500 * time.Millisecond,
		EvidenceRef: "finding:42",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteCapabilityCheck(created.ID) })
	if created.ID == 0 {
		t.Fatal("created capability check has no ID")
	}

	got, err := d.CapabilityCheck(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Technique != "cve" || got.CheckID != "CVE-2026-0001" || !got.ReadOnly ||
		got.Status != CapabilityCheckTested || got.Duration != 1500*time.Millisecond || got.EvidenceRef != "finding:42" {
		t.Fatalf("round-trip = %#v", got)
	}

	got.Status = CapabilityCheckUnsupported
	got.FailureReason = "scanner unavailable"
	if err := d.UpdateCapabilityCheck(*got); err != nil {
		t.Fatal(err)
	}
	updated, err := d.CapabilityCheck(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != CapabilityCheckUnsupported || updated.FailureReason != "scanner unavailable" {
		t.Fatalf("updated = %#v", updated)
	}

	latest, err := d.LatestCapabilityCheck("cve", "CVE-2026-0001")
	if err != nil {
		t.Fatalf("LatestCapabilityCheck: %v", err)
	}
	if latest.ID != created.ID || latest.Status != CapabilityCheckUnsupported {
		t.Fatalf("latest = %#v", latest)
	}

	list, err := d.ListCapabilityChecks("cve")
	if err != nil {
		t.Fatalf("ListCapabilityChecks: %v", err)
	}
	if len(list) == 0 || list[0].ID != created.ID {
		t.Fatalf("list = %#v", list)
	}

	if err := d.DeleteCapabilityCheck(created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CapabilityCheck(created.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("read deleted capability check error = %v, want sql.ErrNoRows", err)
	}
}

func TestValidateCapabilityCheck(t *testing.T) {
	if err := validateCapabilityCheck(CapabilityCheck{CheckID: "c1", Status: CapabilityCheckTested}); err == nil {
		t.Error("expected error for empty technique")
	}
	if err := validateCapabilityCheck(CapabilityCheck{Technique: "t1", Status: CapabilityCheckTested}); err == nil {
		t.Error("expected error for empty check_id")
	}
	if err := validateCapabilityCheck(CapabilityCheck{Technique: "t1", CheckID: "c1", Duration: -1, Status: CapabilityCheckTested}); err == nil {
		t.Error("expected error for negative duration")
	}
	if err := validateCapabilityCheck(CapabilityCheck{Technique: "t1", CheckID: "c1", Status: "invalid_status"}); err == nil {
		t.Error("expected error for invalid status")
	}
	for _, st := range []string{CapabilityCheckImplemented, CapabilityCheckTested, CapabilityCheckUnsupported} {
		if err := validateCapabilityCheck(CapabilityCheck{Technique: "t1", CheckID: "c1", Status: st}); err != nil {
			t.Errorf("unexpected error for valid status %q: %v", st, err)
		}
	}
}
