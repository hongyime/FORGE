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
	if err := d.DeleteCapabilityCheck(created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CapabilityCheck(created.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("read deleted capability check error = %v, want sql.ErrNoRows", err)
	}
}
