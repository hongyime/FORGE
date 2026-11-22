package db

import (
	"testing"
	"time"
)

func TestTargetLeaseHeartbeat(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	target := prefix + "heartbeat.example.com"

	// Initial claim
	won, err := d.ClaimTargetLease(target, "subdomain")
	if err != nil || !won {
		t.Fatalf("initial claim won=%v, err=%v", won, err)
	}

	// Age the lease to 29 minutes ago (almost stale)
	staleThreshold := time.Now().Add(-29 * time.Minute)
	if _, err := d.Exec(`UPDATE target_leases SET updated_at = $1 WHERE target = $2 AND kind = $3`, staleThreshold, target, "subdomain"); err != nil {
		t.Fatal(err)
	}

	// Heartbeat the lease
	touched, err := d.HeartbeatTargetLease(target, "subdomain")
	if err != nil {
		t.Fatalf("HeartbeatTargetLease err: %v", err)
	}
	if !touched {
		t.Fatal("expected HeartbeatTargetLease to report touched=true for active claimed lease")
	}

	// Verify updated_at is now recent (greater than staleThreshold)
	var updatedAt time.Time
	if err := d.QueryRow(`SELECT updated_at FROM target_leases WHERE target = $1 AND kind = $2`, target, "subdomain").Scan(&updatedAt); err != nil {
		t.Fatal(err)
	}
	if !updatedAt.After(staleThreshold) {
		t.Fatalf("expected updated_at (%v) to be after staleThreshold (%v)", updatedAt, staleThreshold)
	}

	// Reclaim attempt should still lose because lease is now fresh (< 30 min)
	won, err = d.ClaimTargetLease(target, "subdomain")
	if err != nil {
		t.Fatal(err)
	}
	if won {
		t.Fatal("concurrent claim should lose when active lease was heartbeated")
	}

	// Heartbeat on nonexistent or non-claimed lease returns touched=false
	touched, err = d.HeartbeatTargetLease(prefix+"nonexistent.example.com", "subdomain")
	if err != nil {
		t.Fatalf("HeartbeatTargetLease err: %v", err)
	}
	if touched {
		t.Fatal("expected HeartbeatTargetLease to return touched=false for nonexistent lease")
	}
}

func TestAttachTargetLeaseTask(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	target := prefix + "attach.example.com"

	won, err := d.ClaimTargetLease(target, "subdomain")
	if err != nil || !won {
		t.Fatalf("initial claim won=%v, err=%v", won, err)
	}

	// Verify initial task_id is NULL
	var initialTaskID *int64
	if err := d.QueryRow(`SELECT task_id FROM target_leases WHERE target = $1 AND kind = $2`, target, "subdomain").Scan(&initialTaskID); err != nil {
		t.Fatal(err)
	}
	if initialTaskID != nil {
		t.Fatalf("expected initial task_id to be NULL, got %d", *initialTaskID)
	}

	// Attach task ID 98765
	if err := d.AttachTargetLeaseTask(target, "subdomain", 98765); err != nil {
		t.Fatalf("AttachTargetLeaseTask err: %v", err)
	}

	// Verify task_id is now 98765
	var updatedTaskID int64
	if err := d.QueryRow(`SELECT COALESCE(task_id, 0) FROM target_leases WHERE target = $1 AND kind = $2`, target, "subdomain").Scan(&updatedTaskID); err != nil {
		t.Fatal(err)
	}
	if updatedTaskID != 98765 {
		t.Fatalf("expected task_id = 98765, got %d", updatedTaskID)
	}
}
