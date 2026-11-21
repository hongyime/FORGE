package db

import (
	"fmt"
	"hash/fnv"
	"testing"
	"time"
)

func targetLeasePrefix(t *testing.T) string {
	t.Helper()
	h := fnv.New32a()
	_, _ = h.Write([]byte(t.Name()))
	return fmt.Sprintf("lease-test-%d-", h.Sum32())
}

func targetLeaseFixture(t *testing.T) (*DB, string) {
	t.Helper()
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	prefix := targetLeasePrefix(t)
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM target_leases WHERE target LIKE $1`, prefix+"%"); err != nil {
			t.Logf("cleanup target_leases: %v", err)
		}
	})
	return d, prefix
}

func findTargetLease(leases []*TargetLease, target string) *TargetLease {
	for _, l := range leases {
		if l.Target == target {
			return l
		}
	}
	return nil
}

func TestTargetLeaseClaimIsOnce(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	target := prefix + "one.example.com"

	won, err := d.ClaimTargetLease(target, "root_domain")
	if err != nil {
		t.Fatal(err)
	}
	if !won {
		t.Fatal("first claim should win")
	}

	won, err = d.ClaimTargetLease(target, "root_domain")
	if err != nil {
		t.Fatal(err)
	}
	if won {
		t.Fatal("second claim of the same target/kind should lose")
	}

	won, err = d.ClaimTargetLease(target, "subdomain")
	if err != nil {
		t.Fatal(err)
	}
	if !won {
		t.Fatal("a different kind is a separate lease")
	}
}

func TestTargetLeaseClaimReclaimsStaleClaim(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	target := prefix + "stale.example.com"
	if won, err := d.ClaimTargetLease(target, "root_domain"); err != nil || !won {
		t.Fatalf("initial claim won=%v err=%v", won, err)
	}
	if _, err := d.Exec(`UPDATE target_leases SET updated_at=$1 WHERE target=$2 AND kind=$3`, time.Now().Add(-31*time.Minute), target, "root_domain"); err != nil {
		t.Fatal(err)
	}
	if won, err := d.ClaimTargetLease(target, "root_domain"); err != nil || !won {
		t.Fatalf("stale claim won=%v err=%v", won, err)
	}
}

func TestTargetLeaseReleaseRecordsResult(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	target := prefix + "release.example.com"

	if _, err := d.ClaimTargetLease(target, "subdomain"); err != nil {
		t.Fatal(err)
	}
	if err := d.ReleaseTargetLease(target, "subdomain", 4242, "boom"); err != nil {
		t.Fatal(err)
	}

	leases, err := d.ListTargetLeases("failed", 5000)
	if err != nil {
		t.Fatal(err)
	}
	got := findTargetLease(leases, target)
	if got == nil {
		t.Fatalf("failed lease for %q not listed", target)
	}
	if got.TaskID != 4242 {
		t.Fatalf("task_id = %d, want 4242", got.TaskID)
	}
	if got.LastError != "boom" {
		t.Fatalf("last_error = %q, want boom", got.LastError)
	}
	if got.Attempts != 1 {
		t.Fatalf("attempts = %d, want 1", got.Attempts)
	}
}

func TestTargetLeaseListFiltersByState(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	done := prefix + "done.example.com"
	failed := prefix + "failed.example.com"

	for _, target := range []string{done, failed} {
		if _, err := d.ClaimTargetLease(target, "root_domain"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.ReleaseTargetLease(done, "root_domain", 11, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.ReleaseTargetLease(failed, "root_domain", 12, "dial tcp: timeout"); err != nil {
		t.Fatal(err)
	}

	doneLeases, err := d.ListTargetLeases("done", 5000)
	if err != nil {
		t.Fatal(err)
	}
	if findTargetLease(doneLeases, done) == nil {
		t.Fatalf("done lease %q not listed", done)
	}
	if findTargetLease(doneLeases, failed) != nil {
		t.Fatalf("failed lease %q leaked into the done list", failed)
	}

	failedLeases, err := d.ListTargetLeases("failed", 5000)
	if err != nil {
		t.Fatal(err)
	}
	if findTargetLease(failedLeases, failed) == nil {
		t.Fatalf("failed lease %q not listed", failed)
	}
	if findTargetLease(failedLeases, done) != nil {
		t.Fatalf("done lease %q leaked into the failed list", done)
	}
}
