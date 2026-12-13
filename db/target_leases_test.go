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

func TestTargetLeaseRequeueMissingLeaseIsNoOp(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	requeued, err := d.RequeueTargetLeaseWithCompoundedBackoff(prefix+"missing.example.com", "root_domain", 1)
	if err != nil {
		t.Fatalf("missing lease returned error: %v", err)
	}
	if requeued {
		t.Fatal("missing lease must not be reported as requeued")
	}
}

func TestRequeueStaleUnownedTargetLeasesMakesClaimAvailable(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	target := prefix + "stale-unowned.example.com"
	if won, err := d.ClaimTargetLease(target, "root_domain"); err != nil || !won {
		t.Fatalf("claim won=%v err=%v", won, err)
	}
	if _, err := d.Exec(`UPDATE target_leases SET updated_at=now()-interval '25 hours' WHERE target=$1 AND kind='root_domain'`, target); err != nil {
		t.Fatal(err)
	}
	n, err := d.RequeueStaleUnownedTargetLeases(StaleUnownedTargetLeaseAge)
	if err != nil || n != 1 {
		t.Fatalf("requeue=%d, %v", n, err)
	}
	if won, err := d.ClaimTargetLease(target, "root_domain"); err != nil || !won {
		t.Fatalf("reclaimed stale pending lease won=%v err=%v", won, err)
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

func TestCalculateTargetBackoff(t *testing.T) {
	cases := []struct {
		attempts int
		want     time.Duration
	}{
		{0, 36 * time.Hour},
		{1, 36 * time.Hour},
		{2, 72 * time.Hour},
		{3, 144 * time.Hour},
		{4, 288 * time.Hour},
		{5, 576 * time.Hour},
		{6, 576 * time.Hour},
		{10, 576 * time.Hour},
	}
	for _, tc := range cases {
		got := CalculateTargetBackoff(tc.attempts)
		if got != tc.want {
			t.Errorf("CalculateTargetBackoff(%d) = %v, want %v", tc.attempts, got, tc.want)
		}
	}
}

func TestTargetLeaseCompoundedExponentialBackoff(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	target := prefix + "compounded.example.com"

	// Initial claim
	if won, err := d.ClaimTargetLease(target, "subdomain"); err != nil || !won {
		t.Fatalf("initial claim won=%v, err=%v", won, err)
	}

	// Requeue 1 (attempts becomes 1, backoff 36h)
	requeued, err := d.RequeueTargetLeaseWithCompoundedBackoff(target, "subdomain", 101)
	if err != nil || !requeued {
		t.Fatalf("requeue 1: requeued=%v, err=%v", requeued, err)
	}

	// Cannot reclaim immediately (36h hasn't passed)
	won, err := d.ClaimTargetLease(target, "subdomain")
	if err != nil {
		t.Fatal(err)
	}
	if won {
		t.Fatal("should not be able to reclaim immediately during 36h backoff")
	}

	// Simulate 37 hours passing
	if _, err := d.Exec(`UPDATE target_leases SET updated_at = now() - interval '37 hours' WHERE target = $1 AND kind = $2`, target, "subdomain"); err != nil {
		t.Fatal(err)
	}

	// Can reclaim after 37h
	won, err = d.ClaimTargetLease(target, "subdomain")
	if err != nil || !won {
		t.Fatalf("claim after 37h won=%v, err=%v", won, err)
	}

	// Requeue 2 (attempts becomes 2, backoff 72h)
	requeued, err = d.RequeueTargetLeaseWithCompoundedBackoff(target, "subdomain", 102)
	if err != nil || !requeued {
		t.Fatalf("requeue 2: requeued=%v, err=%v", requeued, err)
	}

	// Simulate 40 hours passing (less than 72h)
	if _, err := d.Exec(`UPDATE target_leases SET updated_at = now() - interval '40 hours' WHERE target = $1 AND kind = $2`, target, "subdomain"); err != nil {
		t.Fatal(err)
	}
	won, err = d.ClaimTargetLease(target, "subdomain")
	if err != nil {
		t.Fatal(err)
	}
	if won {
		t.Fatal("should not be claimable at 40h when 72h required")
	}

	// Requeue until exhaustion (attempts reach 5)
	// Requeue 3:
	if requeued, err := d.RequeueTargetLeaseWithCompoundedBackoff(target, "subdomain", 103); err != nil || !requeued {
		t.Fatalf("requeue 3 failed: %v", err)
	}
	// Requeue 4:
	if requeued, err := d.RequeueTargetLeaseWithCompoundedBackoff(target, "subdomain", 104); err != nil || !requeued {
		t.Fatalf("requeue 4 failed: %v", err)
	}
	// Requeue 5 (5th attempt): should return requeued=false, state='exhausted'
	requeued, err = d.RequeueTargetLeaseWithCompoundedBackoff(target, "subdomain", 105)
	if err != nil {
		t.Fatal(err)
	}
	if requeued {
		t.Fatal("5th retry should mark exhausted and return requeued=false")
	}

	// Verify state is exhausted in database
	leases, err := d.ListTargetLeases("exhausted", 100)
	if err != nil {
		t.Fatal(err)
	}
	found := findTargetLease(leases, target)
	if found == nil {
		t.Fatalf("lease %q should be listed as exhausted", target)
	}
	if found.Attempts != 5 {
		t.Errorf("attempts = %d, want 5", found.Attempts)
	}

	// Exhausted lease cannot be claimed even after months
	if _, err := d.Exec(`UPDATE target_leases SET updated_at = now() - interval '1 year' WHERE target = $1 AND kind = $2`, target, "subdomain"); err != nil {
		t.Fatal(err)
	}
	won, err = d.ClaimTargetLease(target, "subdomain")
	if err != nil {
		t.Fatal(err)
	}
	if won {
		t.Fatal("exhausted lease should never be claimed")
	}
}

func TestDNSNegativeMarkerBlocksAllKindsUntilExpiry(t *testing.T) {
	d, prefix := targetLeaseFixture(t)
	target := prefix + "dead.example.com"

	if err := d.MarkDNSNegative(target); err != nil {
		t.Fatal(err)
	}
	active, err := d.DNSNegativeActive(target)
	if err != nil || !active {
		t.Fatalf("active after mark = %v, %v; want true", active, err)
	}
	for _, kind := range []string{"root_domain", "seed", "subdomain"} {
		won, err := d.ClaimTargetLease(target, kind)
		if err != nil || won {
			t.Fatalf("claim kind=%s under marker = %v, %v; want false", kind, won, err)
		}
	}
	if _, err := d.Exec(`UPDATE target_leases SET updated_at = now() - interval '25 hours'
WHERE target=$1 AND kind='dns_negative'`, target); err != nil {
		t.Fatal(err)
	}
	active, err = d.DNSNegativeActive(target)
	if err != nil || active {
		t.Fatalf("active after expiry = %v, %v; want false", active, err)
	}
	won, err := d.ClaimTargetLease(target, "root_domain")
	if err != nil || !won {
		t.Fatalf("claim after expiry = %v, %v; want true", won, err)
	}
}
