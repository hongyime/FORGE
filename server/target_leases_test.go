package server

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func uniqueLeaseTarget(prefix string) string {
	return fmt.Sprintf("%s-%d.example.com", prefix, time.Now().UnixNano())
}

func leaseTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestTaskTerminationReleasesTargetLease(t *testing.T) {
	m := leaseTestManager(t)
	target := uniqueLeaseTarget("lease-term")
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target=$1`, target) })

	won, err := m.pg.ClaimTargetLease(target, "root_domain")
	if err != nil || !won {
		t.Fatalf("claim lease won=%v err=%v", won, err)
	}
	task, err := m.CreateTask("lease termination", target, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// Insert finding so task has productive findings and releases as done
	taskIDInt, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := m.pg.Exec(`INSERT INTO findings (task_id, name, vulnclass, severity) VALUES ($1, 'test', 'info', 'low')`, taskIDInt); err != nil {
		t.Fatal(err)
	}

	if _, err := m.SetTaskStatusGuarded(task.ID, "done"); err != nil {
		t.Fatalf("terminate task: %v", err)
	}
	won, err = m.pg.ClaimTargetLease(target, "root_domain")
	if err != nil {
		t.Fatal(err)
	}
	if !won {
		t.Fatal("released target could not be claimed again")
	}
	t.Logf("target=%s reclaimed=%v", target, won)
}

func TestTaskTerminationRequeuesZeroFindingsTarget(t *testing.T) {
	m := leaseTestManager(t)
	target := uniqueLeaseTarget("lease-zero-findings")
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target=$1`, target) })

	won, err := m.pg.ClaimTargetLease(target, "root_domain")
	if err != nil || !won {
		t.Fatalf("claim lease won=%v err=%v", won, err)
	}
	task, err := m.CreateTask("lease zero findings", target, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// No findings inserted; task finishes done
	if _, err := m.SetTaskStatusGuarded(task.ID, "done"); err != nil {
		t.Fatalf("terminate task: %v", err)
	}

	// Should be requeued with backoff, blocking immediate re-claim
	won, err = m.pg.ClaimTargetLease(target, "root_domain")
	if err != nil {
		t.Fatal(err)
	}
	if won {
		t.Fatal("zero-findings target should be requeued with 36h backoff and not claimable immediately")
	}

	// Fast-forward 37 hours: now should be claimable
	if _, err := m.pg.Exec(`UPDATE target_leases SET updated_at = now() - interval '37 hours' WHERE target = $1 AND kind = $2`, target, "root_domain"); err != nil {
		t.Fatal(err)
	}
	won, err = m.pg.ClaimTargetLease(target, "root_domain")
	if err != nil || !won {
		t.Fatalf("target should be claimable after backoff elapsed, won=%v err=%v", won, err)
	}
}

func TestDeletingCampaignTaskReleasesAdmission(t *testing.T) {
	m := leaseTestManager(t)
	t.Setenv(campaignEnabledEnv, "1")
	t.Setenv(campaignFanoutEnv, "1")
	t.Setenv(campaignMaxActiveEnv, "1")
	target := uniqueLeaseTarget("campaign-delete")
	next := uniqueLeaseTarget("campaign-delete-next")
	t.Cleanup(func() {
		m.campaignReleaseTarget(target)
		m.campaignReleaseTarget(next)
	})
	if ok, reason := m.campaignAdmitTarget(target, 1); !ok {
		t.Fatalf("admit target: %s", reason)
	}
	task, err := m.CreateTask("campaign delete", target, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{}); err != nil {
		t.Fatal(err)
	}
	if ok, reason := m.campaignAdmitTarget(next, 1); !ok {
		t.Fatalf("admit after task deletion: %s", reason)
	}
}

func TestLeaseReleaseIsIdempotent(t *testing.T) {
	m := leaseTestManager(t)
	target := uniqueLeaseTarget("lease-idem")
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM target_leases WHERE target=$1`, target) })

	if _, err := m.pg.ClaimTargetLease(target, "root_domain"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := m.pg.ReleaseTargetLease(target, "root_domain", 7, ""); err != nil {
			t.Fatalf("release %d: %v", i+1, err)
		}
	}
	leases, err := m.pg.ListTargetLeases("", 5000)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, lease := range leases {
		if lease.Target != target {
			continue
		}
		count++
		if lease.Attempts != 1 {
			t.Fatalf("attempts = %d, want 1 after a double release", lease.Attempts)
		}
		if lease.State != "done" {
			t.Fatalf("state = %q, want done", lease.State)
		}
	}
	if count != 1 {
		t.Fatalf("lease rows = %d, want exactly 1", count)
	}
}

func TestFailureCounterAndShouldSkipRootHelper(t *testing.T) {
	m := leaseTestManager(t)
	root := uniqueLeaseTarget("fail-root")
	key := targetFailureKey("root_domain", root)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, key) })

	for i := 0; i < 2; i++ {
		if err := m.recordTargetFailure("root_domain", root); err != nil {
			t.Fatal(err)
		}
	}
	if m.shouldSkipRoot(root) {
		t.Fatalf("root became skippable before %d failures", targetFailureLimit)
	}
	if err := m.recordTargetFailure("root_domain", root); err != nil {
		t.Fatal(err)
	}
	if !m.shouldSkipRoot(root) {
		t.Fatalf("root not skippable after %d failures", targetFailureLimit)
	}
	if strings.Contains(key, root) {
		t.Fatalf("scheduler key %q contains the raw target", key)
	}
	if got := m.targetFailureCount("root_domain", root); got != targetFailureLimit {
		t.Fatalf("failure count = %d, want %d", got, targetFailureLimit)
	}
	t.Logf("key=%s count=%d skip=%v", key, m.targetFailureCount("root_domain", root), m.shouldSkipRoot(root))
}

func TestFailureCounterWindowExpires(t *testing.T) {
	m := leaseTestManager(t)
	root := uniqueLeaseTarget("fail-window")
	key := targetFailureKey("root_domain", root)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, key) })

	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	old := targetFailureNow
	targetFailureNow = func() time.Time { return base }
	defer func() { targetFailureNow = old }()

	for i := 0; i < targetFailureLimit; i++ {
		if err := m.recordTargetFailure("root_domain", root); err != nil {
			t.Fatal(err)
		}
	}
	if !m.shouldSkipRoot(root) {
		t.Fatal("root must be skippable inside the window")
	}

	targetFailureNow = func() time.Time { return base.Add(targetFailureWindow + time.Hour) }
	if m.shouldSkipRoot(root) {
		t.Fatal("stale failures must expire outside the 24h window")
	}
	if err := m.recordTargetFailure("root_domain", root); err != nil {
		t.Fatal(err)
	}
	if got := m.targetFailureCount("root_domain", root); got != 1 {
		t.Fatalf("count after expiry = %d, want 1", got)
	}
	if m.shouldSkipRoot(root) {
		t.Fatal("one fresh failure must not skip the root")
	}
	t.Logf("window expired; fresh count=%d", m.targetFailureCount("root_domain", root))
}
