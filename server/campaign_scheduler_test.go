package server

import (
	"fmt"
	"testing"
	"time"
)

func campaignSchedulerFixture(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Setenv(campaignEnabledEnv, "1")
	t.Setenv(campaignFanoutEnv, "4")
	t.Setenv(campaignMaxActiveEnv, "2")
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, campaignSchedStateKey)
		_, _ = m.pg.Exec(`DELETE FROM campaign_work_items WHERE kind='campaign' AND target ~ '^(sched|release|restart|pending)-'`)
		_ = m.Close()
	})
	return m
}

func campaignTestTarget(prefix string, i int) string {
	return fmt.Sprintf("%s-%d-%d.test", prefix, time.Now().UnixNano(), i)
}

func TestCampaignSchedulerNeverExceedsLimits(t *testing.T) {
	m := campaignSchedulerFixture(t)
	admitted := 0
	for i := 0; i < 10; i++ {
		ok, _ := m.campaignAdmitTarget(campaignTestTarget("sched", i), 1)
		if ok {
			admitted++
		}
		active, slots, limit, budget := m.campaignSchedulerSnapshot()
		if active > limit {
			t.Fatalf("active=%d > limit=%d", active, limit)
		}
		if slots > budget {
			t.Fatalf("slots=%d > budget=%d", slots, budget)
		}
	}
	_, _, limit, budget := m.campaignSchedulerSnapshot()
	want := limit
	if budget < want {
		want = budget
	}
	if admitted != want {
		t.Fatalf("admitted=%d, want the effective cap of %d", admitted, want)
	}
}

func TestCampaignPendingReservationDoesNotConsumeActiveFanout(t *testing.T) {
	m := campaignSchedulerFixture(t)
	target := campaignTestTarget("pending", 1)
	if ok, reason := m.campaignAdmitTarget(target, 3); !ok {
		t.Fatalf("reservation refused: %s", reason)
	}
	active, slots, _, _ := m.campaignSchedulerSnapshot()
	if active != 0 || slots != 0 || m.campaignPendingReservations() != 1 {
		t.Fatalf("pending reservation counted as active: active=%d slots=%d pending=%d", active, slots, m.campaignPendingReservations())
	}
	if ok, reason := m.campaignActivateTarget(target, 3); !ok {
		t.Fatalf("activation refused: %s", reason)
	}
	active, slots, _, _ = m.campaignSchedulerSnapshot()
	if active != 1 || slots != 3 || m.campaignPendingReservations() != 0 {
		t.Fatalf("activation counters active=%d slots=%d pending=%d, want 1/3/0", active, slots, m.campaignPendingReservations())
	}
}

func TestCampaignSchedulerReleasesSlotsOnTermination(t *testing.T) {
	m := campaignSchedulerFixture(t)
	first := campaignTestTarget("release", 1)
	second := campaignTestTarget("release", 2)
	third := campaignTestTarget("release", 3)
	if ok, _ := m.campaignAdmitTarget(first, 1); !ok {
		t.Fatal("first admission refused")
	}
	if ok, _ := m.campaignAdmitTarget(second, 1); !ok {
		t.Fatal("second admission refused")
	}
	if ok, reason := m.campaignActivateTarget(first, 1); !ok {
		t.Fatalf("first activation refused: %s", reason)
	}
	if ok, reason := m.campaignActivateTarget(second, 1); !ok {
		t.Fatalf("second activation refused: %s", reason)
	}
	if ok, reason := m.campaignAdmitTarget(third, 1); ok {
		t.Fatal("third admission should be refused at the cap")
	} else if reason != "active_target_limit" {
		t.Fatalf("third admission refusal reason = %q, want active_target_limit", reason)
	}
	m.campaignReleaseTarget(first)
	if ok, reason := m.campaignAdmitTarget(third, 1); !ok {
		t.Fatalf("admission after release refused: %s", reason)
	}
	if ok, reason := m.campaignActivateTarget(third, 1); !ok {
		t.Fatalf("activation after release refused: %s", reason)
	}
	active, slots, _, _ := m.campaignSchedulerSnapshot()
	if active != 2 || slots != 2 {
		t.Fatalf("active=%d slots=%d, want 2/2", active, slots)
	}
}

func TestCampaignSchedulerRestartKeepsBudget(t *testing.T) {
	m := campaignSchedulerFixture(t)
	first := campaignTestTarget("restart", 1)
	if ok, _ := m.campaignAdmitTarget(first, 1); !ok {
		t.Fatal("first admission refused")
	}
	if ok, reason := m.campaignActivateTarget(first, 1); !ok {
		t.Fatalf("first activation refused: %s", reason)
	}
	restarted, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("restarted manager: %v", err)
	}
	defer restarted.Close()
	active, slots, _, _ := restarted.campaignSchedulerSnapshot()
	if active != 1 || slots != 1 {
		t.Fatalf("restored active=%d slots=%d, want 1/1", active, slots)
	}
	second := campaignTestTarget("restart", 2)
	if ok, _ := restarted.campaignAdmitTarget(second, 1); !ok {
		t.Fatal("second admission after restart refused")
	}
	if ok, reason := restarted.campaignActivateTarget(second, 1); !ok {
		t.Fatalf("second activation after restart refused: %s", reason)
	}
	if ok, _ := restarted.campaignAdmitTarget(campaignTestTarget("restart", 3), 1); ok {
		t.Fatal("third admission after restart exceeded the cap")
	}
}
