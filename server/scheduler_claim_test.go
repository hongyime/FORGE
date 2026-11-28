package server

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"forge/db"
)

func schedulerClaimPG(t *testing.T) (*Manager, *db.DB) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	return m, m.pg
}

func claimHook(fires *int32) func(string, string, string, int64, bool, string, string) {
	return func(string, string, string, int64, bool, string, string) { atomic.AddInt32(fires, 1) }
}

func TestSchedulerIntervalClaimsExactlyOnce(t *testing.T) {
	_, pg := schedulerClaimPG(t)
	tr, err := pg.CreateTrigger(&db.AgentTrigger{AgentKey: "scheduler-claim-interval", Enabled: true, IntervalSec: 3600, IntervalMessage: "due"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTrigger(tr.ID) })

	var fires int32
	hook := claimHook(&fires)
	// Both nodes read the same trigger (last_fire nil); only the guarded update wins.
	(&Scheduler{pg: pg, fireHook: hook}).fireIntervals([]*db.AgentTrigger{tr})
	(&Scheduler{pg: pg, fireHook: hook}).fireIntervals([]*db.AgentTrigger{tr})
	if got := atomic.LoadInt32(&fires); got != 1 {
		t.Fatalf("interval trigger fired %d times across two schedulers, want 1", got)
	}
}

func TestSchedulerFindingClaimsExactlyOnce(t *testing.T) {
	m, pg := schedulerClaimPG(t)
	task, err := m.CreateTask("scheduler claim finding", "claim one fire", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(tid) })

	var maxNodeID int64
	_ = pg.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM exploration_nodes`).Scan(&maxNodeID)

	var nodeID int64
	if err := pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state, origin)
VALUES($1,'finding','{"summary":"claim me","vulnclass":"TEST","severity":"low"}','confirmed','test') RETURNING id`, task.ExpID).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxNodeID, 10)); err != nil {
		t.Fatal(err)
	}

	var fires int32
	hook := func(_ string, _ string, _ string, taskID int64, _ bool, _ string, _ string) {
		if taskID == tid {
			atomic.AddInt32(&fires, 1)
		}
	}
	triggers := []*db.AgentTrigger{{AgentKey: "scheduler-claim-finding", OnFinding: true, FindingMessage: "new finding"}}
	a := &Scheduler{pg: pg, fireHook: hook}
	b := &Scheduler{pg: pg, fireHook: hook}
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	for _, sc := range []*Scheduler{a, b} {
		go func(sc *Scheduler) {
			defer wg.Done()
			<-start
			sc.fireFindings(triggers)
		}(sc)
	}
	close(start)
	wg.Wait()
	if got := atomic.LoadInt32(&fires); got != 1 {
		t.Fatalf("finding trigger fired %d times across two schedulers, want 1", got)
	}
	// A node that read the pre-claim watermark must lose the stale write.
	if won, err := pg.CompareAndSwapSchedState(schedKeyLastFinding, strconv.FormatInt(maxNodeID, 10), "0"); err != nil || won {
		t.Fatalf("stale finding watermark write won (won=%v err=%v)", won, err)
	}
}
