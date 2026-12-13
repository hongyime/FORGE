package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
	"testing/quick"
	"time"
)

// isolatedOutcomeDB opens a throwaway database so OutcomeCounts, which aggregates
// the whole tasks/findings/activity tables, is not polluted by other tests
// sharing forge_test. The database is dropped on cleanup.
func isolatedOutcomeDB(t *testing.T) *DB {
	t.Helper()
	base := testDSN(t) // skips when no test database is configured
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse test dsn: %v", err)
	}
	name := fmt.Sprintf("forge_test_o%d", time.Now().UnixNano())
	u.Path = "/" + name
	d, err := Open(u.String())
	if err != nil {
		t.Fatalf("open isolated db %q: %v", name, err)
	}
	t.Cleanup(func() {
		d.Close()
		admin := *u
		admin.Path = "/postgres"
		if a, err := sql.Open("pgx", admin.String()); err == nil {
			defer a.Close()
			_, _ = a.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
		}
	})
	return d
}

var outcomeStatuses = []string{"created", "running", "paused", "done", "failed", "timeout"}

// outcomeFixtureTasks creates k tasks in the given database and returns their ids.
func outcomeFixtureTasks(t *testing.T, d *DB, k int) []int64 {
	t.Helper()
	ids := make([]int64, k)
	for i := range ids {
		task, err := d.CreateTask("outcome fixture", "outcome goal", nil, 0, 0)
		if err != nil {
			t.Fatalf("create fixture task: %v", err)
		}
		ids[i] = task.ID
	}
	return ids
}

// TestOutcomeCountsFrozenClock checks every OutcomeCounts task field with a
// frozen clock: the alive filter, the terminal-success divisor (timeout counts
// in the divisor only), the strict 15-minute boundary, and the admission
// partition. (Requirements 3.1-3.4, 4.1-4.4.)
func TestOutcomeCountsFrozenClock(t *testing.T) {
	d := isolatedOutcomeDB(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	old := now.Add(-20 * time.Minute)
	exactly := now.Add(-15 * time.Minute)
	mk := func(status, admission string, createdAt time.Time, deleted, archived bool) {
		task, err := d.CreateTask("outcome", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		var del, arch any
		if deleted {
			del = createdAt
		}
		if archived {
			arch = createdAt
		}
		if _, err := d.Exec(`UPDATE tasks SET status=$2, admission_source=$3, created_at=$4, deleted_at=$5, archived_at=$6 WHERE id=$1`,
			task.ID, status, admission, createdAt, del, arch); err != nil {
			t.Fatal(err)
		}
	}
	mk("done", "manual", old, false, false)
	mk("done", "feed", old, false, false)
	mk("failed", "manual", old, false, false)
	mk("timeout", "endpoint", old, false, false)
	mk("created", "manual", old, false, false)       // older than 15m -> counts
	mk("created", "feed", now, false, false)         // equal to now -> not counted
	mk("created", "endpoint", exactly, false, false) // exactly 15m -> not counted (strict)
	mk("running", "manual", old, false, false)
	mk("paused", "manual", old, false, false)
	mk("done", "manual", old, true, false) // deleted -> excluded
	mk("done", "manual", old, false, true) // archived -> excluded

	snap, err := d.OutcomeCounts(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus := map[string]int{"created": 3, "running": 1, "paused": 1, "done": 2, "failed": 1, "timeout": 1}
	for k, v := range wantStatus {
		if snap.TasksByStatus[k] != v {
			t.Fatalf("tasks_by_status[%q] = %d, want %d (full: %v)", k, snap.TasksByStatus[k], v, snap.TasksByStatus)
		}
	}
	if snap.TerminalSuccess != 0.5 {
		t.Fatalf("terminal_success = %v, want 0.5 (done 2 / done+failed+timeout 4)", snap.TerminalSuccess)
	}
	if snap.CreatedOlderThan15m != 1 {
		t.Fatalf("created_older_than_15m = %d, want 1", snap.CreatedOlderThan15m)
	}
	wantAdm := map[string]int{"manual": 5, "feed": 2, "endpoint": 2}
	for k, v := range wantAdm {
		if snap.AdmissionSource[k] != v {
			t.Fatalf("admission_source[%q] = %d, want %d (full: %v)", k, snap.AdmissionSource[k], v, snap.AdmissionSource)
		}
	}
}

// TestPropertyAliveTaskCounts is
// Feature: finding-verdict-and-outcomes, Property 5: Alive task counts and terminal success.
func TestPropertyAliveTaskCounts(t *testing.T) {
	d := isolatedOutcomeDB(t)
	ids := outcomeFixtureTasks(t, d, 6)
	now := time.Now()
	f := func(st [6]uint8, flags [6]uint8) bool {
		want := map[string]int{"created": 0, "running": 0, "paused": 0, "done": 0, "failed": 0, "timeout": 0}
		for i, id := range ids {
			status := outcomeStatuses[int(st[i])%len(outcomeStatuses)]
			deleted := flags[i]&1 == 1
			archived := flags[i]&2 == 2
			var del, arch any
			if deleted {
				del = now
			}
			if archived {
				arch = now
			}
			if _, err := d.Exec(`UPDATE tasks SET status=$2, deleted_at=$3, archived_at=$4 WHERE id=$1`, id, status, del, arch); err != nil {
				return false
			}
			if !deleted && !archived {
				want[status]++
			}
		}
		snap, err := d.OutcomeCounts(context.Background(), now)
		if err != nil {
			return false
		}
		for k, v := range want {
			if snap.TasksByStatus[k] != v {
				return false
			}
		}
		div := want["done"] + want["failed"] + want["timeout"]
		wantTS := 0.0
		if div > 0 {
			wantTS = float64(want["done"]) / float64(div)
		}
		return snap.TerminalSuccess == wantTS
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

// TestPropertyCreatedTaskAge is
// Feature: finding-verdict-and-outcomes, Property 6: Created-task age.
func TestPropertyCreatedTaskAge(t *testing.T) {
	d := isolatedOutcomeDB(t)
	ids := outcomeFixtureTasks(t, d, 6)
	now := time.Now()
	cutoff := now.Add(-15 * time.Minute)
	f := func(mins [6]uint8, st [6]uint8) bool {
		want := 0
		for i, id := range ids {
			status := outcomeStatuses[int(st[i])%len(outcomeStatuses)]
			createdAt := now.Add(-time.Duration(int(mins[i])%40) * time.Minute)
			if _, err := d.Exec(`UPDATE tasks SET status=$2, created_at=$3, deleted_at=NULL, archived_at=NULL WHERE id=$1`, id, status, createdAt); err != nil {
				return false
			}
			if status == "created" && createdAt.Before(cutoff) {
				want++
			}
		}
		snap, err := d.OutcomeCounts(context.Background(), now)
		return err == nil && snap.CreatedOlderThan15m == want
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

// TestPropertyAdmissionSourcePartition is
// Feature: finding-verdict-and-outcomes, Property 7: Admission source partition.
func TestPropertyAdmissionSourcePartition(t *testing.T) {
	d := isolatedOutcomeDB(t)
	ids := outcomeFixtureTasks(t, d, 6)
	now := time.Now()
	sources := []string{"manual", "feed", "endpoint"}
	f := func(src [6]uint8, flags [6]uint8) bool {
		want := map[string]int{"manual": 0, "feed": 0, "endpoint": 0}
		for i, id := range ids {
			s := sources[int(src[i])%len(sources)]
			deleted := flags[i]&1 == 1
			var del any
			if deleted {
				del = now
			}
			if _, err := d.Exec(`UPDATE tasks SET admission_source=$2, deleted_at=$3, archived_at=NULL WHERE id=$1`, id, s, del); err != nil {
				return false
			}
			if !deleted {
				want[s]++
			}
		}
		snap, err := d.OutcomeCounts(context.Background(), now)
		if err != nil {
			return false
		}
		for k, v := range want {
			if snap.AdmissionSource[k] != v {
				return false
			}
		}
		return true
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

// TestPropertyDecisionSourceBuckets is
// Feature: finding-verdict-and-outcomes, Property 8: Decision source buckets.
func TestPropertyDecisionSourceBuckets(t *testing.T) {
	d := isolatedOutcomeDB(t)
	task, err := d.CreateTask("decision source", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Clean slate: OutcomeCounts aggregates every activity row.
	if _, err := d.Exec(`DELETE FROM activity`); err != nil {
		t.Fatal(err)
	}
	const k = 6
	actIDs := make([]int64, k)
	for i := range actIDs {
		if err := d.QueryRow(`INSERT INTO activity(exploration_id, metadata) VALUES($1,'{}') RETURNING id`, task.ExplorationID).Scan(&actIDs[i]); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		meta   string
		bucket string
	}{
		{`{"decision_source":"rule"}`, "rule"},
		{`{"decision_source":"recipe"}`, "recipe"},
		{`{"decision_source":"planner"}`, "planner"},
		{`{"decision_source":"budget"}`, "budget"},
		{`{"decision_source":""}`, "unknown"},
		{`{"decision_source":"other"}`, "unknown"},
		{`{}`, "unknown"},
	}
	now := time.Now()
	f := func(idx [k]uint8) bool {
		want := map[string]int{"rule": 0, "recipe": 0, "planner": 0, "budget": 0, "unknown": 0}
		for i, id := range actIDs {
			c := cases[int(idx[i])%len(cases)]
			if _, err := d.Exec(`UPDATE activity SET metadata=$2 WHERE id=$1`, id, c.meta); err != nil {
				return false
			}
			want[c.bucket]++
		}
		snap, err := d.OutcomeCounts(context.Background(), now)
		if err != nil {
			return false
		}
		for k, v := range want {
			if snap.DecisionSource[k] != v {
				return false
			}
		}
		return true
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

func TestTaskLifecycleAndDeleteCascade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	tk, err := d.CreateTask("\u8FC1\u79FB\u6D4B\u8BD5", "\u76EE\u6807X", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// populate the exploration subgraph
	es := d.Exploration(tk.ExplorationID)
	if _, err := es.AddIntent(map[string]any{"summary": "x"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	// pause + status
	if err := d.SetPaused(tk.ID, true); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTask(tk.ID)
	if err != nil || got == nil || !got.Paused {
		t.Fatalf("paused not persisted: %+v err=%v", got, err)
	}
	if got.Queued {
		t.Fatalf("new task should not be queued: %+v", got)
	}

	// queued (concurrency-hold) flag round-trips independently of paused
	if err := d.SetQueued(tk.ID, true); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.GetTask(tk.ID); g == nil || !g.Queued {
		t.Fatalf("queued not persisted: %+v", g)
	}
	if err := d.SetQueued(tk.ID, false); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.GetTask(tk.ID); g == nil || g.Queued {
		t.Fatalf("queued not cleared: %+v", g)
	}

	// list contains it
	list, _ := d.ListTasks()
	found := false
	for _, x := range list {
		if x.ID == tk.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("task not in list")
	}

	// delete cascades exploration subgraph
	if err := d.DeleteTask(tk.ID); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.GetTask(tk.ID); g != nil {
		t.Fatalf("task should be gone")
	}
	var nodes int
	d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, tk.ExplorationID).Scan(&nodes)
	if nodes != 0 {
		t.Fatalf("exploration nodes should be cascade-deleted, got %d", nodes)
	}
	var exps int
	d.QueryRow(`SELECT count(*) FROM explorations WHERE id=$1`, tk.ExplorationID).Scan(&exps)
	if exps != 0 {
		t.Fatalf("exploration should be deleted, got %d", exps)
	}
}

func TestTaskAdmissionSourceRoundTripsAndDefaultsManual(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	manual, err := d.CreateTask("manual source", "manual.example", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := d.CreateTaskWithOptions("endpoint source", "https://endpoint.example/app", TaskCreateOptions{AdmissionSource: TaskAdmissionEndpoint})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		id     int64
		source string
	}{{manual.ID, TaskAdmissionManual}, {endpoint.ID, TaskAdmissionEndpoint}} {
		got, err := d.GetTask(want.id)
		if err != nil || got == nil {
			t.Fatalf("get task %d: %v", want.id, err)
		}
		if got.AdmissionSource != want.source {
			t.Fatalf("task %d admission_source=%q, want %q", want.id, got.AdmissionSource, want.source)
		}
	}
	if _, err := d.CreateTaskWithOptions("bad source", "bad.example", TaskCreateOptions{AdmissionSource: "unknown"}); err == nil {
		t.Fatal("invalid admission source was accepted")
	}
}

func TestTaskDeleteCascadeAssets(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	first, err := d.CreateTask("\u7EA7\u8054\u5220\u9664\u6D4B\u8BD5", "\u76EE\u6807A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.CreateTask("\u5171\u4EAB\u8D44\u4EA7\u4FDD\u7559\u6D4B\u8BD5", "\u76EE\u6807B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assets := d.Assets()
	exclusiveID, err := assets.UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("delete-%d.example.test", first.ID),
		TaskID: first.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	sharedDomain := fmt.Sprintf("shared-%d.example.test", first.ID)
	sharedID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: sharedDomain, TaskID: first.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: sharedDomain, TaskID: second.ID}); err != nil {
		t.Fatal(err)
	}
	anchorOnlyDomain := fmt.Sprintf("anchor-only-%d.example.test", first.ID)
	anchorOnlyID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: anchorOnlyDomain})
	if err != nil {
		t.Fatal(err)
	}
	firstOrigin, err := d.Exploration(first.ExplorationID).OriginFactID()
	if err != nil || firstOrigin == 0 {
		t.Fatalf("first origin: id=%d err=%v", firstOrigin, err)
	}
	if err := d.Exploration(first.ExplorationID).Anchor(firstOrigin, anchorOnlyID); err != nil {
		t.Fatal(err)
	}
	protectedDomain := fmt.Sprintf("other-anchor-%d.example.test", first.ID)
	protectedID, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: protectedDomain, TaskID: first.ID})
	if err != nil {
		t.Fatal(err)
	}
	secondOrigin, err := d.Exploration(second.ExplorationID).OriginFactID()
	if err != nil || secondOrigin == 0 {
		t.Fatalf("second origin: id=%d err=%v", secondOrigin, err)
	}
	if err := d.Exploration(second.ExplorationID).Anchor(secondOrigin, protectedID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(first.ID)
		_ = d.DeleteTask(second.ID)
		_, _ = assets.DeleteByIDs([]int64{exclusiveID, sharedID, anchorOnlyID, protectedID})
	})

	hosts, err := assets.HostsByTask(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	hostSet := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		hostSet[host] = true
	}
	if !hostSet[fmt.Sprintf("delete-%d.example.test", first.ID)] || !hostSet[sharedDomain] {
		t.Fatalf("task hosts missing cascade fixtures: %v", hosts)
	}
	deletableHosts, err := assets.HostsForTaskDeletion(first.ID, first.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	deletableSet := make(map[string]bool, len(deletableHosts))
	for _, host := range deletableHosts {
		deletableSet[host] = true
	}
	if !deletableSet[fmt.Sprintf("delete-%d.example.test", first.ID)] || !deletableSet[anchorOnlyDomain] {
		t.Fatalf("exclusive or anchor-only cleanup host missing: %v", deletableHosts)
	}
	if deletableSet[sharedDomain] || deletableSet[protectedDomain] {
		t.Fatalf("shared host was not protected from traffic cleanup: %v", deletableHosts)
	}

	findingID, err := d.AddFinding(first.ID, 0, "__task_delete_cascade__", "", SeverityHigh, "summary", "evidence", "tester", []int64{exclusiveID})
	if err != nil {
		t.Fatal(err)
	}

	result, err := d.DeleteTaskCascade(first.ID, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.AssetsDeleted < 2 || result.AssetsDetached < 2 {
		t.Fatalf("unexpected asset cleanup result: %+v", result)
	}
	if result.FindingsDeleted != 1 {
		t.Fatalf("unexpected finding cleanup result: %+v", result)
	}
	if finding, err := d.GetFinding(findingID); err != nil || finding != nil {
		t.Fatalf("finding should be deleted, got finding=%+v err=%v", finding, err)
	}
	remaining, err := assets.GetByIDs([]int64{exclusiveID, sharedID, anchorOnlyID, protectedID})
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 {
		t.Fatalf("only shared and other-anchored assets should remain, got %+v", remaining)
	}
	byID := make(map[int64]*Asset, len(remaining))
	for _, asset := range remaining {
		byID[asset.ID] = asset
	}
	if shared := byID[sharedID]; shared == nil || len(shared.TaskIDs) != 1 || shared.TaskIDs[0] != second.ID {
		t.Fatalf("deleted task should be detached from shared asset: %+v", shared)
	}
	if protected := byID[protectedID]; protected == nil || len(protected.TaskIDs) != 0 {
		t.Fatalf("other task's anchor should preserve the asset after detaching ownership: %+v", protected)
	}
}

func TestTaskRelationsAndLLMFailoverChain(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	profileIDs := make([]int64, 0, 3)
	for i := 0; i < 3; i++ {
		id, err := d.SaveProfile(&LLMProfile{
			Name: fmt.Sprintf("task-chain-%d-%d", suffix, i), Format: "openai",
			Model: fmt.Sprintf("model-%d-%d", suffix, i), APIKey: "test-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		profileIDs = append(profileIDs, id)
	}

	sourceA, err := d.CreateTask("source A", "goal A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sourceB, err := d.CreateTask("source B", "goal B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	child, err := d.CreateTaskWithOptions("child", "new goal", TaskCreateOptions{
		SourceTaskIDs: []int64{sourceA.ID, sourceB.ID},
		LLMProfileIDs: profileIDs,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(child.ID)
		_ = d.DeleteTask(sourceA.ID)
		_ = d.DeleteTask(sourceB.ID)
		for _, id := range profileIDs {
			_ = d.DeleteProfile(id)
		}
	})

	got, err := d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got.SourceTaskIDs) != fmt.Sprint([]int64{sourceA.ID, sourceB.ID}) {
		t.Fatalf("unexpected direct sources: %v", got.SourceTaskIDs)
	}
	if fmt.Sprint(got.LLMProfileIDs) != fmt.Sprint(profileIDs) || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[0] {
		t.Fatalf("unexpected initial chain: %+v", got)
	}
	initialRevision := got.LLMChainRevision
	if err := d.ReplaceTaskLLMProfiles(child.ID, profileIDs, profileIDs[0]); err != nil {
		t.Fatal(err)
	}
	staleRevision, err := d.MarkTaskLLMProfileQuotaExhaustedAtRevision(child.ID, profileIDs[0], initialRevision, "late quota from prior generation")
	if err != nil {
		t.Fatal(err)
	}
	if !staleRevision.Stale || staleRevision.Advanced || staleRevision.ChainExhausted {
		t.Fatalf("old chain revision changed replacement chain: %+v", staleRevision)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LLMChainRevision <= initialRevision || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[0] {
		t.Fatalf("replacement revision/cursor not preserved: %+v", got)
	}
	replacementRevision := got.LLMChainRevision

	transition, err := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[0], "insufficient_quota")
	if err != nil {
		t.Fatal(err)
	}
	if !transition.Advanced || transition.ChainExhausted || transition.NextProfileID == nil || *transition.NextProfileID != profileIDs[1] {
		t.Fatalf("unexpected first transition: %+v", transition)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LLMChainRevision != replacementRevision+1 {
		t.Fatalf("automatic cursor advance did not increment revision: before=%d after=%d", replacementRevision, got.LLMChainRevision)
	}
	late, err := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[0], "late duplicate")
	if err != nil {
		t.Fatal(err)
	}
	if late.Advanced || late.NextProfileID == nil || *late.NextProfileID != profileIDs[1] {
		t.Fatalf("late failure advanced past current profile: %+v", late)
	}
	if _, err := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[1], "quota_exceeded"); err != nil {
		t.Fatal(err)
	}
	last, err := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[2], "\u4F59\u989D\u4E0D\u8DB3")
	if err != nil {
		t.Fatal(err)
	}
	if !last.Advanced || !last.ChainExhausted || last.NextProfileID != nil {
		t.Fatalf("unexpected exhausted transition: %+v", last)
	}
	duplicateLast, err := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[2], "late final duplicate")
	if err != nil {
		t.Fatal(err)
	}
	if duplicateLast.Advanced || !duplicateLast.ChainExhausted || duplicateLast.NextProfileID != nil {
		t.Fatalf("duplicate final failure must be idempotent: %+v", duplicateLast)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID != nil || got.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("chain exhaustion was not persisted: %+v", got)
	}

	// Two requests can observe the same last active profile. Only the transaction
	// that clears the cursor may report an advance; the late one is idempotent.
	if err := d.ReplaceTaskLLMProfiles(child.ID, []int64{profileIDs[2]}, profileIDs[2]); err != nil {
		t.Fatal(err)
	}
	transitions := make(chan TaskLLMTransition, 2)
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			transition, markErr := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[2], "concurrent final quota")
			if markErr != nil {
				errs <- markErr
				return
			}
			transitions <- transition
		}()
	}
	wg.Wait()
	close(errs)
	close(transitions)
	for markErr := range errs {
		t.Fatal(markErr)
	}
	advanced := 0
	for transition := range transitions {
		if transition.Advanced {
			advanced++
		}
		if !transition.ChainExhausted {
			t.Fatalf("concurrent final transition must report exhausted chain: %+v", transition)
		}
	}
	if advanced != 1 {
		t.Fatalf("last profile advanced %d times, want exactly once", advanced)
	}

	// Starting manually from the middle consumes only candidates after that cursor.
	// Earlier ready profiles must not be revived by hydration or unrelated deletes.
	if err := d.ReplaceTaskLLMProfiles(child.ID, []int64{profileIDs[2], profileIDs[0], profileIDs[1]}, profileIDs[0]); err != nil {
		t.Fatal(err)
	}
	if step, err := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[0], "middle quota"); err != nil || step.NextProfileID == nil || *step.NextProfileID != profileIDs[1] {
		t.Fatalf("middle cursor did not advance to its successor: transition=%+v err=%v", step, err)
	}
	if end, err := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[1], "tail quota"); err != nil || !end.ChainExhausted {
		t.Fatalf("tail did not exhaust manual chain: transition=%+v err=%v", end, err)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID != nil || got.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("hydration revived a profile before the manual cursor: %+v", got)
	}
	unrelatedID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("task-chain-unrelated-%d", suffix), Format: "openai", Model: fmt.Sprintf("other-%d", suffix), APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteProfile(unrelatedID); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID != nil || got.LLMFailoverState != "chain_exhausted" {
		t.Fatalf("deleting an unrelated profile revived an exhausted chain: %+v", got)
	}

	// A call that finishes after its profile was removed from the chain is stale:
	// preserve the new cursor and surface the original provider error upstream.
	if err := d.ReplaceTaskLLMProfiles(child.ID, []int64{profileIDs[2], profileIDs[1]}, profileIDs[2]); err != nil {
		t.Fatal(err)
	}
	stale, err := d.MarkTaskLLMProfileQuotaExhausted(child.ID, profileIDs[0], "obsolete in-flight quota")
	if err != nil {
		t.Fatalf("removed in-flight profile returned an internal error: %v", err)
	}
	if stale.Advanced || stale.ChainExhausted || stale.NextProfileID != nil {
		t.Fatalf("removed in-flight profile changed the replacement chain: %+v", stale)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[2] {
		t.Fatalf("stale failure changed active replacement profile: %+v", got)
	}

	if err := d.ReplaceTaskLLMProfiles(child.ID, []int64{profileIDs[2], profileIDs[0], profileIDs[1]}, profileIDs[0]); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[0] || got.LLMFailoverState != "ready" || got.LLMFailoverReason != "" {
		t.Fatalf("chain reset did not clear failure state: %+v", got)
	}

	if err := d.DeleteProfile(profileIDs[0]); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileIDs[1] {
		t.Fatalf("deleting active profile did not select next ready entry: %+v", got)
	}
	if err := d.DeleteProfile(profileIDs[1]); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveLLMProfileID != nil || len(got.LLMProfileIDs) != 0 || got.LLMFailoverState != "default" {
		t.Fatalf("deleting active chain tail must fall back instead of wrapping: %+v", got)
	}

	if err := d.DeleteTask(sourceA.ID); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got.SourceTaskIDs) != fmt.Sprint([]int64{sourceB.ID}) {
		t.Fatalf("source delete did not cascade only its relation: %v", got.SourceTaskIDs)
	}
}

func TestTaskContextRejectsDuplicatesAndAllowsTerminalLLMEdits(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	source, err := d.CreateTask("source", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(source.ID) })
	if _, err := d.CreateTaskWithOptions("bad", "goal", TaskCreateOptions{SourceTaskIDs: []int64{source.ID, source.ID}}); err == nil {
		t.Fatal("duplicate source task ids should be rejected")
	}

	profileID, err := d.SaveProfile(&LLMProfile{
		Name: fmt.Sprintf("terminal-chain-%d", time.Now().UnixNano()), Format: "openai",
		Model: fmt.Sprintf("terminal-model-%d", time.Now().UnixNano()), APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteProfile(profileID) })

	task, err := d.CreateTask("terminal", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceTaskLLMProfiles(task.ID, []int64{profileID}, profileID); err != nil {
		t.Fatalf("terminal task LLM edit should be allowed: %v", err)
	}
	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got.LLMProfileIDs) != fmt.Sprint([]int64{profileID}) {
		t.Fatalf("terminal task chain not persisted: %v", got.LLMProfileIDs)
	}
	if got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileID {
		t.Fatalf("terminal task active profile not persisted: %v", got.ActiveLLMProfileID)
	}
	if err := d.ReplaceTaskLLMProfiles(task.ID, nil, 0); err != nil {
		t.Fatalf("clearing a terminal task's chain should be allowed: %v", err)
	}
}

func TestCreateTaskWithCompanyScopes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	companyA, _, err := d.Companies().UpsertCompany(fmt.Sprintf("Task Company A %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	companyB, _, err := d.Companies().UpsertCompany(fmt.Sprintf("Task Company B %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	emptyCompany, _, err := d.Companies().UpsertCompany(fmt.Sprintf("Task Empty Company %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM companies WHERE id IN ($1,$2,$3)`, companyA, companyB, emptyCompany)
	})

	existingTask, err := d.CreateTask("existing company asset owner", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(existingTask.ID) })
	var companyAssetA, companyAssetB int64
	domainA := fmt.Sprintf("task-company-a-%d.example.test", suffix)
	domainB := fmt.Sprintf("task-company-b-%d.example.test", suffix)
	if err := d.QueryRow(`
INSERT INTO assets(type, domain, root_domain, company_id, company_source, task_ids)
VALUES ('root_domain',$1,$1,$2,'explicit',ARRAY[$3]::bigint[])
RETURNING id`, domainA, companyA, existingTask.ID).Scan(&companyAssetA); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
INSERT INTO assets(type, domain, root_domain, company_id, company_source)
VALUES ('root_domain',$1,$1,$2,'explicit')
RETURNING id`, domainB, companyB).Scan(&companyAssetB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{companyAssetA, companyAssetB}) })

	task, err := d.CreateTaskWithOptions("company-scoped task", "use company scope", TaskCreateOptions{
		CompanyIDs: []int64{companyA, companyB},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if fmt.Sprint(task.CompanyIDs) != fmt.Sprint([]int64{companyA, companyB}) {
		t.Fatalf("creation result company IDs=%v", task.CompanyIDs)
	}
	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got.CompanyIDs) != fmt.Sprint([]int64{companyA, companyB}) {
		t.Fatalf("hydrated company IDs=%v", got.CompanyIDs)
	}
	var scopeCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='company'`, task.ID).Scan(&scopeCount); err != nil {
		t.Fatal(err)
	}
	if scopeCount != 2 {
		t.Fatalf("company task scope rows=%d want 2", scopeCount)
	}
	assets, err := d.Assets().QueryByTask(task.ID, "root_domain", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 {
		t.Fatalf("company task assets=%d want 2: %+v", len(assets), assets)
	}
	assetByID := make(map[int64]*Asset, len(assets))
	for _, asset := range assets {
		assetByID[asset.ID] = asset
	}
	for assetID, companyName := range map[int64]string{
		companyAssetA: fmt.Sprintf("Task Company A %d", suffix),
		companyAssetB: fmt.Sprintf("Task Company B %d", suffix),
	} {
		asset := assetByID[assetID]
		if asset == nil {
			t.Errorf("company asset %d missing from task", assetID)
			continue
		}
		if asset.TaskSource != taskCompanyAssetSource || asset.TaskSourceSummary != "company linked during task creation: "+companyName {
			t.Errorf("asset %d provenance=%q/%q", assetID, asset.TaskSource, asset.TaskSourceSummary)
		}
	}
	var existingAssociation bool
	if err := d.QueryRow(`SELECT $1=ANY(task_ids) FROM assets WHERE id=$2`, existingTask.ID, companyAssetA).Scan(&existingAssociation); err != nil {
		t.Fatal(err)
	}
	if !existingAssociation {
		t.Fatal("company snapshot removed the asset's existing task association")
	}
	var existingSource string
	if err := d.QueryRow(`SELECT source FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, existingTask.ID, companyAssetA).Scan(&existingSource); err != nil {
		t.Fatal(err)
	}
	if existingSource == taskCompanyAssetSource {
		t.Fatalf("company snapshot overwrote another task's provenance: %q", existingSource)
	}

	emptyTask, err := d.CreateTaskWithOptions("empty company scope", "no current assets", TaskCreateOptions{
		CompanyIDs: []int64{emptyCompany},
	})
	if err != nil {
		t.Fatal(err)
	}
	if assets, err := d.Assets().QueryByTask(emptyTask.ID, "", 10, 0); err != nil || len(assets) != 0 {
		t.Fatalf("empty company task assets=%+v err=%v", assets, err)
	}
	if err := d.DeleteTask(emptyTask.ID); err != nil {
		t.Fatal(err)
	}

	duplicateTask, err := d.CreateTaskWithOptions("duplicate company scope", "deduplicate", TaskCreateOptions{
		CompanyIDs: []int64{companyA, companyA, companyB, companyA},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(duplicateTask.CompanyIDs) != fmt.Sprint([]int64{companyA, companyB}) {
		t.Fatalf("company IDs were not normalized: %v", duplicateTask.CompanyIDs)
	}
	if err := d.DeleteTask(duplicateTask.ID); err != nil {
		t.Fatal(err)
	}

	badDescription := fmt.Sprintf("invalid-company-%d", suffix)
	if _, err := d.CreateTaskWithOptions(badDescription, "rollback", TaskCreateOptions{CompanyIDs: []int64{companyA, 1 << 62}}); !errors.Is(err, ErrTaskCompanyNotFound) {
		t.Fatalf("missing company error=%v, want %v", err, ErrTaskCompanyNotFound)
	}
	var leaked int
	if err := d.QueryRow(`SELECT count(*) FROM explorations WHERE description=$1`, badDescription).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked != 0 {
		t.Fatalf("failed company association leaked %d exploration rows", leaked)
	}
}

// TestListTasksOrderByIDDesc pins list ordering to id-descending. created_at is
// deliberately not the sort key: tasks created in the same instant share a
// timestamp and would reorder between polls; id is unique and monotonic.
func TestListTasksOrderByIDDesc(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	var ids []int64
	for i := range 3 {
		tk, err := d.CreateTask(fmt.Sprintf("order-%d-%d", stamp, i), "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
		ids = append(ids, tk.ID)
	}

	list, err := d.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	// Reduce to just the ids created here; other rows may exist in the shared DB.
	mine := map[int64]bool{ids[0]: true, ids[1]: true, ids[2]: true}
	var seen []int64
	for _, task := range list {
		if mine[task.ID] {
			seen = append(seen, task.ID)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("found %d of the created tasks in the list, want 3", len(seen))
	}
	// Newest (largest id) first.
	if seen[0] != ids[2] || seen[1] != ids[1] || seen[2] != ids[0] {
		t.Fatalf("order=%v, want descending %v", seen, []int64{ids[2], ids[1], ids[0]})
	}
}

func TestTaskLLMTransientFailureCooldown(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()
	profileID, err := d.SaveProfile(&LLMProfile{Name: fmt.Sprintf("transient-failure-%d", stamp), Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteProfile(profileID) })
	task, err := d.CreateTaskWithOptions("transient failure", "retry later", TaskCreateOptions{LLMProfileIDs: []int64{profileID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	transition, err := d.MarkTaskLLMProfileTransientFailureAtRevision(task.ID, profileID, task.LLMChainRevision, "context deadline exceeded")
	if err != nil || !transition.Advanced || !transition.ChainExhausted {
		t.Fatalf("transient transition=%+v err=%v", transition, err)
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil || got.LLMFailoverState != "transient_cooldown" {
		t.Fatalf("transient state=%+v err=%v", got, err)
	}
	if _, err := d.Exec(`UPDATE task_llm_profiles SET exhausted_at=now()-interval '2 minutes' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverTaskLLMProfileCooldowns(task.ID); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTask(task.ID)
	if err != nil || got == nil || got.ActiveLLMProfileID == nil || *got.ActiveLLMProfileID != profileID || got.LLMFailoverState != "ready" {
		t.Fatalf("cooldown recovery=%+v err=%v", got, err)
	}
}

func TestTaskHeartbeatFloorOnCreateAndSchemaRepair(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("hb fixture", "hb-goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) }()
	if task.PlanHeartbeatSeconds != MinPlanHeartbeatSeconds {
		t.Fatalf("created heartbeat = %d, want %d", task.PlanHeartbeatSeconds, MinPlanHeartbeatSeconds)
	}
	if _, err := d.Exec(`UPDATE tasks SET plan_heartbeat_seconds=300 WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE schema_version SET hash='bogus' WHERE version=$1`, schemaVersion); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := applySchemaOnce(ctx, conn); err != nil {
		t.Fatalf("applySchemaOnce: %v", err)
	}
	var hb int
	if err := d.QueryRow(`SELECT plan_heartbeat_seconds FROM tasks WHERE id=$1`, task.ID).Scan(&hb); err != nil {
		t.Fatal(err)
	}
	if hb != MinPlanHeartbeatSeconds {
		t.Fatalf("heartbeat after schema repair = %d, want %d", hb, MinPlanHeartbeatSeconds)
	}
	// An explicit valid value above the floor is unchanged by repair.
	if _, err := d.Exec(`UPDATE tasks SET plan_heartbeat_seconds=900 WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE schema_version SET hash='bogus' WHERE version=$1`, schemaVersion); err != nil {
		t.Fatal(err)
	}
	if err := applySchemaOnce(ctx, conn); err != nil {
		t.Fatalf("applySchemaOnce again: %v", err)
	}
	if err := d.QueryRow(`SELECT plan_heartbeat_seconds FROM tasks WHERE id=$1`, task.ID).Scan(&hb); err != nil {
		t.Fatal(err)
	}
	if hb != 900 {
		t.Fatalf("heartbeat above floor after repair = %d, want 900", hb)
	}
}
