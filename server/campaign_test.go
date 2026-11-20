package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"forge/db"
)

func campaignFixture(t *testing.T) (*Server, *Manager) {
	t.Helper()
	s, m := newCreationTestServer(t)
	t.Cleanup(func() { _ = m.Close() })
	t.Setenv(campaignEnabledEnv, "")
	t.Setenv(campaignFanoutEnv, "100")
	t.Setenv(campaignMaxActiveEnv, "10")
	t.Setenv(feedSeedEnv, filepath.Join(t.TempDir(), "no-seed"))
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCampaignEnabled)
		_, _ = m.pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, campaignSchedStateKey)
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingWorkers)
	})
	if err := m.pg.SetBool(settingCampaignEnabled, true); err != nil {
		t.Fatal(err)
	}
	return s, m
}

func findCampaignKill(t *testing.T, m *Manager) map[string]any {
	t.Helper()
	for _, task := range m.List() {
		if task == nil || task.Store == nil {
			continue
		}
		acts, _, err := task.Store.ActivityList(nil, 0, 200)
		if err != nil {
			continue
		}
		for _, act := range acts {
			if act.Kind != campaignKillKind {
				continue
			}
			var meta map[string]any
			if json.Unmarshal(act.Metadata, &meta) == nil {
				return meta
			}
		}
	}
	return nil
}

func TestCampaignKillSwitchStopsAdmission(t *testing.T) {
	s, m := campaignFixture(t)
	path := newTestFeed(t, "admit1.example.com\nadmit2.example.com\n")

	s.feedTick(path)
	createdIDs := processedCreatedIDs(t, path)
	if len(createdIDs) != 2 {
		t.Fatalf("tasks before kill = %d, want 2", len(createdIDs))
	}
	running := createdIDs[0]
	statusBefore := m.TaskStatus(running)

	if err := s.stopCampaignAdmissions("operator stop"); err != nil {
		t.Fatalf("stop campaign admissions: %v", err)
	}
	if s.campaignEnabled() {
		t.Fatal("campaign stayed enabled after stopping admissions")
	}

	// More work arrives while the switch is off: two ticks must admit nothing and
	// must keep the queued lines.
	if err := os.WriteFile(path, []byte("late1.example.com\nlate2.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.feedTick(path)
	s.feedTick(path)
	if got := len(processedCreatedIDs(t, path)); got != 2 {
		t.Fatalf("tasks after two killed ticks = %d, want 2", got)
	}
	if targets, _ := feedTargetLines(t, path); targets != 2 {
		t.Fatalf("feed kept %d target lines, want the 2 unprocessed ones", targets)
	}
	if status := m.TaskStatus(running); status != statusBefore {
		t.Fatalf("running task status changed %q -> %q", statusBefore, status)
	}
	meta := findCampaignKill(t, m)
	if meta == nil {
		t.Fatal("no campaign_kill activity recorded")
	}
	if meta["reason"] != "operator stop" {
		t.Fatalf("campaign_kill reason = %v, want operator stop", meta["reason"])
	}
	cleanupTasks(t, m, processedTaskIDs(t, createdIDs))
	t.Logf("tasks=%d retained=%d status=%q kill=%v", len(createdIDs), 2, statusBefore, meta)
}

func TestCampaignReenableResumesWithoutDoubleFire(t *testing.T) {
	s, m := campaignFixture(t)
	path := newTestFeed(t, "resume1.example.com\nresume2.example.com\n")
	if err := m.pg.SetBool(settingCampaignEnabled, false); err != nil {
		t.Fatal(err)
	}

	s.feedTick(path)
	s.feedTick(path)
	if got := len(processedCreatedIDs(t, path)); got != 0 {
		t.Fatalf("tasks admitted while disabled = %d, want 0", got)
	}
	if targets, _ := feedTargetLines(t, path); targets != 2 {
		t.Fatalf("feed lines while disabled = %d, want 2", targets)
	}

	if err := m.pg.SetBool(settingCampaignEnabled, true); err != nil {
		t.Fatal(err)
	}
	s.feedTick(path)
	ids := processedCreatedIDs(t, path)
	if len(ids) != 2 {
		t.Fatalf("tasks after re-enable = %d, want 2", len(ids))
	}
	s.feedTick(path)
	if got := len(processedCreatedIDs(t, path)); got != 2 {
		t.Fatalf("tasks after an extra enabled tick = %d, want 2 (no double fire)", got)
	}
	if targets, _ := feedTargetLines(t, path); targets != 0 {
		t.Fatalf("feed lines after resume = %d, want 0", targets)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate task id %s after re-enable", id)
		}
		seen[id] = true
	}
	cleanupTasks(t, m, processedTaskIDs(t, ids))
	t.Logf("resumed once: tasks=%d unique=%d", len(ids), len(seen))
}

func TestCampaignEmergencyStopPausesLiveTasksAndStopsAdmission(t *testing.T) {
	s, m := campaignFixture(t)
	live, err := m.CreateTask("emergency live", "pause me", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	paused, err := m.CreateTask("emergency paused", "stay paused", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := m.CreateTask("emergency terminal", "leave done", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, task := range []*Task{live, paused, terminal} {
			_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		}
	})

	work := s.engine.execContextFor(context.Background(), live.ID)
	if _, err := s.applyTaskControl(paused, "pause"); err != nil {
		t.Fatalf("pause fixture: %v", err)
	}
	if err := m.SetTaskStatus(terminal.ID, "done"); err != nil {
		t.Fatalf("finish fixture: %v", err)
	}

	results, err := s.emergencyStopCampaign("test emergency")
	if err != nil {
		t.Fatalf("emergency stop: %v", err)
	}
	byID := map[string]campaignStopResult{}
	for _, result := range results {
		byID[result.ID] = result
	}
	for _, id := range []string{live.ID, paused.ID} {
		if result, ok := byID[id]; !ok || !result.OK || result.Status != "paused" {
			t.Fatalf("result for task %s = %+v, want paused success", id, result)
		}
	}
	if _, ok := byID[terminal.ID]; ok {
		t.Fatalf("terminal task %s was included in emergency results", terminal.ID)
	}
	if !s.engine.IsPaused(live.ID) || !live.lifecycleSnapshot().Paused {
		t.Fatalf("live task was not paused: engine=%v lifecycle=%+v", s.engine.IsPaused(live.ID), live.lifecycleSnapshot())
	}
	select {
	case <-work.Done():
	default:
		t.Fatal("emergency stop did not cancel in-flight task work")
	}
	if s.campaignEnabled() {
		t.Fatal("campaign admission remained enabled after emergency stop")
	}
	path := newTestFeed(t, "emergency-late.example.com\n")
	s.feedTick(path)
	if got := len(processedCreatedIDs(t, path)); got != 0 {
		t.Fatalf("tasks admitted after emergency stop = %d, want 0", got)
	}
}

func TestCampaignEmergencyStopRequiresConfirmation(t *testing.T) {
	s, _ := campaignFixture(t)
	rec := httptest.NewRecorder()
	s.campaignEmergencyStop(rec, httptest.NewRequest(http.MethodPost, "/api/system/campaign/emergency-stop", bytes.NewBufferString(`{}`)))
	if rec.Code != http.StatusBadRequest || !s.campaignEnabled() {
		t.Fatalf("unconfirmed emergency stop: status=%d campaign_enabled=%v body=%s", rec.Code, s.campaignEnabled(), rec.Body.String())
	}
}

func TestDelayedCampaignStartDoesNotReviveEmergencyPausedTask(t *testing.T) {
	s, m := campaignFixture(t)
	task, err := m.CreateTask("delayed emergency", "wait for stop", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	launched := make(chan struct{}, 1)
	s.legacyEngineStart = func(*Task) { launched <- struct{}{} }
	done := make(chan struct{})
	go func() {
		s.runDelayedCampaignStart(context.Background(), task, 100*time.Millisecond, "delayed emergency")
		close(done)
	}()
	if _, err := s.emergencyStopCampaign("delayed start test"); err != nil {
		t.Fatal(err)
	}
	// A later re-enable must not turn the already-paused task back into work.
	if err := m.pg.SetBool(settingCampaignEnabled, true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("delayed start did not finish")
	}
	select {
	case <-launched:
		t.Fatal("delayed campaign task launched after emergency stop")
	default:
	}
	if !task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatalf("task was revived: lifecycle=%+v enginePaused=%v", task.lifecycleSnapshot(), s.engine.IsPaused(task.ID))
	}
}

func TestCampaignEmergencyStopSerializesFeedAdmission(t *testing.T) {
	allowFeedTestTargets(t)
	s, m := campaignFixture(t)
	path := newTestFeed(t, "race-admission.example.com\n")
	admitted := make(chan struct{})
	releaseAdmission := make(chan struct{})
	s.campaignAdmissionFn = func() {
		close(admitted)
		<-releaseAdmission
	}
	feedDone := make(chan int, 1)
	go func() { feedDone <- s.processFeedOnce(path) }()
	select {
	case <-admitted:
	case <-time.After(2 * time.Second):
		t.Fatal("feed admission did not reach pre-creation barrier")
	}
	type stopOutcome struct {
		results []campaignStopResult
		err     error
	}
	stopDone := make(chan stopOutcome, 1)
	go func() {
		results, err := s.emergencyStopCampaign("feed admission race")
		stopDone <- stopOutcome{results: results, err: err}
	}()
	select {
	case outcome := <-stopDone:
		t.Fatalf("emergency stop escaped feed admission lock: %v", outcome.err)
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseAdmission)
	if got := <-feedDone; got != 1 {
		t.Fatalf("feed processed %d targets, want 1", got)
	}
	outcome := <-stopDone
	if outcome.err != nil {
		t.Fatal(outcome.err)
	}
	ids := processedCreatedIDs(t, path)
	if len(ids) != 1 {
		t.Fatalf("created task IDs = %v, want one", ids)
	}
	found := false
	for _, result := range outcome.results {
		if result.ID == ids[0] && result.OK && result.Status == "paused" {
			found = true
		}
	}
	if !found {
		t.Fatalf("emergency stop results = %+v, want paused feed task %s", outcome.results, ids[0])
	}
	task, ok := m.Task(ids[0])
	if !ok || !task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatalf("feed task escaped emergency stop: task=%v paused=%v enginePaused=%v", ok, task != nil && task.lifecycleSnapshot().Paused, task != nil && s.engine.IsPaused(task.ID))
	}
	cleanupTasks(t, m, processedTaskIDs(t, ids))
}

func TestCampaignEmergencyStopHandlerPausesAndResumesCheckpoint(t *testing.T) {
	s, m := campaignFixture(t)
	task, err := m.CreateTask("HTTP emergency", "preserve checkpoint", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	checkpoint, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "checkpoint"}, 1, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/system/campaign/emergency-stop", bytes.NewBufferString(`{"confirmed":true}`))
	req.Header.Set("Authorization", "Bearer "+token)
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("emergency stop status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []campaignStopResult `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Items) != 1 || out.Items[0].ID != task.ID || !out.Items[0].OK {
		t.Fatalf("emergency stop response = %s, err=%v", rec.Body.String(), err)
	}
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatalf("resume paused task: %v", err)
	}
	if node, err := task.Store.GetNode(checkpoint); err != nil || node == nil {
		t.Fatalf("checkpoint was not preserved after resume: node=%v err=%v", node, err)
	}
}
