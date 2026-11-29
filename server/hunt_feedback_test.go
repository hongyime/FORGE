package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"forge/agent"
	"forge/agent/creds"
	"forge/db"
)

type huntOverview struct {
	FindingsTotal int `json:"findings_total"`
	FindingList   []struct {
		ID      int64  `json:"id"`
		Summary string `json:"summary"`
	} `json:"finding_list"`
	AIProfiles []struct {
		Name     string `json:"name"`
		Provider string `json:"provider"`
		KeyHint  string `json:"key_hint"`
	} `json:"ai_profiles"`
}

func readHuntOverview(t *testing.T, store *db.ExplorationStore) huntOverview {
	t.Helper()
	res, err := agent.NewToolSet(store, "planner").GraphOverviewTool().Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("graph_overview failed: err=%v result=%s", err, res.Flatten())
	}
	var ov huntOverview
	if err := json.Unmarshal([]byte(res.Flatten()), &ov); err != nil {
		t.Fatalf("decode graph_overview: %v", err)
	}
	return ov
}

func TestHuntFindingFeedbackVisibleAndDeduped(t *testing.T) {
	m, s, _, _ := newCredsTestServer(t)
	task, err := m.CreateTask("hunt finding feedback", "close the hunt loop", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: fmt.Sprintf("hunt-%d.example", tid),
		TaskID: tid,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		m.pg.DeleteTask(tid)
		_, _ = m.Assets().DeleteByIDs([]int64{assetID})
	})

	ts := agent.NewToolSet(task.Store, "worker")
	ts.SetTaskID(tid)
	ts.SetFindingRecorder(s.evidenceStore())
	notices := 0
	ts.SetNotifyFinding(func(int64, string) { notices++ })
	report := workflowTool(t, ts.WorkerTools(), "report_finding")

	const (
		vulnClass = "CVE-2026-4242"
		summary   = "CVE-2026-4242: fixture finding appears in the next planner round"
	)
	payload := map[string]any{
		"vulnclass": vulnClass,
		"name":      "forge hunt fixture RCE",
		"severity":  "critical",
		"summary":   summary,
		"evidence":  "GET /probe -> 500 with a stack trace",
		"asset_ids": []int64{assetID},
	}
	call := func() db.RecordedFinding {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		res, err := report.Call(t.Context(), raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("report_finding: err=%v result=%s", err, res.Flatten())
		}
		lines := strings.SplitN(res.Flatten(), "\n", 2)
		if len(lines) != 2 {
			t.Fatalf("unexpected report_finding result: %s", res.Flatten())
		}
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(lines[1]), &out); err != nil {
			t.Fatalf("decode recorded finding: %v", err)
		}
		return out
	}

	first := call()

	// Round N+1: the real planner situational context must carry the finding.
	contextAfterFirst := agent.PlannerRoundContextPreview(task.Store, nil)
	if !strings.Contains(contextAfterFirst, vulnClass) || !strings.Contains(contextAfterFirst, summary) {
		t.Fatalf("next-round context omitted the new finding (vulnclass=%v summary=%v)",
			strings.Contains(contextAfterFirst, vulnClass), strings.Contains(contextAfterFirst, summary))
	}
	if got := strings.Count(contextAfterFirst, summary); got != 1 {
		t.Fatalf("next-round context shows the finding %d times, want 1", got)
	}

	firstOverview := readHuntOverview(t, task.Store)
	if firstOverview.FindingsTotal != 1 || len(firstOverview.FindingList) != 1 ||
		firstOverview.FindingList[0].Summary != summary {
		t.Fatalf("graph_overview after first report: total=%d list=%+v", firstOverview.FindingsTotal, firstOverview.FindingList)
	}

	// The same finding reported again must reuse the existing row/node.
	second := call()
	if second.FindingID != first.FindingID || second.NodeID != first.NodeID {
		t.Fatalf("duplicate report minted new ids: first=%d/%d second=%d/%d",
			first.FindingID, first.NodeID, second.FindingID, second.NodeID)
	}
	if first.Deduplicated || !second.Deduplicated {
		t.Fatalf("dedupe flags: first=%v second=%v, want false/true", first.Deduplicated, second.Deduplicated)
	}
	if notices != 1 || ts.Writes().Findings != 1 {
		t.Fatalf("duplicate report emitted another wake/write: wakes=%d writes=%d", notices, ts.Writes().Findings)
	}
	var findingRows, findingNodes int
	if err := m.pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND vulnclass=$2`, tid, vulnClass).Scan(&findingRows); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding'`, task.ExpID).Scan(&findingNodes); err != nil {
		t.Fatal(err)
	}
	if findingRows != 1 || findingNodes != 1 {
		t.Fatalf("duplicate finding rows=%d nodes=%d, want 1/1", findingRows, findingNodes)
	}

	contextAfterSecond := agent.PlannerRoundContextPreview(task.Store, nil)
	if got := strings.Count(contextAfterSecond, summary); got != 1 {
		t.Fatalf("next-round context shows the deduped finding %d times, want 1", got)
	}
	secondOverview := readHuntOverview(t, task.Store)
	if secondOverview.FindingsTotal != 1 || len(secondOverview.FindingList) != 1 {
		t.Fatalf("graph_overview after duplicate report: total=%d list=%+v", secondOverview.FindingsTotal, secondOverview.FindingList)
	}
	t.Logf("finding feedback: finding_id=%d node_id=%d rows=%d nodes=%d context_occurrences=%d overview_total=%d deduped=%v wakes=%d writes=%d",
		first.FindingID, first.NodeID, findingRows, findingNodes,
		strings.Count(contextAfterSecond, summary), secondOverview.FindingsTotal,
		second.Deduplicated, notices, ts.Writes().Findings)
}

func TestHuntCredentialFeedbackMaskedProfile(t *testing.T) {
	m, s, h, tok := newCredsTestServer(t)
	s.credsHome = writeCredsFixtureHome(t, fakeDiscoveredKey)

	task, err := m.CreateTask("hunt credential fixture", "use newly discovered keys", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	name := uniqueProfileName("hunt-cred")
	previousActive := int64(0)
	if active, err := m.pg.ActiveProfile(); err == nil && active != nil {
		previousActive = active.ID
	}
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, name)
		if previousActive != 0 {
			m.pg.SetActiveProfile(previousActive)
		}
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid)
		m.pg.DeleteTask(tid)
	})

	code, body := credsRequest(t, h, tok, "GET", "/api/system/creds/discover", nil)
	if code != 200 {
		t.Fatalf("GET creds/discover = %d", code)
	}
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("discovery response leaked the raw key")
	}
	var rep creds.Report
	if err := json.Unmarshal(body, &rep); err != nil {
		t.Fatalf("decode discovery report: %v", err)
	}
	if rep.Found != 1 || len(rep.Findings) != 1 {
		t.Fatalf("discovery found=%d findings=%d, want 1/1", rep.Found, len(rep.Findings))
	}
	handle := rep.Findings[0].ValueHash
	m.pg.Exec(`DELETE FROM llm_profiles WHERE name=$1`, "discovered-anthropic-"+shortHash(handle))

	code, body = credsRequest(t, h, tok, "POST", "/api/system/creds/profile", map[string]any{
		"value_hash": handle,
		"name":       name,
		"provider":   "anthropic",
		"model":      "claude-opus-4-8",
		"task_id":    tid,
	})
	if code != 200 {
		t.Fatalf("POST creds/profile = %d", code)
	}
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("profile create response leaked the raw key")
	}
	var created struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		Hint      string `json:"hint"`
		Activated bool   `json:"activated"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	wantHint := "..." + fakeDiscoveredKey[len(fakeDiscoveredKey)-4:]
	if created.ID == 0 || created.Name != name || created.Hint != wantHint || !created.Activated {
		t.Fatalf("unexpected create response: id=%d name=%v hint=%v activated=%v",
			created.ID, created.Name == name, created.Hint == wantHint, created.Activated)
	}

	// Round N+1: the planner context must show the masked profile signal and never
	// the raw key.
	contextText := agent.PlannerRoundContextPreview(task.Store, nil)
	if strings.Contains(contextText, fakeDiscoveredKey) {
		t.Fatal("planner context leaked the raw key")
	}
	for _, want := range []string{"ai_profiles", name, "anthropic", wantHint, "AI-capable"} {
		if !strings.Contains(contextText, want) {
			t.Fatalf("planner context missing masked credential signal %q", want)
		}
	}
	overview := readHuntOverview(t, task.Store)
	foundProfile := false
	for _, p := range overview.AIProfiles {
		if p.Name == name {
			foundProfile = p.Provider == "anthropic" && p.KeyHint == wantHint
		}
	}
	if !foundProfile {
		t.Fatalf("graph_overview ai_profiles missing masked row for %q", name)
	}

	// Graph rows: the masked fact must exist and no row may carry the raw key.
	rows, err := m.pg.Query(`SELECT COALESCE(payload::text, '') FROM exploration_nodes WHERE exploration_id=$1`, task.ExpID)
	if err != nil {
		t.Fatal(err)
	}
	sawSignalFact := false
	graphLeaksRaw := false
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if strings.Contains(payload, fakeDiscoveredKey) {
			graphLeaksRaw = true
		}
		if strings.Contains(payload, name) && strings.Contains(payload, "ai_credential") {
			sawSignalFact = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if graphLeaksRaw {
		t.Fatal("an exploration graph row leaked the raw key")
	}
	if !sawSignalFact {
		t.Fatal("masked ai_credential fact missing from the exploration graph")
	}

	// Activities: the masked signal is recorded and carries no raw key.
	acts, _, err := task.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	sawSignalActivity := false
	activityLeaksRaw := false
	for _, a := range acts {
		detail, _ := task.Store.ActivityDetail(a.ID)
		for _, text := range []string{a.Summary, detail, string(a.Metadata)} {
			if strings.Contains(text, fakeDiscoveredKey) {
				activityLeaksRaw = true
			}
		}
		if a.Worker == "creds" && strings.Contains(a.Summary, "AI-capable") {
			sawSignalActivity = true
		}
	}
	if activityLeaksRaw {
		t.Fatal("an activity leaked the raw key")
	}
	if !sawSignalActivity {
		t.Fatal("masked credential activity missing from the task trace")
	}

	// JSON profile list: masked hint visible, raw key absent.
	code, body = credsRequest(t, h, tok, "GET", "/api/llm/profiles", nil)
	if code != 200 {
		t.Fatalf("GET llm/profiles = %d", code)
	}
	if bytes.Contains(body, []byte(fakeDiscoveredKey)) {
		t.Fatal("profile list JSON leaked the raw key")
	}
	var list struct {
		Profiles []struct {
			Name       string `json:"name"`
			APIKeyHint string `json:"api_key_hint"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode profile list: %v", err)
	}
	listed := false
	for _, p := range list.Profiles {
		if p.Name == name {
			listed = p.APIKeyHint == wantHint
		}
	}
	if !listed {
		t.Fatalf("profile list missing masked hint for %q", name)
	}

	t.Logf("credential feedback: profile=%q hint=%q context_has_signal=%v context_leaks_raw=%v graph_signal=%v graph_leaks_raw=%v activity_signal=%v activity_leaks_raw=%v list_leaks_raw=%v",
		name, wantHint, strings.Contains(contextText, name), strings.Contains(contextText, fakeDiscoveredKey),
		sawSignalFact, graphLeaksRaw, sawSignalActivity, activityLeaksRaw, bytes.Contains(body, []byte(fakeDiscoveredKey)))
}
