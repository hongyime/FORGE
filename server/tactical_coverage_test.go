package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
	"time"

	"forge/agent/recipes"
	"forge/db"
	actool "forge/internal/norma/tool"
	"forge/server/autopilot"
	"forge/server/phase"
)

func TestCandidateScopeAndDedupe(t *testing.T) {
	if !candidateInScope("example.com", "www.example.com", "recon") {
		t.Fatal("subdomain of the goal must be in scope")
	}
	if candidateInScope("example.com", "example.com", "recon") {
		t.Fatal("the current goal is not a next target")
	}
	if !candidateInScope("example.com", "evil.example.net", "osint") {
		t.Fatal("authorized task may enqueue an autonomously discovered host")
	}
	if !candidateInScope("203.0.113.7", "ptr.example.com", "recon") {
		t.Fatal("PTR hostname from an IP goal must be in scope")
	}
	if !candidateInScope("203.0.113.7", "198.51.100.9", "recon") {
		t.Fatal("authorized task may enqueue an autonomously discovered IP")
	}
	if !candidateInScope("203.0.113.7", "10.1.1.5", "pivot") {
		t.Fatal("authorized pivot may enqueue an internal IP")
	}
	got := dedupeCandidates("example.com", []ladderCandidate{
		{Target: "www.example.com", Source: "recon"},
		{Target: "HTTPS://WWW.example.com/a", Source: "osint"},
		{Target: "evil.example.net", Source: "osint"},
		{Target: "203.0.113.10", Source: "recon"},
	})
	if len(got) != 3 {
		t.Fatalf("candidates=%v, want deduped subdomain plus discovered hosts", got)
	}
}

func TestEvasionPostureDoesNotClaimUnavailableTLS(t *testing.T) {
	off := evasionPosture("", TLSFirefox)
	if off["proxy_active"] != false || off["utls_guaranteed"] != false || off["firefox_guaranteed"] != false {
		t.Fatalf("proxy off claimed a guarantee: %#v", off)
	}
	if off["transport"] != "header-only" || off["tls_target"] != "firefox" {
		t.Fatalf("proxy off posture=%#v", off)
	}
	on := evasionPosture("127.0.0.1:8080", TLSChrome)
	if on["proxy_active"] != true || on["utls_guaranteed"] != true || on["firefox_guaranteed"] != false {
		t.Fatalf("chrome proxy posture=%#v", on)
	}
	firefox := evasionPosture("127.0.0.1:8080", TLSFirefox)
	if firefox["firefox_guaranteed"] != true || firefox["utls_guaranteed"] != true {
		t.Fatalf("firefox proxy posture=%#v", firefox)
	}
}

func TestQualifyCVERecipeRequiresFindingAndAuthorization(t *testing.T) {
	old := typedPostDestructiveGate
	typedPostDestructiveGate = func() bool { return false }
	defer func() { typedPostDestructiveGate = old }()
	ok := recipes.Recipe{ID: "cve-2021-41773", Preconditions: []string{"target-authorization-confirmed"}}
	if pass, reason := qualifyCVERecipe(ok, []string{`{"summary":"confirmed cve-2021-41773"}`}); !pass {
		t.Fatalf("qualified recipe rejected: %s", reason)
	}
	if pass, reason := qualifyCVERecipe(ok, nil); pass || !strings.Contains(reason, "finding") {
		t.Fatalf("unreferenced CVE pass=%v reason=%s", pass, reason)
	}
	bare := recipes.Recipe{ID: "cve-2021-41773"}
	if pass, _ := qualifyCVERecipe(bare, []string{"cve-2021-41773"}); pass {
		t.Fatal("CVE without authorization precondition was qualified")
	}
	destructive := ok
	destructive.Steps = []recipes.Step{{Tool: "bash", Params: map[string]any{"command": "rm -rf /"}}}
	if pass, reason := qualifyCVERecipe(destructive, []string{"cve-2021-41773"}); pass || !strings.Contains(reason, "destructive") {
		t.Fatalf("destructive CVE pass=%v reason=%s", pass, reason)
	}
}

func TestOSSelectionIsNotFileOrderTruncation(t *testing.T) {
	var list []recipes.Recipe
	for i := 0; i < 9; i++ {
		list = append(list, recipes.Recipe{ID: "gtfobins-0" + string(rune('a'+i)), Preconditions: []string{"os-linux"}})
	}
	list = append(list, recipes.Recipe{ID: "win-last", Preconditions: []string{"os-windows"}})
	got := selectOSRecipes(list, "windows")
	if len(got) != 1 || got[0].ID != "win-last" {
		t.Fatalf("windows selection=%v, want the later windows recipe rather than the first eight files", got)
	}
	if len(selectOSRecipes(list, "linux")) != 9 {
		t.Fatal("linux selection dropped an in-OS recipe")
	}
}

func TestPrivescCatalogSelectorCoversShippedRecipes(t *testing.T) {
	root := ""
	for _, candidate := range []string{"skills", "../skills"} {
		if _, err := os.Stat(filepath.Join(candidate, "privesc-recipes", "recipes")); err == nil {
			root = candidate
			break
		}
	}
	if root == "" {
		t.Fatal("privesc recipes not found")
	}
	privesc, err := recipes.LoadSkill(root, "privesc-recipes")
	if err != nil {
		t.Fatal(err)
	}
	lolbins, err := recipes.LoadSkill(root, "lolbins-recipes")
	if err != nil {
		t.Fatal(err)
	}
	linux := selectOSRecipes(privesc.Recipes(), "linux")
	windows := selectOSRecipes(append(privesc.Recipes(), lolbins.Recipes()...), "windows")
	if len(linux) < 29 {
		t.Fatalf("linux recipes=%d, want the GTFOBins plus linux catalog", len(linux))
	}
	if len(windows) < 25 {
		t.Fatalf("windows recipes=%d, want win privesc plus 15 LOLBins", len(windows))
	}
	for _, rec := range linux {
		if recipeOS(rec) != "linux" {
			t.Fatalf("%s selected for linux", rec.ID)
		}
	}
	ids := map[string]bool{}
	for _, rec := range windows {
		ids[rec.ID] = true
	}
	if !ids["lolbin-certutil"] || !ids["win-privesc-enumerate"] {
		t.Fatalf("windows dispatch missing catalog ids: %v", ids)
	}
	persist, err := recipes.LoadSkill(root, "persistence-recipes")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rec := range persist.Recipes() {
		if rec.ID == "persist-run-key" {
			found = recipeOS(rec) == "windows"
		}
	}
	if !found {
		t.Fatal("persist-run-key is not a windows persistence recipe")
	}
}

func TestParseTacticLinesDropsSecrets(t *testing.T) {
	hosts, routes, handle := parseTacticLines("host=web.example.com\nroute=10.0.0.0/24\npassword=hunter2\ncredential_handle=h1\n")
	if len(hosts) != 1 || hosts[0] != "web.example.com" || len(routes) != 1 || handle != "h1" {
		t.Fatalf("hosts=%v routes=%v handle=%s", hosts, routes, handle)
	}
}

func TestReconContractCapturesDNSSANAndASN(t *testing.T) {
	contract := buildReconContract("example.com", "domain", []reconStepView{
		{Tool: "bash", DNS: map[string][]string{"A": {"203.0.113.10"}, "MX": {"mail.example.com."}}, Output: "DNS:www.example.com, DNS:api.example.com"},
		{Tool: "connector_crtsh", Values: []string{"www.example.com\napi.example.com"}},
		{Tool: "connector_wayback", Values: []string{"https://www.example.com/a", "https://evil.example.net/b"}},
	})
	if len(contract.DNS["A"]) != 1 || contract.DNS["MX"][0] != "mail.example.com" {
		t.Fatalf("dns=%v", contract.DNS)
	}
	if len(contract.TLSSAN) < 2 {
		t.Fatalf("san=%v", contract.TLSSAN)
	}
	if len(contract.OSINT) != 2 {
		t.Fatalf("osint=%v", contract.OSINT)
	}
	if len(contract.IPASN) != 1 || contract.IPASN[0]["ip"] != "203.0.113.10" || contract.IPASN[0]["database"] == "" {
		t.Fatalf("ip_asn=%v", contract.IPASN)
	}
}

func TestTypedReconIPContractIsMoreThanPTR(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "203.0.113.7")
	defer cleanup()
	resolver := &fakePTRResolver{
		addr: map[string][]string{"203.0.113.7": {"ptr.example.com."}},
		ips:  map[string][]string{"ptr.example.com": {"203.0.113.7"}},
	}
	inv := typedReconTestInvoker(t, s.ptrCorrelateToolWith(resolver))
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return inv, func() {}
	}
	if _, err := s.runTypedRecon(context.Background(), task, "ip"); err != nil {
		t.Fatal(err)
	}
	facts, err := task.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatal(err)
	}
	var contract map[string]any
	for _, n := range facts {
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) == nil && payload["kind"] == "recon-contract" {
			contract = payload
		}
	}
	if contract == nil {
		t.Fatal("missing recon contract")
	}
	raw, _ := json.Marshal(contract)
	text := string(raw)
	if !strings.Contains(text, "203.0.113.7") || !strings.Contains(text, "ptr.example.com") {
		t.Fatalf("contract=%s", text)
	}
}

func TestCampaignDequeuesBeyondLegacyBudget(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com"} {
		if _, err := s.m.PG().EnqueueLadderCandidate(db.LadderCandidate{
			TaskID: taskID, DedupeKey: ladderDedupeKey("domain", host), Target: host, Kind: "domain", Source: "recon",
		}); err != nil {
			t.Fatal(err)
		}
	}
	created, err := s.m.PG().EnqueueLadderCandidate(db.LadderCandidate{
		TaskID: taskID, DedupeKey: ladderDedupeKey("domain", "a.example.com"), Target: "a.example.com", Kind: "domain", Source: "recon",
	})
	if err != nil || created {
		t.Fatalf("duplicate created=%v err=%v", created, err)
	}
	runner := &recordingPhaseRunner{}
	s.phaseRunnerFn = func(*Task, string) autopilot.Runner { return runner }
	s.phaseLoopOpts = autopilot.Options{MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {}}
	if !s.runTypedGoalEngine(context.Background(), task) {
		t.Fatal("typed engine did not run")
	}
	if got := len(runner.firstCalls()); got != 7*7 {
		t.Fatalf("phase calls=%d, want 7 iterations (initial goal + 6 queued)", got)
	}
	iterations, err := s.m.PG().ListLadderIterations(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(iterations) != 7 {
		t.Fatalf("iterations=%d, want initial goal plus all 6 queued targets", len(iterations))
	}
	if iterations[len(iterations)-1].Outcome != "exhausted" {
		t.Fatalf("last outcome=%s", iterations[len(iterations)-1].Outcome)
	}
	candidates, err := s.m.PG().ListLadderCandidates(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 6 {
		t.Fatalf("candidates=%d, want 6 after duplicate rejection", len(candidates))
	}
	queued := 0
	for _, c := range candidates {
		if c.Status == "queued" {
			queued++
		}
	}
	if queued != 0 {
		t.Fatalf("queued=%d, want all queued targets drained without legacy budget cap", queued)
	}
	if s.engine.Started(task.ID) {
		t.Fatal("planner closed the loop")
	}
	manifest, err := s.m.PG().LoadEvidenceManifest(taskID, 7)
	if err != nil || manifest == nil || !manifest.Sealed {
		t.Fatalf("manifest=%v err=%v", manifest, err)
	}
	if strings.Contains(string(manifest.Entries), "password") {
		t.Fatalf("manifest stored a secret: %s", manifest.Entries)
	}
}

func TestCampaignRejectsDuplicateIterationCandidateAndContinues(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	if err := s.bootstrapLadderIteration(s.m.PG(), task, taskID, "domain"); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.com", "next.example.com"} {
		if _, err := s.m.PG().EnqueueLadderCandidate(db.LadderCandidate{
			TaskID: taskID, DedupeKey: ladderDedupeKey("domain", host), Target: host, Kind: "domain", Source: "recon",
		}); err != nil {
			t.Fatal(err)
		}
	}
	continued, err := s.advanceLadderCampaign(context.Background(), task, taskID)
	if err != nil || !continued {
		t.Fatalf("advance continued=%v err=%v", continued, err)
	}
	candidates, err := s.m.PG().ListLadderCandidates(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if candidates[0].Status != "rejected" || candidates[0].Reason != "duplicate_iteration" {
		t.Fatalf("duplicate candidate=%+v, want rejected duplicate_iteration", candidates[0])
	}
	if active, err := s.m.PG().ActiveLadderIteration(taskID); err != nil || active == nil || active.Target != "next.example.com" {
		t.Fatalf("active iteration=%+v err=%v", active, err)
	}
}

func TestCampaignResumesIterationAcrossManagerRestart(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "198.51.100.42")
	defer cleanup()
	runner := &recordingPhaseRunner{}
	s.phaseRunnerFn = func(*Task, string) autopilot.Runner { return runner }
	s.phaseLoopOpts = autopilot.Options{MaxCycles: 1, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {}}
	if !s.runTypedGoalEngine(context.Background(), task) {
		t.Fatal("first run failed")
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil || len(rows) != 1 || rows[0].Phase != phase.PhaseScope || rows[0].Status != phase.Done {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	iterations, err := s.m.PG().ListLadderIterations(taskID)
	if err != nil || len(iterations) != 1 || iterations[0].Outcome != "active" || !iterations[0].PhasesReady {
		t.Fatalf("iterations after interrupt=%v err=%v", iterations, err)
	}

	// A new Server and Engine on the same Postgres is the process-restart seam:
	// the iteration row, not the in-memory engine, decides where the ladder resumes.
	second := &Server{m: s.m, engine: NewEngine(s.m), ctx: context.Background()}
	secondRunner := &recordingPhaseRunner{}
	second.phaseRunnerFn = func(*Task, string) autopilot.Runner { return secondRunner }
	second.phaseLoopOpts = autopilot.Options{MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {}}
	if !second.runTypedGoalEngine(context.Background(), task) {
		t.Fatal("restarted engine did not resume")
	}
	if calls := secondRunner.firstCalls(); len(calls) == 0 || calls[0] != phase.PhaseRecon {
		t.Fatalf("resumed calls=%v, want recon next", calls)
	}
	iterations, err = s.m.PG().ListLadderIterations(taskID)
	if err != nil || len(iterations) != 1 || iterations[0].Outcome != "exhausted" {
		t.Fatalf("iterations=%v err=%v", iterations, err)
	}
}
func TestCampaignCancelDoesNotStartNextTarget(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	if _, err := s.m.PG().EnqueueLadderCandidate(db.LadderCandidate{
		TaskID: taskID, DedupeKey: ladderDedupeKey("domain", "www.example.com"),
		Target: "www.example.com", Kind: "domain", Source: "recon",
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runner := &recordingPhaseRunner{onCall: func(p phase.Phase) {
		if p == phase.PhaseReport {
			cancel()
		}
	}}
	s.phaseRunnerFn = func(*Task, string) autopilot.Runner { return runner }
	s.phaseLoopOpts = autopilot.Options{MaxCycles: 16, CycleInterval: time.Nanosecond, Sleep: func(time.Duration) {}}
	if !s.runTypedGoalEngine(ctx, task) {
		t.Fatal("cancelled typed run returned false")
	}
	if got := len(runner.firstCalls()); got != 7 {
		t.Fatalf("calls=%d, want one cancelled pass", got)
	}
	iterations, err := s.m.PG().ListLadderIterations(taskID)
	if err != nil || len(iterations) != 1 || iterations[0].Outcome != "active" {
		t.Fatalf("iterations=%v err=%v", iterations, err)
	}
	next, err := s.m.PG().NextLadderCandidate(taskID)
	if err != nil || next == nil || next.Status != "queued" {
		t.Fatalf("next=%v err=%v", next, err)
	}
}

// TestTacticalTerminalStatus is the L1/O1 example: evade with the proxy off is
// skipped header-only, evade with the proxy on is done, any other state with
// zero executed steps is skipped with a non-empty reason, and one step is done.
func TestTacticalTerminalStatus(t *testing.T) {
	if st, rs := tacticalTerminalStatus("evade", 0, map[string]any{"proxy_active": false}); st != "skipped" || rs != "header-only" {
		t.Fatalf("evade proxy off = %q/%q, want skipped/header-only", st, rs)
	}
	if st, rs := tacticalTerminalStatus("evade", 0, map[string]any{"proxy_active": true}); st != "done" || rs != "" {
		t.Fatalf("evade proxy on = %q/%q, want done/empty", st, rs)
	}
	if st, rs := tacticalTerminalStatus("privesc", 0, nil); st != "skipped" || rs == "" {
		t.Fatalf("privesc 0 steps = %q/%q, want skipped/non-empty", st, rs)
	}
	if st, rs := tacticalTerminalStatus("exfiltrate", 1, nil); st != "done" || rs != "" {
		t.Fatalf("exfiltrate 1 step = %q/%q, want done/empty", st, rs)
	}
}

// TestPropertyTacticalTerminalStatus is
// Feature: finding-verdict-and-outcomes, Property 9: Tactical terminal status.
func TestPropertyTacticalTerminalStatus(t *testing.T) {
	otherStates := []string{"privesc", "persist", "pivot", "exfiltrate"}
	f := func(proxyOn bool, stateIdx uint8, executed uint8) bool {
		st, rs := tacticalTerminalStatus("evade", int(executed), map[string]any{"proxy_active": proxyOn})
		if proxyOn {
			if st != "done" || rs != "" {
				return false
			}
		} else if st != "skipped" || rs != "header-only" {
			return false
		}
		state := otherStates[int(stateIdx)%len(otherStates)]
		ex := int(executed)
		st2, rs2 := tacticalTerminalStatus(state, ex, nil)
		if ex == 0 {
			return st2 == "skipped" && rs2 != ""
		}
		return st2 == "done" && rs2 == ""
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

// TestPropertySkippedResume is
// Feature: finding-verdict-and-outcomes, Property 10: Skipped resume is idempotent.
// For any tactical state whose stored status is skipped, a later runTacticalPost
// (via runTypedPost) leaves that state skipped.
func TestPropertySkippedResume(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedGoalScope(t, s, taskID, "example.com")
	seedTypedPostFootholdFact(t, task)
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "authorized"); err != nil {
		t.Fatal(err)
	}
	// No recipe pack loads, so any state that did run would record zero steps.
	s.engine.recipeSetFn = func(string) (*recipes.Set, error) { return nil, os.ErrNotExist }
	f := func(idx [5]uint8) bool {
		for _, state := range tacticalOrder {
			if err := s.m.PG().SaveTacticalState(db.TacticalState{
				TaskID: taskID, Iteration: 1, State: state, Status: "skipped",
				Attempts: 1, Input: []byte(`{}`), Output: []byte(`{}`),
			}); err != nil {
				return false
			}
		}
		if _, err := s.runTypedPost(context.Background(), task, "domain"); err != nil {
			return false
		}
		rows, err := s.m.PG().LoadTacticalStates(taskID, 1)
		if err != nil || len(rows) != len(tacticalOrder) {
			return false
		}
		for _, row := range rows {
			if row.Status != "skipped" {
				return false
			}
		}
		return true
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatal(err)
	}
}

func TestTacticalSkipRestartAndSAML(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	if _, err := s.runTypedPost(context.Background(), task, "domain"); err != nil {
		t.Fatal(err)
	}
	rows, err := s.m.PG().LoadTacticalStates(taskID, 1)
	if err != nil || len(rows) != len(tacticalOrder) {
		t.Fatalf("skip rows=%v err=%v", rows, err)
	}
	for _, row := range rows {
		if row.Status != "skipped" {
			t.Fatalf("state %s status=%s", row.State, row.Status)
		}
	}
	if _, err := s.m.PG().Exec(`DELETE FROM task_tactical_states WHERE task_id=$1`, taskID); err != nil {
		t.Fatal(err)
	}

	seedTypedGoalScope(t, s, taskID, "example.com")
	seedTypedPostFootholdFact(t, task)
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "authorized"); err != nil {
		t.Fatal(err)
	}
	var privescLoads int
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == "privesc-recipes" || skill == "lolbins-recipes" {
			privescLoads++
		}
		return nil, os.ErrNotExist
	}
	calls := &typedEnumToolCalls{out: func(string) string { return "host=www.example.com" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.runTypedPost(ctx, task, "domain"); err == nil {
		t.Fatal("cancelled post returned nil")
	}
	if privescLoads != 0 {
		t.Fatalf("cancelled post loaded privesc %d times", privescLoads)
	}
	if err := s.m.PG().SaveTacticalState(db.TacticalState{
		TaskID: taskID, Iteration: 1, State: "privesc", Status: "done", Input: []byte(`{}`), Output: []byte(`{}`),
	}); err != nil {
		t.Fatal(err)
	}

	evidence, err := s.runTypedPost(context.Background(), task, "domain")
	if err != nil {
		t.Fatal(err)
	}
	if privescLoads != 0 {
		t.Fatalf("done privesc was loaded again: %d", privescLoads)
	}
	text := strings.Join(evidence, "\n")
	if !strings.Contains(text, "tactical privesc done") || !strings.Contains(text, "saml skipped") {
		t.Fatalf("evidence=%s", text)
	}
	if !strings.Contains(text, "firefox_guaranteed=false") {
		t.Fatalf("evade evidence=%s", text)
	}

	if _, err := task.Store.AddNode(db.KindFact, map[string]any{
		"saml_issuer": "https://idp.example.com", "saml_subject": "user@example.com", "saml_audience": "https://sp.example.com",
	}, 3, "confirmed", "recipe", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalCredentialAccess, "operator", "saml"); err != nil {
		t.Fatal(err)
	}
	if err := s.m.PG().SaveTacticalState(db.TacticalState{
		TaskID: taskID, Iteration: 1, State: "persist", Status: "pending", Input: []byte(`{}`), Output: []byte(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	evidence, err = s.runTypedPost(context.Background(), task, "domain")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(evidence, "\n"), "saml forged sha256=") {
		t.Fatalf("saml evidence=%v", evidence)
	}
	facts, err := task.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range facts {
		if strings.Contains(string(n.Payload), "ForgedToken") || strings.Contains(string(n.Payload), "samlp:Response") {
			t.Fatalf("raw SAML stored in fact %s", n.Payload)
		}
	}
}

func TestExploitHillClimbRetriesThenReenters(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedGoalScope(t, s, taskID, "example.com")
	seedTypedExploitEndpointFact(t, task)
	seedTypedExploitFinding(t, task)
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "authorized"); err != nil {
		t.Fatal(err)
	}
	set := recipes.NewSet(
		recipes.Recipe{ID: "first-fail", Match: recipes.Match{GoalType: recipes.Field{"exploit"}}, Steps: []recipes.Step{{Tool: "bash", Params: map[string]any{"command": "fail-first"}}}},
		recipes.Recipe{ID: "second-ok", Match: recipes.Match{GoalType: recipes.Field{"exploit"}}, Steps: []recipes.Step{{Tool: "bash", Params: map[string]any{"command": "ok-second"}}}},
	)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == typedExploitWebSkill {
			return set, nil
		}
		return nil, os.ErrNotExist
	}
	calls := 0
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return failingThenOKInvoker(t, &calls), func() {}
	}
	evidence, err := s.runTypedExploit(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("hill-climb returned %v evidence=%v", err, evidence)
	}
	if calls != 2 || !strings.Contains(strings.Join(evidence, "\n"), "second-ok") {
		t.Fatalf("calls=%d evidence=%v", calls, evidence)
	}
	attempts, err := s.m.PG().ListAttemptOutcomes(taskID, 1)
	if err != nil || len(attempts) < 2 {
		t.Fatalf("attempts=%v err=%v", attempts, err)
	}

	calls = 0
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == typedExploitWebSkill {
			return recipes.NewSet(recipes.Recipe{
				ID: "only-fail", Match: recipes.Match{GoalType: recipes.Field{"exploit"}},
				Steps: []recipes.Step{{Tool: "bash", Params: map[string]any{"command": "fail-first"}}},
			}), nil
		}
		return nil, os.ErrNotExist
	}
	if err := s.m.PG().Upsert(&phase.Record{TaskID: taskID, Phase: phase.PhaseEnumerate, Status: phase.Done}); err != nil {
		t.Fatal(err)
	}
	_, err = s.runTypedExploit(context.Background(), task, "domain")
	var reenter *autopilot.ReenterError
	if err == nil || !errorsAsReenter(err, &reenter) {
		t.Fatalf("err=%v, want reenter", err)
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	reopened := false
	for _, row := range rows {
		if row.Phase == phase.PhaseEnumerate && row.Status == phase.Pending {
			reopened = true
		}
	}
	if !reopened {
		t.Fatalf("enumerate was not reopened: %+v", rows)
	}
}

func errorsAsReenter(err error, target **autopilot.ReenterError) bool {
	if err == nil {
		return false
	}
	re, ok := err.(*autopilot.ReenterError)
	if !ok {
		return false
	}
	*target = re
	return true
}

func failingThenOKInvoker(t *testing.T, calls *int) recipes.ToolInvoker {
	t.Helper()
	bash := roTool("Bash", "fake bash", objSchema(map[string]any{
		"command": strParam("command"),
	}, "command"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		*calls++
		var args map[string]any
		_ = json.Unmarshal(in, &args)
		cmd, _ := args["command"].(string)
		if strings.Contains(cmd, "fail-first") {
			return actool.Errorf("boom"), nil
		}
		return actool.Text("ok"), nil
	})
	return typedReconTestInvoker(t, bash)
}
