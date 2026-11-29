package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/db"
	"forge/server/phase"
)

func writeTypedRecipePack(t *testing.T, skill, body string) *recipes.Set {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, skill, "recipes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, skill+".yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := recipes.LoadSkill(root, skill)
	if err != nil {
		t.Fatalf("load temp pack %s: %v", skill, err)
	}
	return set
}

func seedTypedPhasesThrough(t *testing.T, m *Manager, taskID int64, last phase.Phase) {
	t.Helper()
	eng := phase.NewEngine(m.PG())
	for p := phase.PhaseScope; p <= last; p++ {
		if err := eng.Advance(taskID, p, []string{p.String()}, ""); err != nil {
			t.Fatalf("seed phase %s: %v", p, err)
		}
	}
}

func TestTypedVulnRunsNucleiOnCandidates(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "22/tcp open ssh OpenSSH 8.0\n80/tcp open http Apache httpd 2.4.49")
	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773 and CVE-2021-42013"}}}, nil
	})

	pack := writeTypedRecipePack(t, typedVulnSkill, `id: nuclei-exposure-pack
notes: "Exposure scan over {targets_file}."
vars: [targets_file]
steps:
  - tool: bash
    params:
      command: 'nuclei -silent -l {targets_file}'
    needs_llm: false
    timeout_seconds: 10
    continue_on_error: true
`)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill != typedVulnSkill {
			return nil, os.ErrNotExist
		}
		return pack, nil
	}

	hit := `{"template-id":"CVE-2021-41773","type":"http","host":"example.com","matched-at":"http://example.com","matcher-status":true,"info":{"name":"Path Traversal","severity":"high"}}`
	nucleiCalls := 0
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		if !strings.HasPrefix(cmd, "nuclei") {
			return ""
		}
		nucleiCalls++
		if nucleiCalls == 1 {
			return hit
		}
		return ""
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedVuln(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed vuln: %v", err)
	}
	bash, _ := calls.snapshot()
	if got := countPrefix(bash, "nuclei"); got != 2 {
		t.Fatalf("nuclei calls = %d, want one per banner candidate: %v", got, bash)
	}
	if len(evidence) != 2 {
		t.Fatalf("evidence = %v, want one entry per candidate", evidence)
	}
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 confirmed nuclei hit: %v", len(findings), findings)
	}
	facts := typedEnumFactsByRecipe(t, task, typedVulnRecipe)
	if len(facts) != 2 {
		t.Fatalf("vuln facts = %d, want one per candidate: %v", len(facts), facts)
	}
	for _, f := range facts {
		if f["recipe_id"] != typedVulnRecipe || f["phase"] != "vuln" || f["decision_source"] != "recipe" {
			t.Fatalf("vuln fact provenance = %v", f)
		}
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("vuln evidence=%v nuclei_calls=%d findings=%d llm_calls=%d", evidence, nucleiCalls, len(findings), s.engine.TotalLLMCalls(task.ID))
}

func TestTypedVulnSkipsWithoutCandidates(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()

	evidence, err := s.runTypedVuln(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed vuln without scope: %v", err)
	}
	if want := phaseSkipEvidence(phase.PhaseVuln, GateReasonNoScope); len(evidence) != 1 || evidence[0] != want {
		t.Fatalf("evidence = %v, want %q", evidence, want)
	}

	seedTypedGoalScope(t, s, taskID, "example.com")
	evidence, err = s.runTypedVuln(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed vuln without enumeration: %v", err)
	}
	if want := phaseSkipEvidence(phase.PhaseVuln, GateReasonNoEnumeration); len(evidence) != 1 || evidence[0] != want {
		t.Fatalf("evidence = %v, want %q", evidence, want)
	}

	// An enumerated service with no corpus candidate reaches the runner, records
	// the confirmed Phase 3 candidate fact, and returns clean completion evidence.
	seedTypedEnumReconFact(t, task, "22/tcp open ssh OpenSSH 8.9p1")
	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{}, nil
	})
	evidence, err = s.runTypedVuln(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed vuln with no banner candidates: %v", err)
	}
	if len(evidence) != 1 || evidence[0] != "vuln completed findings=0 candidates=0" {
		t.Fatalf("evidence = %v, want Phase 3 completion evidence", evidence)
	}
	facts, err := task.Store.ListByKind(db.KindFact, 10)
	if err != nil {
		t.Fatal(err)
	}
	var candidateFact *db.Node
	for _, f := range facts {
		var payload map[string]any
		if err := json.Unmarshal(f.Payload, &payload); err == nil &&
			payload["phase"] == "vuln" && payload["status"] == "candidate" {
			candidateFact = f
		}
	}
	if candidateFact == nil || candidateFact.State != "confirmed" || len(candidateFact.Payload) == 0 {
		t.Fatalf("formal Phase 3 nodes = %#v, want one confirmed candidate fact", facts)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("vuln skip evidence=%v candidates_skip=%q llm_calls=%d", evidence, typedVulnSkipEvidence, s.engine.TotalLLMCalls(task.ID))
}

func TestTypedVulnBlocksWhenPackMissing(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "80/tcp open http Apache httpd 2.4.49")
	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773"}}}, nil
	})
	seedTypedPhasesThrough(t, s.m, taskID, phase.PhaseEnumerate)
	s.engine.recipeSetFn = func(string) (*recipes.Set, error) {
		return nil, os.ErrNotExist
	}

	if _, err := s.runTypedVuln(context.Background(), task, "domain"); err == nil {
		t.Fatal("run typed vuln with a missing pack returned no error")
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var vuln *phase.Record
	for _, row := range rows {
		if row.Phase == phase.PhaseVuln {
			vuln = row
		}
	}
	if vuln == nil || vuln.Status != phase.Blocked {
		t.Fatalf("vuln phase row = %#v, want blocked", vuln)
	}
	if vuln.BlockedReason != "nuclei-recipes pack missing" {
		t.Fatalf("blocked reason = %q, want nuclei-recipes pack missing", vuln.BlockedReason)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("vuln blocked reason=%q status=%s llm_calls=%d", vuln.BlockedReason, vuln.Status, s.engine.TotalLLMCalls(task.ID))
}

func TestVulnMissingBinaryNotReportedOK(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "80/tcp open http Apache httpd 2.4.49")
	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773"}}}, nil
	})

	pack := writeTypedRecipePack(t, typedVulnSkill, `id: nuclei-exposure-pack
notes: "Exposure scan over {targets_file}."
vars: [targets_file]
steps:
  - tool: bash
    params:
      command: 'nuclei -silent -l {targets_file}'
    needs_llm: false
    timeout_seconds: 10
    continue_on_error: true
`)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill != typedVulnSkill {
			return nil, os.ErrNotExist
		}
		return pack, nil
	}
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		if strings.HasPrefix(cmd, "nuclei") {
			return "bash: line 1: nuclei: command not found"
		}
		return ""
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedVuln(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed vuln: %v", err)
	}
	joined := strings.Join(evidence, "\n")
	if strings.Contains(joined, " ok ") || strings.Contains(joined, " ok findings=") {
		t.Fatalf("evidence = %v, want no ok for a missing scanner", evidence)
	}
	if !strings.Contains(joined, "binary_missing:nuclei") {
		t.Fatalf("evidence = %v, want the binary_missing reason", evidence)
	}
	facts := typedEnumFactsByRecipe(t, task, typedVulnRecipe)
	if len(facts) != 1 {
		t.Fatalf("vuln facts = %d, want 1: %v", len(facts), facts)
	}
	if facts[0]["status"] != "skipped" || facts[0]["binary_missing"] != "nuclei" {
		t.Fatalf("vuln fact = %v, want status=skipped binary_missing=nuclei", facts[0])
	}
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("findings = %d, want 0", len(findings))
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("vuln evidence=%v facts=%v llm_calls=%d", evidence, facts, s.engine.TotalLLMCalls(task.ID))
}

func TestTypedVulnFallbackServerHeaderBanner(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "80/tcp open http")
	_, err := task.Store.AddNode(db.KindFact, map[string]any{
		"phase": "enumerate", "decision_source": "recipe", "recipe_id": "http-fingerprint",
		"tool": "WebFetch", "status": "ok", "output": "[200 OK] http://example.com\nServer: Apache/2.4.49\n",
	}, 1, "confirmed", "recipe", nil)
	if err != nil {
		t.Fatalf("create web fact: %v", err)
	}

	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773"}}}, nil
	})

	pack := writeTypedRecipePack(t, typedVulnSkill, `id: nuclei-exposure-pack
notes: "Exposure scan over {targets_file}."
vars: [targets_file]
steps:
  - tool: bash
    params:
      command: 'nuclei -silent -l {targets_file}'
    needs_llm: false
    timeout_seconds: 10
    continue_on_error: true
`)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill != typedVulnSkill {
			return nil, os.ErrNotExist
		}
		return pack, nil
	}

	hit := `{"template-id":"CVE-2021-41773","type":"http","host":"example.com","matched-at":"http://example.com","matcher-status":true,"info":{"name":"Path Traversal","severity":"high"}}`
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		if strings.HasPrefix(cmd, "nuclei") {
			return hit
		}
		return ""
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedVuln(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed vuln: %v", err)
	}
	bash, _ := calls.snapshot()
	if got := countPrefix(bash, "nuclei"); got != 1 {
		t.Fatalf("nuclei calls = %d, want 1 from fallback server header: %v", got, bash)
	}
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 confirmed nuclei hit: %v", len(findings), findings)
	}
	t.Logf("vuln evidence=%v findings=%d", evidence, len(findings))
}
