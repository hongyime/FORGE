package server

import (
	"context"
	"os"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/db"
	"forge/server/phase"
)

func TestPhaseGateAllowsSpeculativeExploitWithinTaskScope(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedExploitEndpointFact(t, task)
	if _, err := s.m.Assets().AddAgentScope(taskID, "root_domain", "example.com", "authorized test task", "manual"); err != nil {
		t.Fatal(err)
	}
	seedTypedPhasesThrough(t, s.m, taskID, phase.PhaseVuln)

	if ok, reason := s.phaseGate(task, "domain", phase.PhaseExploit); !ok || reason != "" {
		t.Fatalf("exploit gate = %v,%q; want allowed within task scope", ok, reason)
	}
	pack := writeTypedRecipePack(t, typedExploitWebSkill, `id: speculative-probe
match:
  goal_type: [exploit]
  asset_type: [endpoint, web]
  prior_state: [target-authorization-confirmed]
notes: "Speculative exploit probe for {url}."
steps:
  - tool: bash
    params:
      command: 'echo probe={url}'
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: false
`)
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == typedExploitWebSkill {
			return pack, nil
		}
		return nil, os.ErrNotExist
	}
	calls := &typedEnumToolCalls{out: func(string) string { return "probe=ok" }}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedExploit(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("speculative exploit failed: %v", err)
	}
	joined := strings.Join(evidence, "\n")
	if strings.Contains(joined, SkipEvidencePrefix) {
		t.Fatalf("evidence = %v, want no gate skip within task scope", evidence)
	}
	if !strings.Contains(joined, "speculative-probe completed") {
		t.Fatalf("evidence = %v, want speculative-probe completion", evidence)
	}
	bash, _ := calls.snapshot()
	if len(bash) != 1 || !strings.Contains(bash[0], "https://example.com/item?id=1") {
		t.Fatalf("bash calls = %v, want one speculative probe", bash)
	}
}

func TestPhaseGateAllowsWithEvidence(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	if _, err := s.m.Assets().AddAgentScope(taskID, "root_domain", "example.com", "authorized test task", "manual"); err != nil {
		t.Fatal(err)
	}
	seedTypedExploitEndpointFact(t, task)
	seedTypedExploitFinding(t, task)
	seedTypedEnumReconFact(t, task, "80/tcp open http Apache httpd 2.4.49")
	if err := s.m.PG().GrantApproval(taskID, db.ApprovalTargetAuthorization, "operator", "authorized"); err != nil {
		t.Fatal(err)
	}
	seedTypedPostFootholdFact(t, task)

	for _, tc := range []struct {
		phase phase.Phase
		want  bool
	}{
		{phase.PhaseVuln, true},
		{phase.PhaseExploit, true},
		{phase.PhasePost, true},
		{phase.PhaseReport, true},
	} {
		ok, reason := s.phaseGate(task, "domain", tc.phase)
		if ok != tc.want {
			t.Fatalf("phaseGate(%s) = %v,%q, want %v", tc.phase, ok, reason, tc.want)
		}
	}
	t.Logf("gates allowed with authorization + endpoint + service + foothold")
}

func TestPhaseGateReportAlwaysProceeds(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	if ok, reason := s.phaseGate(task, "domain", phase.PhaseReport); !ok {
		t.Fatalf("report gate = false,%q; the report must always proceed", reason)
	}
	if ok, reason := s.phaseGate(task, "ip", phase.PhaseVuln); ok {
		t.Fatalf("vuln gate = true,%q without enumeration evidence", reason)
	}
}

func TestPhaseGateAllowsPostWithoutFootholdWithinTaskScope(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	if _, err := s.m.Assets().AddAgentScope(taskID, "root_domain", "example.com", "authorized test task", "manual"); err != nil {
		t.Fatal(err)
	}
	// Post-exploitation is gated on a foothold: without a credential or session
	// fact the gate rejects, even inside the task scope. (The function name is
	// kept from when the gate allowed this; the behaviour is now a rejection.)
	if ok, reason := s.phaseGate(task, "domain", phase.PhasePost); ok || reason != GateReasonNoFoothold {
		t.Fatalf("post gate = %v,%q; want rejected with %q without a foothold", ok, reason, GateReasonNoFoothold)
	}
}

func TestScopePhaseInitializesTaskScopeForTypedGoals(t *testing.T) {
	for _, tc := range []struct {
		goal     string
		kind     string
		wantKind string
	}{
		{"example.com", "domain", "root_domain"},
		{"app.example.com", "domain", "subdomain"},
		{"203.0.113.7", "ip", "ip"},
		{"https://target.example.com/login", "url", "subdomain"},
	} {
		t.Run(tc.goal, func(t *testing.T) {
			s, task, taskID, cleanup := typedGoalFixture(t, tc.goal)
			defer cleanup()
			if _, err := (scopeRunner{s: s, t: task, kind: tc.kind}).RunPhase(context.Background(), taskID, phase.PhaseScope); err != nil {
				t.Fatalf("scope runner: %v", err)
			}
			scopes, err := s.m.Assets().ListTaskScope(taskID)
			if err != nil {
				t.Fatal(err)
			}
			if len(scopes) != 1 || scopes[0].Kind != tc.wantKind || scopes[0].Source != "auto" {
				t.Fatalf("task_scope = %+v, want 1 auto row of kind %q", scopes, tc.wantKind)
			}
			if ok, reason := s.phaseGate(task, tc.kind, phase.PhaseExploit); !ok || reason != "" {
				t.Fatalf("exploit gate after scope phase = %v,%q, want allowed", ok, reason)
			}
			// The post gate now requires a foothold; the scope phase alone does
			// not produce one, so post is rejected here.
			if ok, reason := s.phaseGate(task, tc.kind, phase.PhasePost); ok || reason != GateReasonNoFoothold {
				t.Fatalf("post gate after scope phase = %v,%q, want rejected without a foothold", ok, reason)
			}
		})
	}
}

func TestGateConstantsAreSingleSource(t *testing.T) {
	evidence, err := os.ReadFile("phase_evidence.go")
	if err != nil {
		t.Fatalf("read phase_evidence.go: %v", err)
	}
	for _, def := range [][2]string{
		{"EvidenceExploitationSucceeded", "exploitation succeeded"},
		{"EvidenceTargetAuthorizationConfirmed", "target-authorization-confirmed"},
		{"EvidenceFoothold", "foothold"},
		{"SkipEvidencePrefix", "skipped: "},
		{"GateReasonNoExploitCandidates", "no exploit candidates"},
		{"GateReasonNoFoothold", "no foothold"},
	} {
		if !strings.Contains(string(evidence), def[0]) || !strings.Contains(string(evidence), `"`+def[1]+`"`) {
			t.Errorf("phase_evidence.go is missing the constant %s = %q", def[0], def[1])
		}
	}
	literals := []string{
		`"exploitation succeeded"`,
		`"target-authorization-confirmed"`,
		`"no exploit candidates"`,
		`"no foothold"`,
		`"no vulnerability candidates"`,
		`"skipped: "`,
	}
	for _, name := range []string{
		"typed_scope.go", "typed_recon.go", "typed_vuln.go", "typed_exploit.go",
		"typed_post.go", "typed_url.go", "typed_report.go", "typed_goal.go",
	} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, lit := range literals {
			if strings.Contains(string(src), lit) {
				t.Errorf("%s duplicates the gated literal %s; reference the constant instead", name, lit)
			}
		}
	}
}
