package server

import (
	"context"
	"os"
	"strings"
	"testing"

	"forge/db"
	"forge/server/phase"
)

func TestPhaseGateBlocksExploitWithoutAuthorization(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedExploitEndpointFact(t, task)
	seedTypedPhasesThrough(t, s.m, taskID, phase.PhaseVuln)

	evidence, err := s.runTypedExploit(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("gated exploit must skip, not fail: %v", err)
	}
	if len(evidence) != 1 || !strings.HasPrefix(evidence[0], "[exploit "+SkipEvidencePrefix) {
		t.Fatalf("evidence = %v, want the shared skip marker", evidence)
	}
	if !strings.Contains(evidence[0], GateReasonNoAuth) {
		t.Fatalf("evidence = %v, want reason %q", evidence, GateReasonNoAuth)
	}
	if err := phase.NewEngine(s.m.PG()).Advance(taskID, phase.PhaseExploit, evidence, ""); err != nil {
		t.Fatalf("skip evidence must advance the phase: %v", err)
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var exploit *phase.Record
	for _, row := range rows {
		if row.Phase == phase.PhaseExploit {
			exploit = row
		}
	}
	if exploit == nil || exploit.Status != phase.Done {
		t.Fatalf("exploit row = %#v, want done after a skip", exploit)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("gated exploit evidence=%v status=%s llm_calls=%d", evidence, exploit.Status, s.engine.TotalLLMCalls(task.ID))
}

func TestPhaseGateAllowsWithEvidence(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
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
