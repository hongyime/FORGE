package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"forge/agent/recipes"
	"forge/db"
	actool "forge/internal/norma/tool"
	"forge/server/phase"
)

func seedTypedEnumReconFact(t *testing.T, task *Task, output string) {
	t.Helper()
	_, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary": "recon nmap", "kind": "recon", "provenance": "recipe",
		"decision_source": "recipe", "recipe_id": "nmap-service-enum",
		"tool": "bash", "status": "ok", "output": output,
	}, 4, "confirmed", "recipe", nil)
	if err != nil {
		t.Fatalf("seed recon fact: %v", err)
	}
}

type typedEnumToolCalls struct {
	mu   sync.Mutex
	bash []string
	web  []string
	out  func(command string) string
}

func (c *typedEnumToolCalls) recordBash(cmd string) {
	c.mu.Lock()
	c.bash = append(c.bash, cmd)
	c.mu.Unlock()
}

func (c *typedEnumToolCalls) invoker(t *testing.T) recipes.ToolInvoker {
	t.Helper()
	bash := roTool("Bash", "fake bash", objSchema(map[string]any{
		"command": strParam("command"),
	}, "command"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		var args map[string]any
		_ = json.Unmarshal(in, &args)
		cmd, _ := args["command"].(string)
		c.recordBash(cmd)
		if c.out != nil {
			return actool.Text(c.out(cmd)), nil
		}
		return actool.Text(""), nil
	})
	web := roTool("WebFetch", "fake webfetch", objSchema(map[string]any{
		"url": strParam("url"),
	}, "url"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		var args map[string]any
		_ = json.Unmarshal(in, &args)
		u, _ := args["url"].(string)
		c.mu.Lock()
		c.web = append(c.web, u)
		c.mu.Unlock()
		return actool.Text("HTTP/1.1 200 OK\nServer: Apache/2.4.49"), nil
	})
	return typedReconTestInvoker(t, bash, web)
}

func (c *typedEnumToolCalls) snapshot() (bash, web []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.bash...), append([]string(nil), c.web...)
}

func countPrefix(calls []string, prefix string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func typedEnumFactsByRecipe(t *testing.T, task *Task, recipeID string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, f := range typedReconFacts(t, task) {
		if f["recipe_id"] == recipeID {
			out = append(out, f)
		}
	}
	return out
}

func TestTypedEnumerateBranchOpenPortRunsWebAndNuclei(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "22/tcp open ssh OpenSSH 8.9p1\n80/tcp open http Apache httpd 2.4.49\n443/tcp closed https")

	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773"}}}, nil
	})
	nucleiOutput := `{"template-id":"CVE-2021-41773","type":"http","host":"example.com","matched-at":"http://example.com","matcher-status":true,"info":{"name":"Path Traversal","severity":"high"}}`
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		switch {
		case strings.HasPrefix(cmd, "nmap"):
			return "80/tcp open http Apache httpd 2.4.49\n22/tcp open ssh OpenSSH 8.9p1"
		case strings.HasPrefix(cmd, "nuclei"):
			return nucleiOutput
		default:
			return ""
		}
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := (typedReconRunner{s: s, t: task, kind: "domain"}).RunPhase(context.Background(), taskID, phase.PhaseEnumerate)
	if err != nil {
		t.Fatalf("run typed enumerate: %v", err)
	}
	bashCalls, webCalls := calls.snapshot()
	if got := countPrefix(bashCalls, "nmap"); got != 2 {
		t.Fatalf("nmap calls = %d, want one per open port: %v", got, bashCalls)
	}
	if got := countPrefix(bashCalls, "nuclei"); got != 2 {
		t.Fatalf("nuclei calls = %d, want one per enumerated service (22 and 80): %v", got, bashCalls)
	}
	for _, cmd := range bashCalls {
		if !strings.HasPrefix(cmd, "nuclei") {
			continue
		}
		if !strings.Contains(cmd, "-H 'User-Agent: "+DefaultHTTPProfile().UserAgent+"'") {
			t.Fatalf("nuclei command missing the scanner UA profile: %s", cmd)
		}
		if !strings.Contains(cmd, "-rate-limit 25") {
			t.Fatalf("nuclei command missing the rate cap: %s", cmd)
		}
	}
	if len(webCalls) != 1 || webCalls[0] != "http://example.com" {
		t.Fatalf("webfetch calls = %v, want the port-80 fingerprint only", webCalls)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm calls = %d, want 0", n)
	}

	for _, recipeID := range []string{typedEnumServiceRecipe, typedEnumFingerprintRecipe, typedEnumNucleiRecipe} {
		facts := typedEnumFactsByRecipe(t, task, recipeID)
		if len(facts) == 0 {
			t.Fatalf("missing %s fact: %v", recipeID, typedReconFacts(t, task))
		}
		for _, f := range facts {
			if f["decision_source"] != "recipe" || f["llm_calls"] != float64(0) {
				t.Fatalf("%s fact provenance = %v", recipeID, f)
			}
		}
	}

	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want the confirmed nuclei hit", len(findings))
	}
	services, err := s.m.Assets().QueryByTask(taskID, "service", 20, 0)
	if err != nil {
		t.Fatalf("query services: %v", err)
	}
	if len(services) == 0 || services[0].Port == nil || *services[0].Port != 80 {
		t.Fatalf("service assets = %+v, want port 80", services)
	}
	endpoints, err := s.m.Assets().QueryByTask(taskID, "endpoint", 20, 0)
	if err != nil {
		t.Fatalf("query endpoints: %v", err)
	}
	if len(endpoints) != 1 || endpoints[0].URL != "http://example.com" {
		t.Fatalf("endpoint assets = %+v, want the fingerprint URL", endpoints)
	}
	t.Logf("evidence=%v findings=%d services=%d endpoints=%d llm_calls=%d",
		evidence, len(findings), len(services), len(endpoints), s.engine.TotalLLMCalls(task.ID))
}

func TestTypedEnumerateBranchNoOpenPortsZeroFindings(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "198.51.100.44")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "80/tcp closed http\n443/tcp filtered https\n22/tcp closed ssh")

	calls := &typedEnumToolCalls{}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := (typedReconRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseEnumerate)
	if err != nil {
		t.Fatalf("no-open-port enumerate must not fail: %v", err)
	}
	bashCalls, webCalls := calls.snapshot()
	if len(bashCalls) != 0 || len(webCalls) != 0 {
		t.Fatalf("closed ports invoked tools: bash=%v web=%v", bashCalls, webCalls)
	}
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("findings = %d, want 0", len(findings))
	}
	if len(evidence) != 1 || !strings.Contains(evidence[0], "zero findings") {
		t.Fatalf("evidence = %v, want a zero-finding completion", evidence)
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatalf("list activity: %v", err)
	}
	foundDecision := false
	for _, act := range acts {
		var meta map[string]any
		_ = json.Unmarshal(act.Metadata, &meta)
		if meta["phase"] == "enumerate" && meta["recipe_status"] == "completed" {
			foundDecision = true
			if meta["open_ports"] != float64(0) || meta["llm_calls"] != float64(0) {
				t.Fatalf("decision meta = %v, want 0 open ports and 0 llm calls", meta)
			}
			if meta["reason"] != "no_open_ports" {
				t.Fatalf("decision reason = %v, want no_open_ports", meta["reason"])
			}
		}
	}
	if !foundDecision {
		t.Fatalf("missing enumerate decision activity: %+v", acts)
	}
	t.Logf("evidence=%v findings=%d bash_calls=%d web_calls=%d llm_calls=%d",
		evidence, len(findings), len(bashCalls), len(webCalls), s.engine.TotalLLMCalls(task.ID))
}

func TestTypedEnumerateBranchSkipsFingerprintWithoutWebPort(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "192.0.2.55")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "22/tcp open ssh OpenSSH 8.9p1")

	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{}, nil
	})
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		if strings.HasPrefix(cmd, "nmap") {
			return "22/tcp open ssh OpenSSH 8.9p1"
		}
		return ""
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	if _, err := (typedReconRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseEnumerate); err != nil {
		t.Fatalf("run typed enumerate: %v", err)
	}
	bashCalls, webCalls := calls.snapshot()
	if got := countPrefix(bashCalls, "nmap"); got != 1 {
		t.Fatalf("nmap calls = %d, want one for the open SSH port: %v", got, bashCalls)
	}
	if len(webCalls) != 0 {
		t.Fatalf("webfetch calls = %v, want the web branch skipped without 80/443", webCalls)
	}
	if got := countPrefix(bashCalls, "nuclei"); got != 0 {
		t.Fatalf("nuclei calls = %d, want none without corpus candidates: %v", got, bashCalls)
	}
	t.Logf("bash_calls=%v web_calls=%v llm_calls=%d", bashCalls, webCalls, s.engine.TotalLLMCalls(task.ID))
}

func TestEnumerateMissingBinaryNotReportedOK(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "198.51.100.5")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "22/tcp open ssh OpenSSH 8.9p1")
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		if strings.HasPrefix(cmd, "nmap") {
			return "bash: line 1: nmap: command not found"
		}
		return ""
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := (typedReconRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseEnumerate)
	if err != nil {
		t.Fatalf("run typed enumerate: %v", err)
	}
	joined := strings.Join(evidence, "\n")
	if strings.Contains(joined, "service ok") {
		t.Fatalf("evidence = %v, want no ok for a missing scanner", evidence)
	}
	if !strings.Contains(joined, "binary_missing:nmap") {
		t.Fatalf("evidence = %v, want the binary_missing reason", evidence)
	}
	facts := typedEnumFactsByRecipe(t, task, typedEnumServiceRecipe)
	if len(facts) != 1 {
		t.Fatalf("service facts = %d, want 1: %v", len(facts), facts)
	}
	if facts[0]["status"] != "skipped" || facts[0]["binary_missing"] != "nmap" {
		t.Fatalf("service fact = %v, want status=skipped binary_missing=nmap", facts[0])
	}
	t.Logf("enumerate evidence=%v facts=%v", evidence, facts)
}

func TestTypedEnumerateFallbackServerHeaderBannerRunsNuclei(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()
	seedTypedEnumReconFact(t, task, "80/tcp open http")

	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773"}}}, nil
	})
	nucleiOutput := `{"template-id":"CVE-2021-41773","type":"http","host":"example.com","matched-at":"http://example.com","matcher-status":true,"info":{"name":"Path Traversal","severity":"high"}}`
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		switch {
		case strings.HasPrefix(cmd, "nmap"):
			return "80/tcp open http"
		case strings.HasPrefix(cmd, "nuclei"):
			return nucleiOutput
		default:
			return ""
		}
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := (typedReconRunner{s: s, t: task, kind: "domain"}).RunPhase(context.Background(), taskID, phase.PhaseEnumerate)
	if err != nil {
		t.Fatalf("run typed enumerate: %v", err)
	}
	bashCalls, webCalls := calls.snapshot()
	if got := countPrefix(bashCalls, "nmap"); got != 1 {
		t.Fatalf("nmap calls = %d, want 1: %v", got, bashCalls)
	}
	if len(webCalls) != 1 {
		t.Fatalf("webfetch calls = %v, want 1", webCalls)
	}
	if got := countPrefix(bashCalls, "nuclei"); got != 1 {
		t.Fatalf("nuclei calls = %d, want 1 from fallback server header: %v", got, bashCalls)
	}
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want confirmed hit from fallback banner", len(findings))
	}
	t.Logf("fallback banner success: evidence=%v findings=%d", evidence, len(findings))
}

func TestTypedDomainLadderEnumerateToVulnWithNuclei(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()

	// 1. Target with open port 80 (simulating bounded nmap in Phase 1 Recon)
	seedTypedEnumReconFact(t, task, "80/tcp open http")

	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773"}}}, nil
	})

	nucleiHit := `{"template-id":"CVE-2021-41773","type":"http","host":"example.com","matched-at":"http://example.com","matcher-status":true,"info":{"name":"Path Traversal","severity":"high"}}`
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		switch {
		case strings.HasPrefix(cmd, "nmap"):
			return "PORT   STATE SERVICE VERSION\n80/tcp open  http    Apache httpd 2.4.49"
		case strings.HasPrefix(cmd, "nuclei"):
			return nucleiHit
		default:
			return ""
		}
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	// 2. Enumerate phase runs
	runner := typedReconRunner{s: s, t: task, kind: "domain"}
	enumEvidence, err := runner.RunPhase(context.Background(), taskID, phase.PhaseEnumerate)
	if err != nil {
		t.Fatalf("run typed enumerate: %v", err)
	}

	hasServiceOK := false
	for _, ev := range enumEvidence {
		if strings.Contains(ev, "enumerate tcp/80 service ok") {
			hasServiceOK = true
			break
		}
	}
	if !hasServiceOK {
		t.Fatalf("expected 'enumerate tcp/80 service ok' in evidence, got: %v", enumEvidence)
	}

	// 3. gateVuln passes
	proceed, reason := s.gateVuln(task, "domain")
	if !proceed {
		t.Fatalf("gateVuln failed: reason=%s", reason)
	}

	// 4. Phase 3 (Vuln) runs Nuclei
	vulnEvidence, err := s.runTypedVuln(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed vuln: %v", err)
	}
	if len(vulnEvidence) == 0 {
		t.Fatalf("expected vuln evidence, got empty")
	}

	// 5. At least one finding is recorded
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) < 1 {
		t.Fatalf("expected at least 1 finding, got %d", len(findings))
	}
	t.Logf("domain ladder isolated proof: enumEvidence=%v gateVuln=passed vulnEvidence=%v findings=%d",
		enumEvidence, vulnEvidence, len(findings))
}

func TestTypedDomainLadderEnumerateToVulnWithRealBanner(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "system.io")
	defer cleanup()

	// 1. Simulating bounded nmap in Phase 1 Recon (facts with open port 80)
	seedTypedEnumReconFact(t, task, "80/tcp open http")

	nucleiHit := `{"template-id":"forge-missing-security-headers","type":"http","host":"system.io","matched-at":"http://system.io:80","matcher-status":true,"info":{"name":"Missing Security Headers","severity":"info"}}`
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		switch {
		case strings.HasPrefix(cmd, "nmap"):
			// Real live banner output: 80/tcp open http nginx (versionless)
			return "PORT   STATE SERVICE VERSION\n80/tcp open  http    nginx"
		case strings.HasPrefix(cmd, "nuclei"):
			return nucleiHit
		default:
			return ""
		}
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	// 2. Enumerate phase runs
	runner := typedReconRunner{s: s, t: task, kind: "domain"}
	enumEvidence, err := runner.RunPhase(context.Background(), taskID, phase.PhaseEnumerate)
	if err != nil {
		t.Fatalf("run typed enumerate: %v", err)
	}

	hasServiceOK := false
	for _, ev := range enumEvidence {
		if strings.Contains(ev, "enumerate tcp/80 service ok") {
			hasServiceOK = true
			break
		}
	}
	if !hasServiceOK {
		t.Fatalf("expected 'enumerate tcp/80 service ok' in evidence, got: %v", enumEvidence)
	}

	// 3. gateVuln passes
	proceed, reason := s.gateVuln(task, "domain")
	if !proceed {
		t.Fatalf("gateVuln failed: reason=%s", reason)
	}

	// 4. Phase 3 (Vuln) runs Nuclei on live-shaped nginx banner (even with no corpus CVEs)
	vulnEvidence, err := s.runTypedVuln(context.Background(), task, "domain")
	if err != nil {
		t.Fatalf("run typed vuln: %v", err)
	}
	if len(vulnEvidence) == 0 {
		t.Fatalf("expected vuln evidence, got empty")
	}
	hasVulnOK := false
	for _, ev := range vulnEvidence {
		if strings.Contains(ev, "vuln http://system.io ok findings=1") {
			hasVulnOK = true
			break
		}
	}
	if !hasVulnOK {
		t.Fatalf("expected 'vuln http://system.io ok findings=1' in evidence, got: %v", vulnEvidence)
	}

	// 5. Finding is recorded
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) < 1 {
		t.Fatalf("expected at least 1 finding, got %d", len(findings))
	}
	t.Logf("real banner ladder isolated proof: enumEvidence=%v gateVuln=passed vulnEvidence=%v findings=%d",
		enumEvidence, vulnEvidence, len(findings))
}
