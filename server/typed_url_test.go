package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/agent/recipes"
	"forge/db"
	"forge/server/phase"
)

func TestTypedURLTargetForSchemeless(t *testing.T) {
	cases := []struct {
		goal     string
		wantURL  string
		wantHost string
		wantPort int
		ok       bool
	}{
		{"https://example.com/path", "https://example.com/path", "example.com", 443, true},
		{"http://example.com:8080/path", "http://example.com:8080/path", "example.com", 8080, true},
		{"example.com/path", "https://example.com/path", "example.com", 443, true},
		{"example.com/path/xxx.pdf", "https://example.com/path/xxx.pdf", "example.com", 443, true},
		{"14.23.34.43:8443/api", "https://14.23.34.43:8443/api", "14.23.34.43", 8443, true},
		{"invalid host", "", "", 0, false},
	}
	for _, tc := range cases {
		tgt, ok := typedURLTargetFor(tc.goal)
		if ok != tc.ok {
			t.Errorf("typedURLTargetFor(%q) ok=%v want %v", tc.goal, ok, tc.ok)
		}
		if ok && (tgt.URL != tc.wantURL || tgt.Host != tc.wantHost || tgt.Port != tc.wantPort) {
			t.Errorf("typedURLTargetFor(%q) = %+v, want url=%q host=%q port=%d", tc.goal, tgt, tc.wantURL, tc.wantHost, tc.wantPort)
		}
	}
}

func writeTypedURLPack(t *testing.T, skill string, bodies map[string]string) *recipes.Set {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, skill, "recipes")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range bodies {
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set, err := recipes.LoadSkill(root, skill)
	if err != nil {
		t.Fatalf("load temp pack %s: %v", skill, err)
	}
	return set
}

func TestTypedURLGoalRunsWebDiscovery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49")
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer server.Close()

	s, task, taskID, cleanup := typedGoalFixture(t, server.URL)
	defer cleanup()

	pack := writeTypedURLPack(t, typedEnumWebSkill, map[string]string{
		"http-fingerprint": `id: http-fingerprint
notes: "Test fingerprint recipe for the typed url recon phase."
vars: [url]
steps:
  - tool: WebFetch
    params:
      url: "{url}"
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: true
    transport: proxy
`,
		"ffuf-content-discovery": `id: ffuf-content-discovery
notes: "Test bounded content discovery for the typed url enumerate phase."
steps:
  - tool: bash
    params:
      command: 'ffuf -u {url}/FUZZ'
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: true
    transport: proxy
`,
		"http-wellknown-harvest": `id: http-wellknown-harvest
notes: "Test well-known harvest for the typed url enumerate phase."
steps:
  - tool: bash
    params:
      command: 'curl {url}/robots.txt'
    needs_llm: false
    timeout_seconds: 5
    continue_on_error: true
    transport: proxy
`,
	})
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == typedEnumWebSkill {
			return pack, nil
		}
		return nil, os.ErrNotExist
	}
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		switch {
		case strings.HasPrefix(cmd, "ffuf"):
			return "200 10 " + server.URL + "/admin"
		case strings.HasPrefix(cmd, "curl"):
			return "== robots.txt\nUser-agent: *"
		default:
			return ""
		}
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}
	ladder := typedLadderRunner{s: s, t: task, kind: "url"}

	reconEvidence, err := ladder.RunPhase(context.Background(), taskID, phase.PhaseRecon)
	if err != nil {
		t.Fatalf("run typed url recon: %v", err)
	}
	if len(reconEvidence) != 1 || !strings.Contains(reconEvidence[0], "web fingerprint") {
		t.Fatalf("recon evidence = %v, want the fingerprint step", reconEvidence)
	}
	fingerprintFacts := typedEnumFactsByRecipe(t, task, typedEnumFingerprintRecipe)
	if len(fingerprintFacts) != 1 || fingerprintFacts[0]["phase"] != "recon" {
		t.Fatalf("fingerprint facts = %v, want one recon fact", fingerprintFacts)
	}
	webCalls := func() []string { _, web := calls.snapshot(); return web }()
	if len(webCalls) != 1 || webCalls[0] != server.URL {
		t.Fatalf("webfetch calls = %v, want the url goal once", webCalls)
	}

	enumEvidence, err := ladder.RunPhase(context.Background(), taskID, phase.PhaseEnumerate)
	if err != nil {
		t.Fatalf("run typed url enumerate: %v", err)
	}
	if len(enumEvidence) != 2 {
		t.Fatalf("enumerate evidence = %v, want ffuf + well-known", enumEvidence)
	}
	for _, recipeID := range []string{typedURLFFUFRecipe, typedURLWellKnownRecipe} {
		facts := typedEnumFactsByRecipe(t, task, recipeID)
		if len(facts) != 1 || facts[0]["phase"] != "enumerate" || facts[0]["decision_source"] != "recipe" {
			t.Fatalf("%s facts = %v, want one enumerate recipe fact", recipeID, facts)
		}
	}

	endpoints, err := s.m.Assets().QueryByTask(taskID, "endpoint", 20, 0)
	if err != nil {
		t.Fatalf("query endpoints: %v", err)
	}
	urls := map[string]bool{}
	for _, a := range endpoints {
		urls[a.URL] = true
	}
	if !urls[server.URL] {
		t.Fatalf("endpoint assets = %v, want the fingerprinted goal url", urls)
	}
	if !urls[server.URL+"/admin"] {
		t.Fatalf("endpoint assets = %v, want the ffuf-discovered path", urls)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("url recon=%v enumerate=%v endpoints=%v llm_calls=%d", reconEvidence, enumEvidence, urls, s.engine.TotalLLMCalls(task.ID))
}

func TestTypedURLGoalMissingPackBlocks(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "https://example.com")
	defer cleanup()
	seedTypedPhasesThrough(t, s.m, taskID, phase.PhaseScope)
	s.engine.recipeSetFn = func(string) (*recipes.Set, error) {
		return nil, os.ErrNotExist
	}

	if _, err := (typedLadderRunner{s: s, t: task, kind: "url"}).RunPhase(context.Background(), taskID, phase.PhaseRecon); err == nil {
		t.Fatal("url recon with a missing pack returned no error")
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var recon *phase.Record
	for _, row := range rows {
		if row.Phase == phase.PhaseRecon {
			recon = row
		}
	}
	if recon == nil || recon.Status != phase.Blocked {
		t.Fatalf("recon phase row = %#v, want blocked", recon)
	}
	if recon.BlockedReason != "web-discovery-recipes pack missing" {
		t.Fatalf("blocked reason = %q, want web-discovery-recipes pack missing", recon.BlockedReason)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
	t.Logf("url blocked reason=%q status=%s llm_calls=%d", recon.BlockedReason, recon.Status, s.engine.TotalLLMCalls(task.ID))
}

func TestTypedURLVulnPersistsNucleiMatches(t *testing.T) {
	s, task, _, cleanup := typedGoalFixture(t, "http://example.com/")
	defer cleanup()

	pack := writeTypedURLPack(t, typedVulnSkill, map[string]string{
		"nuclei-exposure-pack": `id: nuclei-exposure-pack
notes: "Test exposure scan over {targets_file}."
vars: [targets_file]
steps:
  - tool: bash
    params:
      command: 'nuclei -silent -jsonl -l {targets_file}'
    needs_llm: false
    timeout_seconds: 10
    continue_on_error: true
`,
	})
	s.engine.recipeSetFn = func(skill string) (*recipes.Set, error) {
		if skill == typedVulnSkill {
			return pack, nil
		}
		return nil, os.ErrNotExist
	}
	hit := `{"template-id":"CVE-2021-41773","type":"http","host":"example.com","matched-at":"http://example.com/","matcher-status":true,"info":{"name":"Path Traversal","severity":"high"}}`
	calls := &typedEnumToolCalls{out: func(cmd string) string {
		if strings.HasPrefix(cmd, "nuclei") {
			return hit
		}
		return ""
	}}
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return calls.invoker(t), func() {}
	}

	evidence, err := s.runTypedURLVuln(context.Background(), task)
	if err != nil {
		t.Fatalf("run typed url vuln: %v", err)
	}
	if len(evidence) != 1 || !strings.Contains(evidence[0], "findings=1") {
		t.Fatalf("evidence = %v, want findings=1 from the step output", evidence)
	}
	findings, err := task.Store.ListByKind(db.KindFinding, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 persisted nuclei match", len(findings))
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm_calls = %d, want 0", n)
	}
}
