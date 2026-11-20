package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"forge/agent/recipes"
	"forge/db"
	actool "forge/internal/norma/tool"
	"forge/server/phase"
)

func typedReconTestInvoker(t *testing.T, tools ...actool.CoreTool) recipes.ToolInvoker {
	t.Helper()
	byName := make(map[string]actool.CoreTool, len(tools))
	for _, tool := range tools {
		byName[strings.ToLower(tool.Name())] = tool
	}
	return &recipeToolInvoker{tools: byName, workDir: t.TempDir(), maxOutput: recipeStepOutputCap}
}

func fakeBashTool(output string) actool.CoreTool {
	return roTool("Bash", "fake bash", objSchema(map[string]any{
		"command": strParam("command"),
	}, "command"), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text(output), nil
	})
}

func typedReconFacts(t *testing.T, task *Task) []map[string]any {
	t.Helper()
	nodes, err := task.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatalf("list facts: %v", err)
	}
	out := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		var payload map[string]any
		if err := json.Unmarshal(n.Payload, &payload); err != nil {
			t.Fatalf("decode fact %d: %v", n.ID, err)
		}
		if payload["recipe_id"] != nil {
			out = append(out, payload)
		}
	}
	return out
}

func findTypedReconFact(facts []map[string]any, tool, status string) map[string]any {
	for _, f := range facts {
		if f["tool"] == tool && f["status"] == status {
			return f
		}
	}
	return nil
}

func TestTypedReconIPRunsPTRThroughRecipe(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "203.0.113.7")
	defer cleanup()

	resolver := &fakePTRResolver{
		addr: map[string][]string{"203.0.113.7": {"ptr.example.com."}},
		ips:  map[string][]string{"ptr.example.com": {"203.0.113.7"}},
	}
	inv := typedReconTestInvoker(t, s.ptrCorrelateToolWith(resolver))
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return inv, func() {}
	}

	evidence, err := (typedReconRunner{s: s, t: task, kind: "ip"}).RunPhase(context.Background(), taskID, phase.PhaseRecon)
	if err != nil {
		t.Fatalf("run typed ip recon: %v", err)
	}
	if len(evidence) != 1 || !strings.Contains(evidence[0], "ptr_correlate ok") {
		t.Fatalf("evidence = %v, want one ok ptr_correlate step", evidence)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm calls = %d, want 0", n)
	}

	facts := typedReconFacts(t, task)
	if len(facts) != 1 {
		t.Fatalf("facts = %d, want 1: %v", len(facts), facts)
	}
	if facts[0]["decision_source"] != "recipe" || facts[0]["recipe_id"] != "ip-recon" || facts[0]["tool"] != "ptr_correlate" {
		t.Fatalf("ptr fact provenance = %v", facts[0])
	}
	if facts[0]["status"] != "ok" {
		t.Fatalf("ptr fact status = %v, want ok", facts[0]["status"])
	}

	assets, err := s.m.Assets().QueryByTask(taskID, "subdomain", 10, 0)
	if err != nil {
		t.Fatalf("query assets: %v", err)
	}
	if len(assets) == 0 || assets[0].Domain != "ptr.example.com" {
		t.Fatalf("subdomain assets = %+v, want ptr.example.com", assets)
	}

	acts, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatalf("list activity: %v", err)
	}
	var sawRecipeStep, sawRecipeDecision bool
	for _, act := range acts {
		var meta map[string]any
		_ = json.Unmarshal(act.Metadata, &meta)
		if meta["decision_source"] == "recipe" && meta["recipe_id"] == "ip-recon" {
			switch act.Kind {
			case "tool":
				sawRecipeStep = true
			case "decision":
				sawRecipeDecision = true
			}
		}
	}
	if !sawRecipeStep || !sawRecipeDecision {
		t.Fatalf("activity stream missing recipe step/decision rows: %+v", acts)
	}
	t.Logf("ip recon evidence=%v facts=%d subdomain_assets=%d llm_calls=%d", evidence, len(facts), len(assets), s.engine.TotalLLMCalls(task.ID))
}

func TestTypedReconDomainRunsDNSAndConnectors(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "example.com")
	defer cleanup()

	var crtHits, waybackHits atomic.Int32
	crtsh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		crtHits.Add(1)
		_, _ = io.WriteString(w, `[{"name_value":"www.example.com\napi.example.com"}]`)
	}))
	defer crtsh.Close()
	wayback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		waybackHits.Add(1)
		_, _ = io.WriteString(w, `[["original"],["https://www.example.com/a"],["https://api.example.com/b"]]`)
	}))
	defer wayback.Close()

	env := connectorTestEnv()
	env.CRTShBaseURL = crtsh.URL
	env.WaybackBaseURL = wayback.URL
	env.URLScanAPIKey = ""
	connectors := connectorToolsWithEnv(env)

	dns := strings.Join([]string{
		"== A", "203.0.113.10",
		"== AAAA", "2001:db8::10",
		"== MX", "10 mail.example.com.",
		"== NS", "ns1.example.com.",
		"== TXT", `"v=spf1 -all"`,
	}, "\n")
	nmapOutput := strings.Join([]string{
		"Starting Nmap 7.95 ( https://nmap.org )",
		"Nmap scan report for example.com (203.0.113.10)",
		"Host is up (0.00020s latency).",
		"PORT    STATE SERVICE",
		"80/tcp  open  http",
		"443/tcp open  https",
		"Nmap done: 1 IP address (1 host up) scanned in 0.05 seconds",
	}, "\n")
	bash := roTool("Bash", "fake bash", objSchema(map[string]any{
		"command": strParam("command"),
	}, "command"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		var args map[string]any
		_ = json.Unmarshal(in, &args)
		cmd, _ := args["command"].(string)
		if strings.Contains(cmd, "nmap") {
			return actool.Text(nmapOutput), nil
		}
		return actool.Text(dns), nil
	})
	tools := append([]actool.CoreTool{bash}, connectors...)
	inv := typedReconTestInvoker(t, tools...)
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return inv, func() {}
	}

	evidence, err := (typedReconRunner{s: s, t: task, kind: "domain"}).RunPhase(context.Background(), taskID, phase.PhaseRecon)
	if err != nil {
		t.Fatalf("run typed domain recon: %v", err)
	}
	if len(evidence) != 5 {
		t.Fatalf("evidence = %v, want 5 steps", evidence)
	}
	if n := s.engine.TotalLLMCalls(task.ID); n != 0 {
		t.Fatalf("llm calls = %d, want 0", n)
	}

	facts := typedReconFacts(t, task)
	if len(facts) != 5 {
		t.Fatalf("facts = %d, want 5: %v", len(facts), facts)
	}
	for _, f := range facts {
		if f["decision_source"] != "recipe" || f["recipe_id"] != "domain-recon" {
			t.Fatalf("fact provenance = %v", f)
		}
	}
	var dnsFact map[string]any
	for _, f := range facts {
		if f["tool"] == "bash" && f["status"] == "ok" && f["dns"] != nil {
			dnsFact = f
			break
		}
	}
	if dnsFact == nil {
		t.Fatalf("missing ok DNS fact: %v", facts)
	}
	records, _ := dnsFact["dns"].(map[string]any)
	for _, typ := range []string{"A", "AAAA", "MX", "NS", "TXT"} {
		if records[typ] == nil {
			t.Errorf("DNS fact missing %s records: %v", typ, records)
		}
	}
	if f := findTypedReconFact(facts, "connector_crtsh", "ok"); f == nil {
		t.Fatalf("missing crt.sh fact: %v", facts)
	}
	if f := findTypedReconFact(facts, "connector_wayback", "ok"); f == nil {
		t.Fatalf("missing wayback fact: %v", facts)
	}
	if f := findTypedReconFact(facts, "connector_urlscan", "skipped"); f == nil {
		t.Fatalf("urlscan without key = %v, want status skipped", facts)
	}

	subs, err := s.m.Assets().QueryByTask(taskID, "subdomain", 100, 0)
	if err != nil {
		t.Fatalf("query subdomains: %v", err)
	}
	gotSubs := map[string]bool{}
	for _, a := range subs {
		gotSubs[a.Domain] = true
	}
	for _, want := range []string{"example.com", "www.example.com", "api.example.com"} {
		if !gotSubs[want] {
			t.Errorf("subdomain %s missing from %v", want, gotSubs)
		}
	}
	endpoints, err := s.m.Assets().QueryByTask(taskID, "endpoint", 100, 0)
	if err != nil {
		t.Fatalf("query endpoints: %v", err)
	}
	if len(endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2: %+v", len(endpoints), endpoints)
	}
	if crtHits.Load() != 1 || waybackHits.Load() != 1 {
		t.Fatalf("connector hits crt.sh=%d wayback=%d, want 1/1", crtHits.Load(), waybackHits.Load())
	}

	var portFact map[string]any
	for _, f := range facts {
		if f["tool"] == "bash" && f["open_ports"] != nil {
			portFact = f
			break
		}
	}
	if portFact == nil {
		t.Fatalf("missing port scan fact with open_ports: %v", facts)
	}

	ipAssets, err := s.m.Assets().QueryByTask(taskID, "ip", 100, 0)
	if err != nil {
		t.Fatalf("query ip assets: %v", err)
	}
	if len(ipAssets) == 0 {
		t.Fatalf("expected at least 1 ip asset, got 0")
	}
	if len(ipAssets[0].OpenPorts) == 0 {
		t.Fatalf("expected open_ports on ip asset, got empty: %+v", ipAssets[0])
	}

	pass, reason := s.gateVuln(task, "domain")
	if !pass {
		t.Fatalf("gateVuln failed for domain target with open ports: %s", reason)
	}

	t.Logf("domain recon evidence=%v facts=%d subdomains=%d endpoints=%d llm_calls=%d crt_hits=%d wayback_hits=%d",
		evidence, len(facts), len(subs), len(endpoints), s.engine.TotalLLMCalls(task.ID), crtHits.Load(), waybackHits.Load())
}

func TestTypedReconDomainUnconfiguredConnectorContinues(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "offline.example")
	defer cleanup()

	env := connectorTestEnv()
	env.OfflineStrict = true
	env.URLScanAPIKey = ""
	tools := append([]actool.CoreTool{fakeBashTool("== A\n203.0.113.20")}, connectorToolsWithEnv(env)...)
	inv := typedReconTestInvoker(t, tools...)
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return inv, func() {}
	}

	evidence, err := (typedReconRunner{s: s, t: task, kind: "domain"}).RunPhase(context.Background(), taskID, phase.PhaseRecon)
	if err != nil {
		t.Fatalf("run typed domain recon: %v", err)
	}
	if len(evidence) != 5 {
		t.Fatalf("evidence = %v, want all 5 steps attempted", evidence)
	}
	if !strings.Contains(evidence[3], "connector_urlscan skipped") {
		t.Fatalf("urlscan evidence = %v, want skipped", evidence[3])
	}
	facts := typedReconFacts(t, task)
	if len(facts) != 5 {
		t.Fatalf("facts = %d, want 5: %v", len(facts), facts)
	}
	if f := findTypedReconFact(facts, "connector_urlscan", "skipped"); f == nil {
		t.Fatalf("urlscan without key = %v, want status skipped", facts)
	}
	if f := findTypedReconFact(facts, "connector_crtsh", "error"); f == nil {
		t.Fatalf("offline crt.sh = %v, want an error step that did not abort the run", facts)
	}
	t.Logf("unconfigured/offline connector evidence=%v facts=%d", evidence, len(facts))
}

func TestTypedParseNmapReportIP(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   string
	}{
		{
			name:   "domain with resolved ip in parentheses",
			output: "Starting Nmap 7.95\nNmap scan report for example.com (93.184.215.14)\nHost is up.",
			want:   "93.184.215.14",
		},
		{
			name:   "bare ip target",
			output: "Starting Nmap 7.95\nNmap scan report for 192.168.1.50\nHost is up.",
			want:   "192.168.1.50",
		},
		{
			name:   "ipv6 target in parentheses",
			output: "Nmap scan report for ipv6.example.com (2606:2800:21f:cb07:6820:80da:af6b:8b2c)\nHost is up.",
			want:   "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
		},
		{
			name:   "no report line",
			output: "Starting Nmap 7.95\nFailed to resolve fake-name.",
			want:   "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := typedParseNmapReportIP(tc.output); got != tc.want {
				t.Errorf("typedParseNmapReportIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRecipeInvokerRefusesCanaryCommandBeforeBash(t *testing.T) {
	var calls atomic.Int32
	bash := roTool("Bash", "recording bash", objSchema(map[string]any{
		"command": strParam("command"),
	}, "command"), func(context.Context, json.RawMessage) (actool.Result, error) {
		calls.Add(1)
		return actool.Text("should not run"), nil
	})
	inv := typedReconTestInvoker(t, bash)

	_, err := inv.Call(context.Background(), "bash", map[string]any{"command": "dig abc.interact.sh"})
	if err == nil {
		t.Fatal("canary command was accepted")
	}
	if !strings.Contains(err.Error(), "canary") {
		t.Fatalf("err = %v, want a canary refusal", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("bash ran %d time(s) for a canary command", calls.Load())
	}
	t.Logf("canary refusal=%v bash_calls=%d", err, calls.Load())
}

func TestTypedDomainReconPortScanEndToEnd(t *testing.T) {
	s, task, taskID, cleanup := typedGoalFixture(t, "target.example")
	defer cleanup()

	env := connectorTestEnv()
	connectors := connectorToolsWithEnv(env)

	dns := "== A\n203.0.113.50\n"
	nmapRecon := strings.Join([]string{
		"Starting Nmap 7.95 ( https://nmap.org )",
		"Nmap scan report for target.example (203.0.113.50)",
		"Host is up (0.00020s latency).",
		"PORT    STATE SERVICE",
		"80/tcp  open  http",
		"Nmap done: 1 IP address (1 host up) scanned in 0.05 seconds",
	}, "\n")
	nmapEnumService := "80/tcp open http Apache httpd 2.4.49"
	nucleiOutput := `{"template-id":"CVE-2021-41773","type":"http","host":"target.example","matched-at":"http://target.example","matcher-status":true,"info":{"name":"Path Traversal","severity":"high"}}`

	stubBannerCorpus(t, func(string, int) (corpusSearchResponse, error) {
		return corpusSearchResponse{Results: []corpusHit{{Snippet: "Apache 2.4.49 is CVE-2021-41773"}}}, nil
	})

	var bashCommands []string
	var mu sync.Mutex
	bash := roTool("Bash", "fake bash", objSchema(map[string]any{
		"command": strParam("command"),
	}, "command"), func(_ context.Context, in json.RawMessage) (actool.Result, error) {
		var args map[string]any
		_ = json.Unmarshal(in, &args)
		cmd, _ := args["command"].(string)
		mu.Lock()
		bashCommands = append(bashCommands, cmd)
		mu.Unlock()
		switch {
		case strings.HasPrefix(cmd, "echo '== A'"):
			return actool.Text(dns), nil
		case strings.HasPrefix(cmd, "nmap") && strings.Contains(cmd, "--top-ports"):
			return actool.Text(nmapRecon), nil
		case strings.HasPrefix(cmd, "nmap"):
			return actool.Text(nmapEnumService), nil
		case strings.HasPrefix(cmd, "nuclei"):
			return actool.Text(nucleiOutput), nil
		default:
			return actool.Text("ok"), nil
		}
	})
	web := roTool("WebFetch", "fake webfetch", objSchema(map[string]any{
		"url": strParam("url"),
	}, "url"), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text("HTTP/1.1 200 OK\nServer: Apache/2.4.49"), nil
	})

	tools := append([]actool.CoreTool{bash, web}, connectors...)
	inv := typedReconTestInvoker(t, tools...)
	s.engine.recipeInvokerFn = func(context.Context, *Task) (recipes.ToolInvoker, func()) {
		return inv, func() {}
	}

	// Step 1: Run PhaseRecon
	reconEvidence, err := (typedReconRunner{s: s, t: task, kind: "domain"}).RunPhase(context.Background(), taskID, phase.PhaseRecon)
	if err != nil {
		t.Fatalf("run typed recon: %v", err)
	}
	if len(reconEvidence) != 5 {
		t.Fatalf("recon evidence = %v, want 5 steps", reconEvidence)
	}

	facts, err := task.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatalf("list facts: %v", err)
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		t.Fatalf("read task assets: %v", err)
	}
	ports := typedReconOpenPorts(facts, assets)
	if len(ports) == 0 {
		t.Fatalf("typedReconOpenPorts returned 0 ports after recon, want open port 80")
	}
	if ports[0].Port != 80 {
		t.Fatalf("discovered port = %d, want 80", ports[0].Port)
	}

	// Step 2: GateVuln must pass
	pass, reason := s.gateVuln(task, "domain")
	if !pass {
		t.Fatalf("gateVuln failed: %s", reason)
	}

	// Step 3: Run PhaseEnumerate
	enumEvidence, err := (typedReconRunner{s: s, t: task, kind: "domain"}).RunPhase(context.Background(), taskID, phase.PhaseEnumerate)
	if err != nil {
		t.Fatalf("run typed enumerate: %v", err)
	}
	t.Logf("enumEvidence: %v", enumEvidence)

	// Step 4: Verify Nuclei ran and confirmed findings were recorded
	findings, err := task.Store.ListByKind(db.KindFinding, 50)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) == 0 {
		t.Fatalf("expected at least 1 finding produced, got 0")
	}
	t.Logf("End-to-end proof success: open ports=%v, gateVuln passed=true, findings=%d", ports, len(findings))
}

func TestTypedReconEnqueueDiscoveredTargets(t *testing.T) {
	allowFeedTestTargets(t)
	feedPath := filepath.Join(t.TempDir(), "targets.txt")
	t.Setenv("FORGE_TARGET_FEED", feedPath)

	oldResolver := feedTargetResolver
	t.Cleanup(func() { feedTargetResolver = oldResolver })
	feedTargetResolver = func(string) bool { return true }

	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) - skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer pg.Close()

	task, err := pg.CreateTaskWithOptions("typed recon test", "recon.example.com", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteTask(task.ID)
	})

	u := time.Now().UnixNano()
	crtHost := fmt.Sprintf("crtsh-%d.example.com", u)
	wbHost := fmt.Sprintf("wayback-%d.example.com", u)
	wbURL := fmt.Sprintf("https://%s/api/v1/users?id=123", wbHost)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM target_leases WHERE target = ANY($1)`, []string{crtHost, wbHost, "example.com"})
	})

	m := &Manager{pg: pg, assets: pg.Assets()}
	s := &Server{m: m, engine: &Engine{m: m}}
	serverTask := &Task{ID: fmt.Sprintf("%d", task.ID), Goal: task.Goal}

	// crt.sh step: enqueues crtsh host
	stepCrtsh := recipes.StepRecord{Tool: connectorToolPrefix + "crtsh"}
	outCrtsh := typedReconOutcome{values: []string{crtHost}}
	if err := s.recordTypedReconAssets(serverTask, recipes.Recipe{ID: "test-rec"}, stepCrtsh, outCrtsh); err != nil {
		t.Fatal(err)
	}

	// wayback step: enqueues wayback URL host, not the path
	stepWayback := recipes.StepRecord{Tool: connectorToolPrefix + "wayback"}
	outWayback := typedReconOutcome{values: []string{wbURL}}
	if err := s.recordTypedReconAssets(serverTask, recipes.Recipe{ID: "test-rec"}, stepWayback, outWayback); err != nil {
		t.Fatal(err)
	}

	// bash step: records task's own goal host, does not enqueue it
	stepBash := recipes.StepRecord{Tool: "bash"}
	outBash := typedReconOutcome{dns: map[string][]string{"A": {"192.0.2.1"}}}
	if err := s.recordTypedReconAssets(serverTask, recipes.Recipe{ID: "test-rec"}, stepBash, outBash); err != nil {
		t.Fatal(err)
	}

	feedContent := readFeedFile(t, feedPath)
	// crt.sh host enqueued
	if !strings.Contains(feedContent, crtHost) {
		t.Fatalf("feed missing crtsh host:\n%s", feedContent)
	}
	// wayback URL host enqueued, not path
	if !strings.Contains(feedContent, wbHost) {
		t.Fatalf("feed missing wayback host:\n%s", feedContent)
	}
	if strings.Contains(feedContent, "/api/v1/users") {
		t.Fatalf("feed should not contain URL path:\n%s", feedContent)
	}
	// bash step goal host not enqueued
	if strings.Contains(feedContent, "recon.example.com") {
		t.Fatalf("bash goal host should not be enqueued:\n%s", feedContent)
	}
}
