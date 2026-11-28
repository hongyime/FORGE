package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"forge/agent"
	"forge/config"
	"forge/db"
	actool "forge/internal/norma/tool"
	"forge/server/connectors"
)

func connectorTestEnv() config.Env {
	return config.Env{WebTimeoutSeconds: 5, WebMaxBytes: 1 << 20, WebUserAgent: "forge-test/1.0"}
}

func connectorToolByName(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %q not found in %v", name, names(tools))
	return nil
}

func decodeConnectorResult(t *testing.T, raw string) connectorToolResult {
	t.Helper()
	var out connectorToolResult
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("decode %q: %v", raw, err)
	}
	return out
}

// TestConnectorToolsRegisterEveryConnector proves every connector in the
// connectors registry becomes exactly one uniquely named, read-only tool whose
// schema asks for `target`.
func TestConnectorToolsRegisterEveryConnector(t *testing.T) {
	env := connectorTestEnv()
	registered := connectors.NewRegistry(env).Names()
	tools := connectorToolsWithEnv(env)

	if len(tools) != len(registered) {
		t.Fatalf("tools = %d, want %d (one per connector)", len(tools), len(registered))
	}
	seen := map[string]bool{}
	for _, cname := range registered {
		name := connectorToolPrefix + cname
		if seen[name] {
			t.Fatalf("duplicate tool name %q", name)
		}
		seen[name] = true

		tool := connectorToolByName(t, tools, name)
		if !tool.IsReadOnly(nil) || !tool.IsConcurrencySafe(nil) {
			t.Errorf("%s: readonly=%v concurrent=%v, want true/true", name, tool.IsReadOnly(nil), tool.IsConcurrencySafe(nil))
		}
		if strings.TrimSpace(tool.Description()) == "" {
			t.Errorf("%s: empty description", name)
		}
		schema := tool.InputSchema()
		props, _ := schema["properties"].(map[string]any)
		if _, ok := props["target"]; !ok {
			t.Errorf("%s: schema has no target property", name)
		}
		req, _ := schema["required"].([]any)
		if len(req) != 1 || req[0] != "target" {
			t.Errorf("%s: schema required = %v, want [target]", name, req)
		}
	}
	t.Logf("registered %d connector tools: %v", len(tools), namesSorted(tools))
}

// TestConnectorToolKeyedIsInertWithoutKey proves the keyed connectors refuse
// with a typed not_configured payload and do not enter the network path.
// OfflineStrict is on so a bypassed gate would return an offline error instead.
func TestConnectorToolKeyedIsInertWithoutKey(t *testing.T) {
	env := connectorTestEnv()
	env.OfflineStrict = true // any attempted network call becomes ErrOfflineStrict
	env.ShodanAPIKey = ""
	env.URLScanAPIKey = ""
	tools := connectorToolsWithEnv(env)

	for _, name := range []string{"connector_shodan", "connector_urlscan"} {
		tool := connectorToolByName(t, tools, name)
		res, err := tool.Call(context.Background(), json.RawMessage(`{"target":"example.com"}`), nil)
		if err != nil {
			t.Fatalf("%s: call error: %v", name, err)
		}
		payload := decodeConnectorResult(t, res.Flatten())
		if payload.Status != "not_configured" {
			t.Errorf("%s: status = %q, want not_configured", name, payload.Status)
		}
		if payload.Configured {
			t.Errorf("%s: configured = true, want false", name)
		}
		if payload.Count != 0 || len(payload.Values) != 0 {
			t.Errorf("%s: values = %v, want empty", name, payload.Values)
		}
		if strings.Contains(res.Flatten(), "offline") {
			t.Errorf("%s: reached the network path: %s", name, res.Flatten())
		}
		t.Logf("%s without key: status=%s configured=%v network_call=none payload=%s", name, payload.Status, payload.Configured, res.Flatten())
	}
}

// TestConnectorGateCachesRateLimitsAndJitters exercises the wrapper-owned gate
// with an injected clock so the test does not sleep.
func TestConnectorGateCachesRateLimitsAndJitters(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	var slept []time.Duration
	var lookups atomic.Int32
	lookup := func(context.Context) (connectors.Result, error) {
		lookups.Add(1)
		return connectors.Result{Source: "fake", Target: "example.com", Values: []string{"a"}, FetchedAt: clock}, nil
	}
	newGate := func() *connectorGate {
		g := newConnectorGate(50*time.Millisecond, 200*time.Millisecond, 60*time.Second)
		slept = nil
		g.now = func() time.Time { return clock }
		g.sleep = func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			clock = clock.Add(d)
			return nil
		}
		return g
	}

	t.Run("same target is served from cache", func(t *testing.T) {
		g := newGate()
		if _, cached, err := g.invoke(context.Background(), "Example.com", lookup); err != nil || cached {
			t.Fatalf("first call: cached=%v err=%v", cached, err)
		}
		_, cached, err := g.invoke(context.Background(), " example.com ", lookup)
		if err != nil || !cached {
			t.Fatalf("second call: cached=%v err=%v, want cache hit", cached, err)
		}
		if got := lookups.Load(); got != 1 {
			t.Fatalf("lookups = %d, want 1 (cache must not re-query)", got)
		}
		if len(slept) != 0 {
			t.Fatalf("cache hit slept %v, want none", slept)
		}
	})

	t.Run("cache expires with the ttl", func(t *testing.T) {
		lookups.Store(0)
		g := newGate()
		if _, _, err := g.invoke(context.Background(), "example.com", lookup); err != nil {
			t.Fatal(err)
		}
		clock = clock.Add(61 * time.Second)
		if _, cached, err := g.invoke(context.Background(), "example.com", lookup); err != nil || cached {
			t.Fatalf("post-ttl: cached=%v err=%v, want fresh lookup", cached, err)
		}
		if got := lookups.Load(); got != 2 {
			t.Fatalf("lookups = %d, want 2", got)
		}
	})

	t.Run("requests stay at or above the floor with jitter", func(t *testing.T) {
		g := newGate()
		if _, _, err := g.invoke(context.Background(), "a.example", lookup); err != nil {
			t.Fatal(err)
		}
		if _, _, err := g.invoke(context.Background(), "b.example", lookup); err != nil {
			t.Fatal(err)
		}
		if len(slept) != 1 {
			t.Fatalf("slept = %v, want exactly one gate wait", slept)
		}
		if slept[0] < 50*time.Millisecond || slept[0] >= 50*time.Millisecond+200*time.Millisecond {
			t.Fatalf("wait = %v, want in [50ms,250ms) floor+jitter", slept[0])
		}
	})
}

// TestConnectorToolPathLookup exercises connector_crtsh end to end against an
// httptest origin: structured payload, deduplicated values, then a cache hit
// that issues no second request.
func TestConnectorToolPathLookup(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, `[{"name_value":"www.Example.com\napi.example.com"},{"name_value":"www.example.com"}]`)
	}))
	defer srv.Close()

	env := connectorTestEnv()
	env.CRTShBaseURL = srv.URL
	tool := connectorToolByName(t, connectorToolsWithEnv(env), "connector_crtsh")

	res, err := tool.Call(context.Background(), json.RawMessage(`{"target":"Example.com."}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	payload := decodeConnectorResult(t, res.Flatten())
	if payload.Source != "crtsh" || payload.Target != "example.com" || payload.Status != "ok" || !payload.Configured {
		t.Fatalf("payload meta = %+v", payload)
	}
	if got, want := strings.Join(payload.Values, ","), "www.example.com,api.example.com"; got != want {
		t.Fatalf("values = %q, want %q", got, want)
	}
	if payload.Count != 2 || payload.FetchedAt == "" || payload.Cached {
		t.Fatalf("payload provenance = %+v", payload)
	}

	res, err = tool.Call(context.Background(), json.RawMessage(`{"target":"example.com"}`), nil)
	if err != nil {
		t.Fatalf("cached call: %v", err)
	}
	if cached := decodeConnectorResult(t, res.Flatten()); !cached.Cached {
		t.Fatalf("second call cached = false, want true: %s", res.Flatten())
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("origin hits = %d, want 1 (60s cache)", got)
	}
	t.Logf("connector_crtsh: values=%d cached_second_call=true origin_hits=%d", len(payload.Values), hits.Load())
}

// TestConnectorToolsWiring proves every connector tool is seeded and resolvable
// through the REAL assembly path (SeedTool -> hostTools -> ToolAugment ->
// ToolResolve): the bound agent keeps the tool, the unbound agent cannot reach
// it.
func TestConnectorToolsWiring(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()

	s := &Server{m: &Manager{pg: pg}}
	ctx := context.Background()
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")

	toolNames := make([]string, 0, len(connectorTools()))
	for _, tool := range connectorTools() {
		toolNames = append(toolNames, tool.Name())
	}

	// Snapshot any live rows, then start from a clean state, exactly like the
	// corpus_search wiring test, so bindings do not leak into the operator DB.
	prev := map[string]*db.Tool{}
	for _, name := range toolNames {
		row, _ := pg.GetTool(name)
		prev[name] = row
		_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, name)
	}
	const agentA, agentB = "t_connector_a", "t_connector_b"
	_ = pg.DeleteAgent(agentA)
	_ = pg.DeleteAgent(agentB)
	t.Cleanup(func() {
		for name, row := range prev {
			if row != nil {
				_ = pg.UpsertToolForce(row.Key, row.Description, row.Schema, mustJSON(row.Agents))
			} else {
				_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, name)
			}
		}
		_ = pg.DeleteAgent(agentA)
		_ = pg.DeleteAgent(agentB)
		agent.ToolAugment = nil
		agent.ToolResolve = nil
		agent.FindingTrafficBindingEnabled = nil
	})

	if _, err := pg.CreateAgent(agentA, "Connector A", "bound to connectors"); err != nil {
		t.Fatalf("create agent A: %v", err)
	}
	if _, err := pg.CreateAgent(agentB, "Connector B", "not bound"); err != nil {
		t.Fatalf("create agent B: %v", err)
	}

	wireAgentAugment(pg, t.TempDir(), s.hostTools)
	wireTools(pg, nil) // production seed path for host tools

	for _, name := range toolNames {
		row, err := pg.GetTool(name)
		if err != nil || row == nil {
			t.Fatalf("seeded row %q missing: %v", name, err)
		}
		if !row.System || !row.Enabled || !contains(row.Agents, "worker") {
			t.Errorf("%s: system=%v enabled=%v agents=%v, want true/true/[worker]", name, row.System, row.Enabled, row.Agents)
		}
		if row.Description == "" || string(row.Schema) == "{}" {
			t.Errorf("%s: lost description/schema", name)
		}
	}
	if err := pg.AddAgentToToolBinding(agentA, toolNames); err != nil {
		t.Fatalf("bind agent A: %v", err)
	}

	host, _ := s.hostTools()
	for _, name := range toolNames {
		if _, ok := names(host)[name]; !ok {
			t.Fatalf("hostTools() does not inject %q", name)
		}
	}

	toolsA, _, cleanupA := agent.AugmentTools(ctx, agentA, nil)
	defer cleanupA()
	for _, name := range toolNames {
		toolA, ok := names(toolsA)[name]
		if !ok {
			t.Fatalf("bound agent A cannot resolve %q", name)
		}
		src := connectorToolByName(t, connectorTools(), name)
		if got, want := canonicalJSON(t, toolA.InputSchema()), canonicalJSON(t, src.InputSchema()); got != want {
			t.Errorf("%s: resolved schema drifted: %s vs %s", name, got, want)
		}
		if toolA.Description() != src.Description() {
			t.Errorf("%s: resolved description drifted", name)
		}
	}

	toolsB, _, cleanupB := agent.AugmentTools(ctx, agentB, nil)
	defer cleanupB()
	for _, name := range toolNames {
		if _, ok := names(toolsB)[name]; ok {
			t.Fatalf("unbound agent B can reach %q", name)
		}
	}
	t.Logf("wiring: seeded=%d host_injected=%d bound_resolved=%d unbound_resolved=0", len(toolNames), len(host), len(toolsA))
}

func namesSorted(tools []actool.CoreTool) []string {
	out := make([]string, 0, len(tools))
	for _, tool := range tools {
		out = append(out, tool.Name())
	}
	return out
}
