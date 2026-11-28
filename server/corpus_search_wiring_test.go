package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"forge/agent"
	"forge/db"
)

// TestCorpusSearchWiring proves corpus_search is a first-class, agent-bindable tool
// through the REAL assembly path the server runs at startup:
//
//	s.hostTools() -> wireAgentAugment (agent.ToolAugment) -> agent.ToolResolve (wireTools)
//
// Agent A is bound to corpus_search, so the resolved list keeps it and A can call it;
// agent B is unbound, so ToolResolve drops the very same injected host tool from B's
// callable list and B's call path cannot reach it. The seed is asserted idempotent
// across two runs (SeedTool is ON CONFLICT DO NOTHING).
func TestCorpusSearchWiring(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) -- skipping", err)
	}
	pg, err := db.Open(dsn) // empty test DB -> applies the schema + seeds built-in agents
	if err != nil {
		t.Skipf("postgres unavailable (%v) -- skipping", err)
	}
	defer pg.Close()

	// Hermetic corpus: reuse the T16 fixture helpers so the real extract/index is
	// never read and the text tree lives under t.TempDir().
	useCorpusFixture(t, []corpusFixtureDoc{
		{file: "02/sql.md", text: "## SQL \u6CE8\u5165\n\u8FD9\u91CC\u8BB2 sql\u6CE8\u5165 \u7684\u68C0\u6D4B\u4E0E\u5229\u7528,waf bypass \u4E5F\u662F\u76F8\u5173\u8BDD\u9898."},
		{file: "04/recon.md", text: "# \u4FA6\u5BDF\nnmap \u626B\u63CF\u4E0E\u7AEF\u53E3\u53D1\u73B0."},
	})

	// The real host-tools provider needs only the DB: traffic capture is off with a
	// bare Manager and there are no custom tools, so no Server/Engine graph is needed.
	s := &Server{m: &Manager{pg: pg}}
	ctx := context.Background()

	// Keep Bash's description undecorated so the assertion set is DB-state agnostic.
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")

	// Repeatable reruns: restore/remove the tools row and drop both test agents.
	prev, _ := pg.GetTool("corpus_search") // nil unless a server ran against this DB
	t.Cleanup(func() {
		if prev != nil {
			_ = pg.UpsertToolForce(prev.Key, prev.Description, prev.Schema, mustJSON(prev.Agents))
		} else {
			_, _ = pg.Exec(`DELETE FROM tools WHERE key='corpus_search'`)
		}
		_ = pg.DeleteAgent("t_corpus_a")
		_ = pg.DeleteAgent("t_corpus_b")
	})
	// Start from a known state so the idempotency count below is meaningful.
	if prev != nil {
		_, _ = pg.Exec(`DELETE FROM tools WHERE key='corpus_search'`)
	}
	_ = pg.DeleteAgent("t_corpus_a") // tolerate a previous crashed run
	_ = pg.DeleteAgent("t_corpus_b")

	// A is bound to corpus_search; B is not bound to anything.
	if _, err := pg.CreateAgent("t_corpus_a", "Corpus A", "bound to corpus_search"); err != nil {
		t.Fatalf("create agent A: %v", err)
	}
	if _, err := pg.CreateAgent("t_corpus_b", "Corpus B", "not bound"); err != nil {
		t.Fatalf("create agent B: %v", err)
	}

	// Production seed, run twice: exactly one row, default-bound to worker.
	if err := s.seedCorpusSearchTool(); err != nil {
		t.Fatalf("seed corpus_search: %v", err)
	}
	if err := s.seedCorpusSearchTool(); err != nil {
		t.Fatalf("re-seed corpus_search: %v", err)
	}
	var seeded int
	if err := pg.QueryRow(`SELECT count(*) FROM tools WHERE key='corpus_search'`).Scan(&seeded); err != nil {
		t.Fatalf("count seeded rows: %v", err)
	}
	if seeded != 1 {
		t.Fatalf("seeded rows = %d, want 1 (SeedTool must be idempotent)", seeded)
	}
	row, err := pg.GetTool("corpus_search")
	if err != nil || row == nil {
		t.Fatalf("seeded row missing: %v", err)
	}
	if !row.System || !row.Enabled {
		t.Errorf("seeded row system=%v enabled=%v, want true/true", row.System, row.Enabled)
	}
	if !contains(row.Agents, "worker") {
		t.Errorf("default binding = %v, want to contain worker", row.Agents)
	}
	if row.Description == "" || string(row.Schema) == "{}" {
		t.Errorf("seeded row lost description/schema: desc=%q schema=%s", row.Description, row.Schema)
	}
	t.Logf("seed: two runs -> rows=%d system=%v enabled=%v default_agents=%v", seeded, row.System, row.Enabled, row.Agents)
	// Bind A the way the tool page does: per-agent binding on the seeded row.
	if err := pg.AddAgentToToolBinding("t_corpus_a", []string{"corpus_search"}); err != nil {
		t.Fatalf("bind agent A: %v", err)
	}

	// --- real assembly path ---
	wireAgentAugment(pg, t.TempDir(), s.hostTools)
	t.Cleanup(func() { agent.ToolAugment = nil; agent.FindingTrafficBindingEnabled = nil })
	wireTools(pg, nil) // seeds the catalog and installs agent.ToolResolve
	t.Cleanup(func() { agent.ToolResolve = nil })

	// The production provider itself injects the tool (s.hostTools is what
	// server.go hands to wireAgentAugment).
	host, _ := s.hostTools()
	if _, ok := names(host)["corpus_search"]; !ok {
		t.Fatal("s.hostTools() does not inject corpus_search")
	}

	// A: ToolAugment surfaces the host tool for every agent; ToolResolve keeps it
	// only for the bound agent.
	extraA, _, cleanupAugA := agent.ToolAugment(ctx, "t_corpus_a")
	defer cleanupAugA()
	if _, ok := names(extraA)["corpus_search"]; !ok {
		t.Fatal("ToolAugment for bound agent A lost corpus_search")
	}
	toolsA, _, cleanupA := agent.AugmentTools(ctx, "t_corpus_a", nil)
	defer cleanupA()
	toolA, ok := names(toolsA)["corpus_search"]
	if !ok {
		t.Fatal("bound agent A does not see corpus_search after ToolResolve")
	}
	// Schema carried by the resolved tool: query (required) + k.
	if got := toolA.InputSchema(); got["type"] != "object" {
		t.Errorf("schema type = %v, want object", got["type"])
	}
	props, _ := toolA.InputSchema()["properties"].(map[string]any)
	if _, ok := props["query"]; !ok {
		t.Error("schema has no query property")
	}
	if _, ok := props["k"]; !ok {
		t.Error("schema has no k property")
	}
	req, _ := toolA.InputSchema()["required"].([]any)
	if len(req) != 1 || req[0] != "query" {
		t.Errorf("schema required = %v, want [query]", req)
	}
	codeTool := corpusSearchTool()
	if got, want := canonicalJSON(t, toolA.InputSchema()), canonicalJSON(t, codeTool.InputSchema()); got != want {
		t.Errorf("resolved schema = %s, want CoreTool schema %s", got, want)
	}
	if toolA.Description() != codeTool.Description() {
		t.Errorf("resolved description drifted from the CoreTool: %q", toolA.Description())
	}
	t.Logf("bound agent t_corpus_a: has_tool=true name=%q required=%v props_count=%d (query,k) schema_matches_coretool=true", toolA.Name(), req, len(props))

	// B: the raw augment still carries the host tool (host tools go to every
	// agent), but ToolResolve drops it for an unbound agent -- so the final
	// callable list has no entry and a by-name lookup cannot reach the handler.
	extraB, _, cleanupAugB := agent.ToolAugment(ctx, "t_corpus_b")
	defer cleanupAugB()
	if _, ok := names(extraB)["corpus_search"]; !ok {
		t.Fatal("host tool should be present in the raw augment for B")
	}
	toolsB, _, cleanupB := agent.AugmentTools(ctx, "t_corpus_b", nil)
	defer cleanupB()
	if tool, ok := names(toolsB)["corpus_search"]; ok || tool != nil {
		t.Fatalf("unbound agent B can reach corpus_search: %v", tool)
	}
	t.Logf("unbound agent t_corpus_b: raw_augment_has_tool=true resolved_has_tool=false tools=%d", len(toolsB))

	// A calls it: bounded JSON payload with at least one hit and provenance.
	res, err := toolA.Call(ctx, json.RawMessage(`{"query":"sql\u6CE8\u5165","k":3}`), nil)
	if err != nil {
		t.Fatalf("bound agent call: %v", err)
	}
	payload := res.Flatten()
	if len(payload) > corpusPayloadMax {
		t.Errorf("payload = %d bytes, want <= %d", len(payload), corpusPayloadMax)
	}
	var resp corpusSearchResponse
	if err := json.Unmarshal([]byte(payload), &resp); err != nil {
		t.Fatalf("decode payload %q: %v", payload, err)
	}
	if len(resp.Results) < 1 {
		t.Fatalf("bound agent got no hits: %s", payload)
	}
	if !strings.HasPrefix(resp.Results[0].Source, "references/") {
		t.Errorf("hit source = %q, want references/ prefix", resp.Results[0].Source)
	}
	if resp.Results[0].Score <= 0 || resp.Results[0].Chars == 0 {
		t.Errorf("hit lacks provenance: %+v", resp.Results[0])
	}
	for _, local := range []string{corpusIndexDirOverride, corpusTextRootOverride} {
		if local != "" && strings.Contains(payload, local) {
			t.Errorf("payload leaks local path %q: %s", local, payload)
		}
	}
	t.Logf("bound agent call: hits=%d first_source=%q section=%q score=%v payload_bytes=%d", len(resp.Results), resp.Results[0].Source, resp.Results[0].Section, resp.Results[0].Score, len(payload))
}

// canonicalJSON renders v through encoding/json so map keys are sorted and numbers
// read back from JSONB (float64) compare equal to the code default (int).
func canonicalJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	return string(raw)
}
