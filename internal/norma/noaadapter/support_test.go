package noaadapter

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/internal/norma/agentcore"
	"forge/internal/norma/llm"
	"forge/internal/norma/noa"
	"forge/internal/norma/tool"
)

func TestCompactorPreOverflowAndSizing(t *testing.T) {
	s, err := newSession(Options{ArchiveBaseDir: t.TempDir(), SessionID: "s", ModelContextLimit: 100})
	if err != nil {
		t.Fatal(err)
	}
	c := &Compactor{sess: s}
	msgs := []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "1234"}, {Type: llm.BlockThinking, Thinking: "5678"}, {Type: llm.BlockToolUse, Input: []byte("abcd")}, {Type: llm.BlockToolResult, Content: []llm.ContentBlock{llm.TextBlock("wxyz")}}}}}
	if got := c.Pre(context.Background(), msgs, 77); len(got) != 1 || s.providerTokens != 77 {
		t.Fatalf("Pre = %#v, provider tokens=%d", got, s.providerTokens)
	}
	if !c.IsOverflow(errors.New("maximum context length exceeded")) || c.IsOverflow(errors.New("network down")) {
		t.Fatal("overflow recognition is wrong")
	}
	if got := estimateMessages(msgs); got != 4 {
		t.Fatalf("estimateMessages = %d, want 4", got)
	}
}

func TestCompactorReactiveVerifiesShrinkAndFloor(t *testing.T) {
	s, err := newSession(Options{ArchiveBaseDir: t.TempDir(), SessionID: "s", ModelContextLimit: 100})
	if err != nil {
		t.Fatal(err)
	}
	c := &Compactor{sess: s}
	if _, retry := c.Reactive(context.Background(), nil); !retry {
		t.Fatal("empty request should be safe to retry")
	}
	s.lastSentTokens = 10
	if _, retry := c.Reactive(context.Background(), nil); !retry {
		t.Fatal("smaller request should be safe to retry")
	}
	s.lastSentTokens = 1
	if _, retry := c.Reactive(context.Background(), []llm.Message{llm.UserText("1234")}); retry || s.emergencyFloor != 0 {
		t.Fatal("unchanged request must fail cleanly and disarm")
	}

	tiny, err := newSession(Options{ArchiveBaseDir: t.TempDir(), SessionID: "tiny", ModelContextLimit: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, retry := (&Compactor{sess: tiny}).Reactive(context.Background(), []llm.Message{llm.UserText(strings.Repeat("x", 80))}); retry || tiny.emergencyFloor != 0 {
		t.Fatal("request above the learned floor must fail cleanly and disarm")
	}
}

func TestMaterializeRequiresArchiveAndPreservesEmptyState(t *testing.T) {
	msgs := []llm.Message{llm.UserText("history")}
	got, err := Materialize(msgs, Options{})
	if err != ErrNoArchiveDir || len(got) != 1 || got[0].Text() != "history" {
		t.Fatalf("missing archive Materialize = %#v, %v", got, err)
	}
	got, err = Materialize(msgs, Options{ArchiveBaseDir: t.TempDir(), SessionID: "s"})
	if err != nil || len(got) != 1 || got[0].Text() != "history" {
		t.Fatalf("empty state Materialize = %#v, %v", got, err)
	}
}

func TestCompressParseErrorsAndResults(t *testing.T) {
	d := noa.CompressParseDiagnostics{Kind: noa.ParseMissingContent, InvalidItems: 2, InvalidReasons: []string{"missing startId", "missing summary"}, RawPrefix: "{}"}
	msg := formatParseError(d)
	if !strings.Contains(msg, "no `content` field") || !strings.Contains(msg, "2 entries were dropped") || !strings.Contains(msg, "Received (first 2 chars): {}") {
		t.Fatalf("parse error = %q", msg)
	}
	if plural(1, "one", "many") != "one" || plural(2, "one", "many") != "many" {
		t.Fatal("plural selection is wrong")
	}
	if r := textResult("ok"); r.IsError || r.Flatten() != "ok" {
		t.Fatalf("text result = %#v", r)
	}
	if r := errorResult("bad"); !r.IsError || r.Flatten() != "bad" {
		t.Fatalf("error result = %#v", r)
	}
}

func TestRunCompressEarlyOutcomes(t *testing.T) {
	s, err := newSession(Options{ArchiveBaseDir: t.TempDir(), SessionID: "s"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := runCompress(s, nil, nil)
	if err != nil || !r.IsError || !strings.Contains(r.Flatten(), "no arguments") || s.attempts != 1 {
		t.Fatalf("malformed Compress = %#v, %v; attempts=%d", r, err, s.attempts)
	}
	r, err = runCompress(s, []byte(`{"content":[]}`), nil)
	if err != nil || r.IsError || r.Flatten() != noa.NoRangesMessage || s.attempts != 1 {
		t.Fatalf("empty Compress = %#v, %v; attempts=%d", r, err, s.attempts)
	}
	tool := newCompressTool(s)
	if tool.Name() != noa.CompressToolName || tool.IsReadOnly(nil) || tool.IsConcurrencySafe(nil) {
		t.Fatal("Compress tool behavior flags are wrong")
	}
}

func TestRunCompressCreatesBlockAndCarriesCallID(t *testing.T) {
	cfg := noa.DefaultConfig(1000)
	cfg.Compress.MinCompressRange = 1
	cfg.Compress.MinSummaryLength = 1
	cfg.PreserveRecentMessages = 0
	cfg.PreserveRecentTokens = 0
	s, err := newSession(Options{ArchiveBaseDir: t.TempDir(), SessionID: "s", Config: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	s.View([]llm.Message{llm.UserText("first history"), llm.UserText("second history")})
	r, err := runCompress(s, []byte(`{"content":[{"startId":"m00001","endId":"m00002","summary":"summary"}]}`), &tool.ToolContext{ToolUseID: "call-1"})
	if err != nil || r.IsError || !strings.Contains(r.Flatten(), "b1") {
		t.Fatalf("Compress = %#v, %v", r, err)
	}
	blocks := s.State().Blocks
	if len(blocks) != 1 || blocks[0].CompressCallID != "call-1" {
		t.Fatalf("blocks = %#v", blocks)
	}
}

func TestRebuildAndSessionRecoveryPaths(t *testing.T) {
	if _, err := RebuildFromHistory(nil, Options{}); err != ErrNoArchiveDir {
		t.Fatalf("Rebuild without archive = %v", err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "broken"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "broken", "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	parent := noa.CreateInitialState("parent", filepath.Join(root, "parent"))
	parent.Blocks = []noa.CompressionBlock{{BlockID: "b1"}}
	if err := NewStateStore(filepath.Join(root, "parent")).Save(parent); err != nil {
		t.Fatal(err)
	}
	cfg := noa.DefaultConfig(1000)
	cfg.MaxCompressAttempts = 0
	var warnings []string
	s, err := newSession(Options{ArchiveBaseDir: root, SessionID: "broken", ParentSessionIDs: []string{"parent"}, Config: &cfg, OnWarn: func(s string) { warnings = append(warnings, s) }})
	if err != nil || len(s.State().Blocks) != 1 || len(warnings) < 3 {
		t.Fatalf("recovered session = %#v, warnings=%v, err=%v", s, warnings, err)
	}

	rebuilt, err := RebuildFromHistory([]llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: noa.CompressToolName, Input: []byte("not-json")}}}}, Options{ArchiveBaseDir: root, SessionID: "rebuilt"})
	if err != nil || rebuilt.State().SessionID != "rebuilt" || !NewStateStore(rebuilt.ArchiveRoot()).Exists() {
		t.Fatalf("rebuilt session = %#v, %v", rebuilt, err)
	}
}

func TestIdentityTagsOverflowAndDeadRanges(t *testing.T) {
	id := DeriveMessageID(noa.RoleUser, noa.CTText, "body", "", "")
	if id != DeriveMessageID(noa.RoleUser, noa.CTText, "body", "", "") || id == DeriveMessageID(noa.RoleAssistant, noa.CTText, "body", "", "") {
		t.Fatalf("message identity is not stable and role-sensitive: %q", id)
	}
	counter := NewClusterCounter()
	if got := []string{counter.Next(id), counter.Next(id), counter.Next(id)}; strings.Join(got, ",") != id+","+id+"_1,"+id+"_2" {
		t.Fatalf("cluster ids = %v", got)
	}
	core := noa.CoreMessage{ContentType: noa.CTToolResult, ToolName: "Bash"}
	tag := RefTag("m00001", core, 1234)
	body := AppendRefTag("body\n", tag)
	if got := StripRefTag(body); got != "body\n" || MessageRef(llm.UserText(body)) != "m00001" || !strings.Contains(tag, `src="Bash"`) {
		t.Fatalf("tag round trip = %q / %q", got, tag)
	}
	snapshot := map[string]int{}
	first := tokenForRef(snapshot, "m00001", "one two three")
	if got := tokenForRef(snapshot, "m00001", strings.Repeat("changed ", 100)); got != first {
		t.Fatalf("frozen token count = %d, want %d", got, first)
	}
	for _, tc := range []struct {
		msg  string
		want int
	}{
		{"maximum context length is 12345", 12345}, {"context window of 45678", 45678}, {"max tokens allowed: 9999", 9999}, {"limited to 7777 tokens", 7777}, {"unrelated", 0},
	} {
		if got := ParseOverflowWindow(tc.msg); got != tc.want {
			t.Errorf("ParseOverflowWindow(%q) = %d, want %d", tc.msg, got, tc.want)
		}
	}
	var overflow overflowState
	overflow.arm(1000)
	if got := overflow.armedFloor(); got != 950 {
		t.Fatalf("armed floor = %d", got)
	}
	overflow.learn(2000)
	if got := overflow.armedFloor(); got != 1900 {
		t.Fatalf("learned floor = %d", got)
	}
	overflow.disarm()
	if got := overflow.armedFloor(); got != 0 {
		t.Fatalf("disarmed floor = %d", got)
	}

	d := NewDeadRangeTracker()
	ranges := []noa.CompressRange{{StartRef: " M00002 ", EndRef: "m00003"}}
	state := noa.CreateInitialState("s", "r")
	state.Blocks = []noa.CompressionBlock{{BlockID: "b1", Tier: 1, Active: true, StartRef: "m00001", EndRef: "m00002"}}
	if got := d.Check(ranges, state); got != "" {
		t.Fatalf("first range check = %q", got)
	}
	d.Record([]noa.CompressRange{{StartRef: "m00002", EndRef: "m00003"}})
	d.Record(ranges)
	if got := d.Check(ranges, state); !strings.Contains(got, "already failed") || !strings.Contains(got, "b1(T1)=m00001-m00002") {
		t.Fatalf("dead-range rejection = %q", got)
	}
	d.Reset()
	if got := d.Check(ranges, state); got != "" {
		t.Fatalf("reset range check = %q", got)
	}
}

func TestSessionConfigurationAccountingAndEnable(t *testing.T) {
	if _, err := newSession(Options{}); err != ErrNoArchiveDir {
		t.Fatalf("newSession without archive = %v", err)
	}
	root := t.TempDir()
	var warnings []string
	s, err := newSession(Options{ArchiveBaseDir: root, SessionID: "session", ModelContextLimit: 1234, OnWarn: func(msg string) { warnings = append(warnings, msg) }})
	if err != nil || s.ArchiveRoot() != filepath.Join(root, "session") || s.Config().ModelContextLimit != 1234 {
		t.Fatalf("newSession = %#v, %v", s, err)
	}
	copy := s.State()
	copy.MessageRefs.ByRaw["mutated"] = "m00001"
	if _, ok := s.State().MessageRefs.ByRaw["mutated"]; ok {
		t.Fatal("State returned an alias rather than a copy")
	}
	if !isRealUserTurn(llm.UserText("person")) || isRealUserTurn(llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult}}}) || isRealUserTurn(llm.Message{}) {
		t.Fatal("real-user turn classification is wrong")
	}
	if !lastAssistantCalledCompress([]llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: noa.CompressToolName}}}}) || lastAssistantCalledCompress([]llm.Message{{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, Name: "Bash"}}}}) {
		t.Fatal("Compress-call recognition is wrong")
	}
	s.noteProviderTokens(500)
	if got := s.resolveTokenCount(nil); got != 500 {
		t.Fatalf("provider token floor = %d", got)
	}
	s.lastCompressAt = s.state.Stats.CompressionCount + 1
	if got := s.resolveTokenCount(nil); got != 0 {
		t.Fatalf("stale provider token floor = %d", got)
	}
	s.attempts = s.cfg.MaxCompressAttempts
	s.suppressedAtTokens = 100
	if s.nudgeAllowed(100) {
		t.Fatal("suppressed nudge was allowed without growth")
	}
	if !s.nudgeAllowed(100+noa.NudgeGrowthFloor(s.cfg)) || s.attempts != 0 {
		t.Fatal("nudge suppression did not reset after growth")
	}

	opts := agentcore.Options{SystemPrompt: []string{"host"}}
	wired, err := EnableWithSession(&opts, Options{ArchiveBaseDir: root, SessionID: "wired"})
	if err != nil || wired == nil || opts.Compactor == nil || len(opts.Tools) != 1 || opts.Tools[0].Name() != noa.CompressToolName || len(opts.AppendSystemPrompt) != 1 || opts.DynamicBoundary != 2 {
		t.Fatalf("Enable wiring: opts=%#v, session=%#v, err=%v", opts, wired, err)
	}
	if _, err := EnableWithSession(&agentcore.Options{}, Options{}); err != ErrNoArchiveDir {
		t.Fatalf("Enable without archive = %v", err)
	}
}

func TestProjectAndReassemblePreserveProviderFields(t *testing.T) {
	originals := []llm.Message{
		llm.UserText("question"),
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "reason", Signature: "signature"},
			{Type: llm.BlockToolUse, ID: "call-1", Name: "Bash", Input: json.RawMessage(`{"command":"old"}`)},
		}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "call-1", IsError: true, Content: []llm.ContentBlock{llm.TextBlock("output")}}}},
	}
	cores, sidecar := Project(originals)
	if len(cores) != 4 || cores[2].ToolName != "Bash" || !sidecar.ToolResultIsError[cores[3].ID] || sidecar.Signatures[cores[1].ID] != "signature" {
		t.Fatalf("projected cores = %#v; sidecar=%#v", cores, sidecar)
	}
	cores[0].Text = "rewritten question"
	cores[1].Text = "rewritten reason"
	cores[2].Text = `{"command":"new"}`
	cores[3].Text = "rewritten output"
	state := noa.CreateInitialState("s", "r")
	for i, c := range cores {
		ref := "m0000" + itoa(i+1)
		state.MessageRefs.ByRaw[c.ID] = ref
		state.MessageRefs.ByRef[ref] = c.ID
	}
	got := Reassemble(cores, originals, sidecar, ReassembleOptions{State: &state, Tag: true})
	if len(got) != 3 || !strings.Contains(got[0].Text(), "rewritten question") || MessageRef(got[0]) != "m00001" {
		t.Fatalf("user reassembly = %#v", got)
	}
	if got[1].Content[0].Thinking != "rewritten reason" || got[1].Content[0].Signature != "signature" || string(got[1].Content[1].Input) != `{"command":"new"}` {
		t.Fatalf("assistant reassembly = %#v", got[1])
	}
	if got[2].Content[0].IsError != true || !strings.Contains(got[2].Content[0].Content[0].Text, "rewritten output") || !strings.Contains(got[2].Content[0].Content[0].Text, `id="m00004"`) {
		t.Fatalf("tool result reassembly = %#v", got[2])
	}

	cores[2].Text = "not-json"
	got = Reassemble(cores, originals, sidecar, ReassembleOptions{})
	if string(got[1].Content[1].Input) != `{"command":"old"}` {
		t.Fatalf("malformed tool rewrite leaked into request: %s", got[1].Content[1].Input)
	}
	synthetic := noa.CoreMessage{ID: noa.SummaryIDPrefix + "1", Text: "summary"}
	unknown := noa.CoreMessage{ID: "unknown", Role: noa.RoleAssistant, Text: "fallback"}
	got = Reassemble([]noa.CoreMessage{synthetic, unknown}, originals, sidecar, ReassembleOptions{})
	if len(got) != 2 || got[0].Role != llm.RoleUser || got[0].Text() != "summary" || got[1].Role != llm.RoleAssistant || got[1].Text() != "fallback" {
		t.Fatalf("synthetic/fallback reassembly = %#v", got)
	}
}

func TestArchivesStateStoreAndInheritance(t *testing.T) {
	root := t.TempDir()
	archiver := NewFileArchiver(root)
	abs, rel, err := archiver.Write(1, "b1", "m00001", "m00002", []byte("original"))
	if err != nil || !strings.Contains(filepath.ToSlash(rel), "tier1/") {
		t.Fatalf("archive write = %q, %q, %v", abs, rel, err)
	}
	if data, err := os.ReadFile(abs); err != nil || string(data) != "original" {
		t.Fatalf("archive content = %q, %v", data, err)
	}
	if err := archiver.Remove(abs); err != nil || archiver.Remove(abs) != nil {
		t.Fatalf("archive remove = %v", err)
	}
	reuse := NewReuseArchiver(root)
	abs, rel, err = reuse.Write(1, "b1", "m00001", "m00002", []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = reuse.Write(1, "b1", "m00001", "m00002", []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(abs); err != nil || string(data) != "first" {
		t.Fatalf("reuse archive content = %q, %v", data, err)
	}
	if err := reuse.Remove(abs); err != nil {
		t.Fatal(err)
	}

	parentRoot := filepath.Join(root, "parent")
	st := noa.CreateInitialState("parent", parentRoot)
	st.MessageRefs.ByRaw["raw"] = "m00001"
	st.MessageRefs.ByRef["m00001"] = "raw"
	st.TokenSnapshot["m00001"] = 12
	st.Nudge.LastShownByTier[1] = 42
	st.Stats = noa.Stats{TokensCompressed: 99, CompressionCount: 1}
	st.Blocks = []noa.CompressionBlock{{BlockID: "b1", Tier: 1, Summary: "summary", Active: true, ArchivePath: abs, ArchiveRel: rel, StartRef: "m00001", EndRef: "m00002"}}
	store := NewStateStore(parentRoot)
	if err := store.Save(st); err != nil || !store.Exists() {
		t.Fatalf("state save = %v, exists=%v", err, store.Exists())
	}
	loaded, err := NewStateStore(parentRoot).Load("ignored", "ignored")
	if err != nil || loaded.SessionID != "parent" || loaded.NextBlockID != 1 || len(loaded.Blocks) != 1 || loaded.TokenSnapshot["m00001"] != 12 || loaded.Nudge.LastShownByTier[1] != 42 {
		t.Fatalf("loaded state = %#v, %v", loaded, err)
	}
	child, from, ok := InheritState(InheritOptions{ArchiveBaseDir: root, SessionID: "child", ParentIDs: []string{"missing", "parent"}})
	if !ok || from != "parent" || child.SessionID != "child" || child.ArchiveRoot != filepath.Join(root, "child") || len(child.Blocks) != 1 || child.Stats != (noa.Stats{}) {
		t.Fatalf("inherited state = %#v, from=%q, ok=%v", child, from, ok)
	}
	if _, _, ok := InheritState(InheritOptions{ArchiveBaseDir: root, SessionID: "fresh", ParentIDs: []string{"fresh"}}); ok {
		t.Fatal("self parent unexpectedly inherited state")
	}

	memory := NewStateStore("")
	if err := memory.Save(st); err != nil {
		t.Fatal(err)
	}
	copy, err := memory.Load("other", "other")
	if err != nil || copy.SessionID != "parent" {
		t.Fatalf("memory-only state = %#v, %v", copy, err)
	}
}
