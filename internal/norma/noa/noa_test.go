package noa

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

type memoryArchiver struct {
	failAt  int
	writes  []string
	removed []string
}

func (a *memoryArchiver) Write(_ Tier, blockID, _, _ string, _ []byte) (string, string, error) {
	if a.failAt > 0 && len(a.writes)+1 == a.failAt {
		return "", "", fmt.Errorf("archive unavailable")
	}
	path := "/archive/" + blockID + ".md"
	a.writes = append(a.writes, path)
	return path, blockID + ".md", nil
}

func (a *memoryArchiver) Remove(path string) error {
	a.removed = append(a.removed, path)
	return nil
}

func compressionFixture() ([]CoreMessage, CompressionState, Config) {
	msgs := []CoreMessage{
		{ID: "one", Role: RoleAssistant, ContentType: CTText, Text: "first source material"},
		{ID: "two", Role: RoleAssistant, ContentType: CTText, Text: "second source material"},
		{ID: "three", Role: RoleAssistant, ContentType: CTText, Text: "third source material"},
	}
	state := CreateInitialState("s", "/archive")
	for i, m := range msgs {
		ref := IndexToRef(i + 1)
		state.MessageRefs.ByRaw[m.ID] = ref
		state.MessageRefs.ByRef[ref] = m.ID
	}
	cfg := DefaultConfig(1_000)
	cfg.PreserveRecentMessages, cfg.PreserveRecentTokens = 0, 0
	cfg.Compress.MinCompressRange, cfg.Compress.MinSummaryLength = 1, 1
	return msgs, state, cfg
}

func TestReferencesRemainStableAndProtectedMessagesAreUnaddressable(t *testing.T) {
	if got := IndexToRef(MinRefIndex); got != "m00001" {
		t.Fatalf("first ref = %q", got)
	}
	if got := IndexToRef(MaxRefIndex); got != "m99999" {
		t.Fatalf("last ref = %q", got)
	}
	for _, ref := range []string{"", "m0", "m100000", "x00001"} {
		if _, ok := RefToIndex(ref); ok {
			t.Fatalf("invalid ref %q parsed", ref)
		}
	}
	if got, ok := RefToIndex(" M5 "); !ok || got != 5 {
		t.Fatalf("padded ref parsed as %d, %v", got, ok)
	}

	existing := MessageRefMap{
		ByRaw: map[string]string{"old": "m00002"},
		ByRef: map[string]string{"m00002": "old"},
	}
	result := AssignRefs([]CoreMessage{
		{ID: "new"},
		{ID: "protected", ToolName: "vault"},
		{ID: "skip"},
		{ID: "old"},
	}, AssignRefsOptions{
		Existing:    existing,
		NextIndex:   1,
		IsProtected: func(m CoreMessage) bool { return m.ID == "protected" },
		ShouldSkip:  func(m CoreMessage) bool { return m.ID == "skip" },
	})
	if result.NewlyAssigned != 1 || result.NextIndex != 2 {
		t.Fatalf("assignment result = %+v", result)
	}
	if got := result.Map.ByRaw["new"]; got != "m00001" {
		t.Fatalf("new ref = %q", got)
	}
	if got := result.Map.ByRaw["protected"]; got != BlockedRef {
		t.Fatalf("protected ref = %q", got)
	}
	if _, ok := result.Map.ByRaw["skip"]; ok {
		t.Fatal("skipped message received a ref")
	}
	if got := result.Map.ByRaw["old"]; got != "m00002" {
		t.Fatalf("old ref was reassigned to %q", got)
	}
	if got := HighestUsedIndex(result.Map); got != 2 {
		t.Fatalf("highest used index = %d", got)
	}
}

func TestStateHelpersPreserveCoverageAndCloneIsolation(t *testing.T) {
	state := CreateInitialState("session", "/archive")
	if state.NextBlockID != 1 || state.MessageRefs.ByRaw == nil || state.Nudge.LastShownByTier == nil {
		t.Fatalf("initial state not initialized: %+v", state)
	}
	if got := AllocateBlockID(&state); got != "b1" {
		t.Fatalf("first block id = %q", got)
	}
	if got := AllocateBlockID(&state); got != "b2" {
		t.Fatalf("second block id = %q", got)
	}
	for _, in := range []string{"b0003", "3", " B4(T2) "} {
		if got, ok := ParseBlockID(in); !ok || got == "" {
			t.Fatalf("block id %q parsed as %q, %v", in, got, ok)
		}
	}
	if _, ok := ParseBlockID("b0"); ok {
		t.Fatal("zero block id parsed")
	}

	state.Blocks = []CompressionBlock{
		{BlockID: "b1", Active: true, EffectiveMessageIDs: []string{"m1", "m2"}},
		{BlockID: "b2", Active: false, EffectiveMessageIDs: []string{"m2", "m3"}},
	}
	state.MessageRefs.ByRaw["m1"] = "m00001"
	state.MessageRefs.ByRef["m00001"] = "m1"
	state.TokenSnapshot["m00001"] = 9
	state.Nudge.LastShownByTier[1] = 100
	if got := CoveredMessageIDs(state); len(got) != 2 || !got["m1"] || !got["m2"] {
		t.Fatalf("covered ids = %#v", got)
	}
	if got := ActiveBlocks(state); len(got) != 1 || got[0].BlockID != "b1" {
		t.Fatalf("active blocks = %#v", got)
	}
	clone := CloneState(state)
	clone.Blocks[0].EffectiveMessageIDs[0] = "changed"
	clone.MessageRefs.ByRaw["m1"] = "changed"
	clone.TokenSnapshot["m00001"] = 0
	clone.Nudge.LastShownByTier[1] = 0
	if state.Blocks[0].EffectiveMessageIDs[0] != "m1" || state.MessageRefs.ByRaw["m1"] != "m00001" || state.TokenSnapshot["m00001"] != 9 || state.Nudge.LastShownByTier[1] != 100 {
		t.Fatal("CloneState shared mutable state")
	}
}

func TestConfigProtectionAndTokenInvariants(t *testing.T) {
	cfg := DefaultConfig(100_000)
	if warnings := ValidateConfig(cfg); len(warnings) != 0 {
		t.Fatalf("default config warnings = %v", warnings)
	}
	if got := cfg.minPressureBenefit(); got != 5_000 {
		t.Fatalf("minimum pressure benefit = %d", got)
	}
	override := 17
	cfg.Nudge.MinPressureBenefitTokens = &override
	if got := cfg.minPressureBenefit(); got != 17 {
		t.Fatalf("overridden pressure benefit = %d", got)
	}
	broken := cfg
	broken.ModelContextLimit = 0
	broken.Nudge.MinContextLimitPct = 0.9
	broken.Nudge.MaxContextLimitPct = 0.8
	broken.Nudge.EmergencyThresholdPct = 0.7
	broken.Truncate.Threshold = 2
	broken.Tiers.Tier2Trigger = 0
	broken.Tiers.Tier3Trigger = 0
	broken.Tiers.MaxTier = 4
	broken.Compress.MinSummaryLength = broken.Compress.MaxSummaryLength
	broken.MaxCompressAttempts = 0
	if warnings := ValidateConfig(broken); len(warnings) < 8 {
		t.Fatalf("broken config emitted only %d warnings: %v", len(warnings), warnings)
	}

	cfg.ProtectedTools = []string{"vault*"}
	cfg.IsToolProtected = func(name string) bool { return name == "host" }
	for _, m := range []CoreMessage{{ToolName: CompressToolName}, {ToolName: "VaUlTRead"}, {ToolName: "host"}} {
		if !IsMessageProtected(m, cfg) {
			t.Fatalf("%q should be protected", m.ToolName)
		}
	}
	if IsMessageProtected(CoreMessage{ToolName: "other"}, cfg) || IsMessageProtected(CoreMessage{}, cfg) {
		t.Fatal("unconfigured tool became protected")
	}
	if !MatchToolPattern("READ*", "readFile") || MatchToolPattern("read*", "grep") || MatchToolPattern("", "read") {
		t.Fatal("tool pattern matching violated exact/prefix contract")
	}
	if !IsNeverPreserveRecentTool(CoreMessage{ToolName: "grep"}) || IsNeverPreserveRecentTool(CoreMessage{ToolName: "vault"}) {
		t.Fatal("recent-tool classification incorrect")
	}
	if got := DefaultCountTokens("abcd\u4e00\u3042\uac00\U0001F600"); got != 5 {
		t.Fatalf("mixed token count = %d", got)
	}
	for _, tc := range []struct {
		rune rune
		cjk  bool
	}{
		{0x4DFF, false}, {0x4E00, true}, {0x9FFF, true}, {0xA000, false},
		{0x303F, false}, {0x3040, true}, {0x30FF, true}, {0x3100, false},
		{0xABFF, false}, {0xAC00, true}, {0xD7AF, true}, {0xD7B0, false},
	} {
		if got := isCJK(tc.rune); got != tc.cjk {
			t.Fatalf("isCJK(%U) = %v, want %v", tc.rune, got, tc.cjk)
		}
	}
	if got := EstimateTokensFast("\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600"); got != 2 {
		t.Fatalf("fast token count = %d", got)
	}
	if got := CountMessageTokens(CoreMessage{Text: "abcd"}, nil); got != 1 {
		t.Fatalf("default message count = %d", got)
	}
	if got := CountMessageTokens(CoreMessage{Text: "ignored"}, func(string) int { return 7 }); got != 7 {
		t.Fatalf("injected counter = %d", got)
	}
}

func TestPromptContractsKeepResidentSectionsAndCompressionGuidance(t *testing.T) {
	defaultPrompt := BuildSystemPrompt(Sections{})
	for _, want := range []string{
		SystemPromptHeader,
		"NOA TAGS",
		"COMPRESSION SUMMARIES IN CONTEXT",
		"THE ARCHIVE",
		"<noa-ref id=\"m00042\"",
	} {
		if !strings.Contains(defaultPrompt, want) {
			t.Fatalf("default resident prompt missing %q", want)
		}
	}
	override, removed := "custom tags", ""
	prompt := BuildSystemPrompt(Sections{NoaTags: &override, SummariesInContext: &removed})
	if !strings.Contains(prompt, "custom tags") || strings.Contains(prompt, "COMPRESSION SUMMARIES IN CONTEXT") || !strings.Contains(prompt, "THE ARCHIVE") {
		t.Fatalf("section overrides produced %q", prompt)
	}

	rules := strings.Join([]string{CompressPhilosophy, HowToCompressRules, Tier2Rules, Tier3Rules}, "\n")
	for _, want := range []string{
		"Compression Philosophy:",
		"HOW TO COMPRESS",
		"THE ARCHIVE CHANGES THE COST OF FORGETTING",
		"TIER 2 COMPRESSION -- DISTILLATION",
		"TIER 3 COMPRESSION -- ULTRA-CONDENSATION",
		"Never ask the user to re-paste history",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("compression guidance missing %q", want)
		}
	}
}

func TestHideCompressCallsPreservesOnlyUsefulHistory(t *testing.T) {
	long := strings.Repeat("x", SummaryStubChars+5)
	compact := `prefix {"content":[{"summary":"` + long + `"}]}`
	io := NodeIO{
		State: CompressionState{Blocks: []CompressionBlock{
			{CompressCallID: "active", Active: true},
			{CompressCallID: "old", Active: false},
		}},
		Messages: []CoreMessage{
			{ID: "call-active", ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "active", Text: compact},
			{ID: "result-active", ContentType: CTToolResult, ToolCallID: "active"},
			{ID: "call-old", ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "old", Text: compact},
			{ID: "result-old", ContentType: CTToolResult, ToolCallID: "old"},
			{ID: "orphan-1", ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "orphan-1", Text: compact},
			{ID: "orphan-2", ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "orphan-2", Text: compact},
			{ID: "orphan-3", ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "orphan-3", Text: compact},
			{ID: "other", ContentType: CTText, Text: "keep"},
		},
	}
	got := hideCompressCalls(io, PipelineContext{})
	seen := map[string]CoreMessage{}
	for _, m := range got.Messages {
		seen[m.ID] = m
	}
	if _, ok := seen["call-old"]; ok {
		t.Fatal("inactive compression call remained")
	}
	if _, ok := seen["result-old"]; ok {
		t.Fatal("inactive compression result remained")
	}
	if _, ok := seen["orphan-1"]; ok {
		t.Fatal("oldest orphan remained beyond retention limit")
	}
	for _, id := range []string{"call-active", "result-active", "orphan-2", "orphan-3", "other"} {
		if _, ok := seen[id]; !ok {
			t.Fatalf("expected %s to remain: %#v", id, got.Messages)
		}
	}
	if !strings.Contains(seen["call-active"].Text, "...") || strings.Contains(seen["call-active"].Text, long) {
		t.Fatalf("active call was not compacted: %q", seen["call-active"].Text)
	}

	for _, text := range []string{"plain text", "prefix {bad", `{"other":[]}`, `{"content":"not json"}`, `{"content":1}`, `{"content":[{"summary":"short"}]}`} {
		if got := compactCompressText(text); got != text {
			t.Fatalf("fallback altered %q to %q", text, got)
		}
	}
	inner, err := json.Marshal([]map[string]string{{"summary": long}})
	if err != nil {
		t.Fatal(err)
	}
	encodedBytes, err := json.Marshal(map[string]string{"content": string(inner)})
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(encodedBytes)
	var obj map[string]any
	if err := json.Unmarshal([]byte(compactCompressText(encoded)), &obj); err != nil {
		t.Fatal(err)
	}
	if content, ok := obj["content"].(string); !ok || !strings.Contains(content, "...") || strings.Contains(content, long) {
		t.Fatalf("string-shaped content changed shape or was not compacted: %#v", obj)
	}
	if got, cut := stubSummary(strings.Repeat("\u754c", SummaryStubChars)); cut || got != strings.Repeat("\u754c", SummaryStubChars) {
		t.Fatalf("boundary summary = %q, cut=%v", got, cut)
	}
}

func TestTurnAndPairIntegrityNeverSplitProviderExchanges(t *testing.T) {
	msgs := []CoreMessage{
		{ID: "r", Role: RoleAssistant, ContentType: CTReasoning},
		{ID: "call", Role: RoleAssistant, ContentType: CTToolCall, ToolCallID: "c"},
		{ID: "result", Role: RoleTool, ContentType: CTToolResult, ToolCallID: "c"},
		{ID: "text", Role: RoleUser, ContentType: CTText},
	}
	groups := ComputeTurnGroups(msgs)
	if len(groups) != 1 || !slices.Equal(groups[0].indices(), []int{0, 1, 2}) {
		t.Fatalf("turn groups = %#v", groups)
	}
	folded, withdrawn := WithdrawSplitTurns(msgs, map[string]bool{"r": true})
	if len(folded) != 0 || !slices.Equal(withdrawn, []string{"r"}) {
		t.Fatalf("split turn was not withdrawn: %#v %#v", folded, withdrawn)
	}
	if got, _ := WithdrawSplitTurns(msgs, map[string]bool{"r": true, "call": true, "result": true}); len(got) != 3 {
		t.Fatal("fully folded turn should remain foldable")
	}

	if start, end := AdjustBoundariesForToolPairs(1, 1, msgs, 2); start != 1 || end != 2 {
		t.Fatalf("tool pair bounds = %d,%d", start, end)
	}
	if start, end := AdjustBoundariesForReasoningPairs(1, 1, msgs); start != 0 || end != 1 {
		t.Fatalf("reasoning bounds = %d,%d", start, end)
	}
	if start, end := ApplyPairBoundaryAdjustments(1, 1, msgs); start != 0 || end != 2 {
		t.Fatalf("combined bounds = %d,%d", start, end)
	}
	if start, end := AdjustBoundariesForToolPairs(-1, 1, msgs, 2); start != -1 || end != 1 {
		t.Fatalf("invalid bounds changed to %d,%d", start, end)
	}
	tail := []CoreMessage{
		{ID: "r1", ContentType: CTReasoning}, {ID: "r2", ContentType: CTReasoning},
		{ID: "text", Role: RoleAssistant, ContentType: CTText}, {ID: "call", Role: RoleAssistant, ContentType: CTToolCall, ToolCallID: "c"},
		{ID: "result", ContentType: CTToolResult, ToolCallID: "c"}, {ID: "later", Role: RoleUser, ContentType: CTText},
	}
	if start, end := AdjustBoundariesForReasoningPairs(0, 0, tail); start != 0 || end != 3 {
		t.Fatalf("reasoning tail bounds = %d,%d", start, end)
	}
	if start, end := AdjustBoundariesForReasoningPairs(2, 2, tail); start != 0 || end != 2 {
		t.Fatalf("reasoning head bounds = %d,%d", start, end)
	}
}

func TestBoundariesTierAndTruncationRespectDataOwnership(t *testing.T) {
	state := CreateInitialState("s", "/a")
	state.MessageRefs = MessageRefMap{ByRaw: map[string]string{"one": "m00001", "two": "m00002"}, ByRef: map[string]string{"m00001": "one", "m00002": "two"}}
	state.Blocks = []CompressionBlock{{BlockID: "b1", Tier: 1, Active: true, EffectiveMessageIDs: []string{"one"}}}
	msgs := []CoreMessage{
		{ID: SummaryMessageID("b1"), Role: RoleUser, ContentType: CTText, Text: SummaryHeader},
		{ID: "two", Role: RoleUser, ContentType: CTText, Text: "keep"},
	}
	rangeByBlock, err := ResolveBoundaries("b1", "m00002", msgs, state)
	if err != nil || rangeByBlock.Kind != BoundaryBlock || rangeByBlock.StartIndex != 0 || rangeByBlock.EndIndex != 1 || !slices.Equal(rangeByBlock.MessageIDs, []string{"two"}) || !slices.Equal(rangeByBlock.NestedBlockIDs, []string{"b1"}) {
		t.Fatalf("block range = %#v, err=%v", rangeByBlock, err)
	}
	if _, err := ResolveBoundaries("nope", "m1", msgs, state); err == nil || err.Kind != NotFoundInvalid {
		t.Fatalf("invalid boundary err = %#v", err)
	}
	if got, ok := ParseBoundary("M2"); !ok || got.kind != BoundaryMessage || got.raw != "m00002" {
		t.Fatalf("message boundary = %#v, %v", got, ok)
	}

	decision := DecideTier(ResolvedRange{Kind: BoundaryBlock, NestedBlockIDs: []string{"b1"}}, state, DefaultConfig(1000))
	if decision.TargetTier != 1 || decision.OutputTier != 2 || !slices.Equal(decision.ConsumedBlockIDs, []string{"b1"}) || IsTerminalRewrite(decision, 0, DefaultConfig(1000)) {
		t.Fatalf("tier decision = %#v", decision)
	}
	terminal := TierDecision{TargetTier: 3, OutputTier: 3}
	if !IsTerminalRewrite(terminal, 0, DefaultConfig(1000)) || IsTerminalRewrite(terminal, 1, DefaultConfig(1000)) {
		t.Fatal("terminal rewrite guard incorrect")
	}

	large := strings.Repeat("x", 5_001)
	config := DefaultConfig(1_000)
	config.Truncate.Threshold = 0.5
	config.PreserveRecentMessages = 0
	result := TruncateLargeToolOutputs([]CoreMessage{{ID: "tool", ContentType: CTToolResult, Text: large}}, 1_000, config, func(s string) int { return len(s) })
	if result.TruncatedCount != 1 || result.SavedTokens <= 0 || !strings.Contains(result.Messages[0].Text, TruncationMarker) || result.Messages[0].Text == large {
		t.Fatalf("truncate result = %+v", result)
	}
}

func TestArchiveRenderingKeepsOriginalContentAndSafeFences(t *testing.T) {
	rendered := string(RenderArchive(ArchiveRenderInput{
		BlockID: "b1", Tier: 1, SessionID: "s", CreatedAt: "now", StartRef: "m00001", EndRef: "m00002", Topic: "topic", Summary: "summary",
		Entries: []ArchiveEntry{
			{Message: &CoreMessage{Role: RoleAssistant, ContentType: CTToolCall, ToolName: "tool", Text: "```json\n{}\n```"}, Ref: "m00001"},
			{Message: &CoreMessage{Role: RoleUser, ContentType: CTText, Text: "original"}, Ref: "m00002"},
		}, OriginalTokens: 12,
	}))
	for _, want := range []string{"block: b1", "# Archive b1", "summary", "original", "````json", "````"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("archive missing %q:\n%s", want, rendered)
		}
	}
	if got := ArchiveFileName("b1", "m00001", "m00002"); got != "b1_m00001-m00002.md" {
		t.Fatalf("archive filename = %q", got)
	}
	if got := ArchiveTierDir(2); got != "tier2" {
		t.Fatalf("archive tier directory = %q", got)
	}
	withoutContent := string(RenderArchive(ArchiveRenderInput{BlockID: "b-empty", Tier: 1, StartRef: "m00001", EndRef: "m00001", Entries: []ArchiveEntry{{}}}))
	if strings.Contains(withoutContent, "tool_use") || strings.Contains(withoutContent, "### m00001") {
		t.Fatalf("empty archive entry should not render content: %q", withoutContent)
	}
}

func TestNestedArchiveRenderingKeepsLinksAndMessageShapes(t *testing.T) {
	rendered := string(RenderArchive(ArchiveRenderInput{
		BlockID: "b2", Tier: 2, StartRef: "m00001", EndRef: "m00004", OriginalTokens: 7,
		Entries: []ArchiveEntry{
			{Block: &CompressionBlock{BlockID: "b1", Tier: 1, StartRef: "m00001", EndRef: "m00002", Topic: "auth", Summary: "child", ArchiveRel: "tier1/b1.md", ArchivePath: "/archive/tier1/b1.md"}},
			{Message: &CoreMessage{Role: RoleAssistant, ContentType: CTReasoning, Text: "think"}, Ref: "m00003"},
			{Message: &CoreMessage{Role: RoleAssistant, ContentType: CTToolCall, ToolName: "Read", Text: "```json\n{}"}, Ref: "m00004"},
			{Message: &CoreMessage{ContentType: CTToolResult, Text: "output"}},
		},
	}))
	for _, want := range []string{"consumed_blocks: [b1]", "loose_messages: 3", "### m00003 . assistant . thinking", "tool_use . Read", "tool_result . tool", "Child archive: [`tier1/b1.md`](../tier1/b1.md)", "Absolute path: `/archive/tier1/b1.md`", "````json"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("nested archive missing %q:\n%s", want, rendered)
		}
	}
	if relLink("plain.md") != "plain.md" || relLink("tier1/plain.md") != "../tier1/plain.md" {
		t.Fatal("relative archive link changed")
	}
}

func TestApplyCompressionCommitsOnlyAfterDurableArchivesAndPrunesSafely(t *testing.T) {
	msgs, state, cfg := compressionFixture()
	archiver := &memoryArchiver{}
	result := ApplyCompression(ApplyInput{
		Ranges:   []CompressRange{{StartRef: "m1", EndRef: "m2", Summary: "summary", Topic: "topic"}},
		Messages: msgs, State: state, Config: cfg, CallID: "compress-call", Archiver: archiver, CreatedAt: "now", Now: 1,
	})
	if len(result.Errors) != 0 || len(result.BlocksCreated) != 1 || len(archiver.writes) != 1 {
		t.Fatalf("compression result = %#v, writes=%#v", result, archiver.writes)
	}
	block := result.BlocksCreated[0]
	if block.BlockID != "b1" || block.Tier != 1 || !slices.Equal(block.DirectMessageIDs, []string{"one", "two"}) || block.ArchivePath == "" || result.State.Stats.CompressionCount != 1 {
		t.Fatalf("created block = %#v", block)
	}
	pruned := prune(NodeIO{Messages: append([]CoreMessage{{ID: "task", Role: RoleUser, ContentType: CTText, Text: "do work"}}, msgs...), State: result.State}, PipelineContext{})
	if len(pruned.Messages) != 3 || pruned.Messages[0].ID != "task" || !isRenderedSummaryMessage(pruned.Messages[1]) || pruned.Messages[2].ID != "three" {
		t.Fatalf("pruned view = %#v", pruned.Messages)
	}

	withoutArchive := ApplyCompression(ApplyInput{Ranges: []CompressRange{{StartRef: "m1", EndRef: "m2", Summary: "summary"}}, Messages: msgs, State: state, Config: cfg})
	if len(withoutArchive.Errors) != 1 || len(withoutArchive.BlocksCreated) != 0 || len(withoutArchive.State.Blocks) != 0 {
		t.Fatalf("missing archive should refuse atomically: %#v", withoutArchive)
	}

	failing := &memoryArchiver{failAt: 2}
	rolledBack := ApplyCompression(ApplyInput{
		Ranges:   []CompressRange{{StartRef: "m1", EndRef: "m1", Summary: "one"}, {StartRef: "m2", EndRef: "m2", Summary: "two"}},
		Messages: msgs, State: state, Config: cfg, Archiver: failing,
	})
	if len(rolledBack.BlocksCreated) != 0 || len(rolledBack.State.Blocks) != 0 || len(failing.writes) != 1 || !slices.Equal(failing.removed, failing.writes) {
		t.Fatalf("archive failure was not rolled back: %#v writes=%#v removed=%#v", rolledBack, failing.writes, failing.removed)
	}
}

func TestApplyCompressionRejectsSmallAndOverlappingBatchesDeterministically(t *testing.T) {
	msgs, state, cfg := compressionFixture()
	archiver := &memoryArchiver{}
	cfg.Compress.MinCompressRange = 1_000
	small := ApplyCompression(ApplyInput{Ranges: []CompressRange{{StartRef: "m1", EndRef: "m1", Summary: "summary"}}, Messages: msgs, State: state, Config: cfg, Archiver: archiver})
	if len(small.Errors) != 1 || !strings.Contains(small.Errors[0], "too small") || len(archiver.writes) != 0 {
		t.Fatalf("small batch = %#v", small)
	}
	cfg.Compress.MinCompressRange = 1
	overlap := ApplyCompression(ApplyInput{
		Ranges:   []CompressRange{{StartRef: "m1", EndRef: "m2", Summary: "first"}, {StartRef: "m2", EndRef: "m3", Summary: "second"}},
		Messages: msgs, State: state, Config: cfg, Archiver: archiver,
	})
	if len(overlap.Errors) != 0 || len(overlap.BlocksCreated) != 1 || !slices.Equal(overlap.BlocksCreated[0].DirectMessageIDs, []string{"one", "two"}) || len(overlap.Warnings) != 1 || !strings.Contains(overlap.Warnings[0], "overlaps") {
		t.Fatalf("overlap result = %#v", overlap)
	}
}

func TestCompressionDiagnosticsAndAssemblyHelpers(t *testing.T) {
	msgs, state, cfg := compressionFixture()
	cfg.Compress.MinCompressRange = 1_000
	unknown := ApplyCompression(ApplyInput{
		Ranges:   []CompressRange{{StartRef: "m99999", EndRef: "m99999", Summary: "summary"}},
		Messages: msgs, State: state, Config: cfg, Archiver: &memoryArchiver{},
	})
	if len(unknown.Errors) != 1 || !strings.Contains(unknown.Errors[0], "every ref is unknown") || !strings.Contains(unknown.Errors[0], "highest ref=m00003") {
		t.Fatalf("unknown range diagnostics = %#v", unknown)
	}

	state.Blocks = []CompressionBlock{{BlockID: "b1", Active: true, StartRef: "m00001", EndRef: "m00001", EffectiveMessageIDs: []string{"one"}}}
	consumed := ApplyCompression(ApplyInput{
		Ranges:   []CompressRange{{StartRef: "m1", EndRef: "m1", Summary: "summary"}},
		Messages: msgs[1:], State: state, Config: cfg, Archiver: &memoryArchiver{},
	})
	if len(consumed.Errors) != 1 || !strings.Contains(consumed.Errors[0], "already compressed") || !strings.Contains(consumed.Errors[0], "Active blocks: b1..b1") {
		t.Fatalf("consumed range diagnostics = %#v", consumed)
	}

	protectedCfg := cfg
	protectedCfg.Compress.MinCompressRange = 1
	protectedCfg.PreserveRecentMessages = len(msgs)
	_, protectedState, _ := compressionFixture()
	protected := ApplyCompression(ApplyInput{
		Ranges:   []CompressRange{{StartRef: "m1", EndRef: "m1", Summary: "summary"}},
		Messages: msgs, State: protectedState, Config: protectedCfg, Archiver: &memoryArchiver{},
	})
	if len(protected.Errors) != 1 || !strings.Contains(protected.Errors[0], "entirely within the protected zone") {
		t.Fatalf("protected range = %#v", protected)
	}

	boundCfg := DefaultConfig(100)
	boundCfg.Compress.MinSummaryLength, boundCfg.Compress.MaxSummaryLength = 2, 3
	for _, req := range []CompressRange{{Summary: ""}, {Summary: "x"}, {Summary: "long"}} {
		if err := validateSummary(req, boundCfg, 1, 0); err == nil {
			t.Fatalf("invalid summary accepted: %#v", req)
		}
	}
	max := 4
	if err := validateSummary(CompressRange{Summary: "long", SummaryMaxChars: &max}, boundCfg, 1, 0); err != nil {
		t.Fatalf("summaryMaxChars override rejected: %v", err)
	}
	if err := validateSummary(CompressRange{Summary: "ok"}, boundCfg, 0, 0); err == nil || !strings.Contains(err.Error(), "no compressible") {
		t.Fatalf("empty range validation = %v", err)
	}

	refs := MessageRefMap{ByRaw: map[string]string{"late": "m00002", "early": "m00001", "blocked": BlockedRef, "bad": "nope"}}
	ordered := sortedByRef(map[string]bool{"late": true, "early": true, "blocked": true, "bad": true}, refs)
	if !slices.Equal(ordered[:2], []string{"early", "late"}) || !slices.Contains(ordered[2:], "blocked") || !slices.Contains(ordered[2:], "bad") {
		t.Fatalf("ref ordering = %#v", ordered)
	}
	if lo, hi := refSpan([]string{"blocked", "late", "bad", "early"}, refs); lo != "m00001" || hi != "m00002" {
		t.Fatalf("ref span = %q..%q", lo, hi)
	}
	entries := archiveEntries([]CoreMessage{
		{ID: "early", Text: "first"}, {ID: SummaryMessageID("b1"), Text: "summary"}, {ID: "late", Text: "last"},
	}, 0, 2, map[string]bool{"early": true, "late": true}, []CompressionBlock{{BlockID: "b1", Summary: "summary"}}, CompressionState{MessageRefs: refs})
	if len(entries) != 3 || entries[0].Message == nil || entries[1].Block == nil || entries[2].Ref != "m00002" {
		t.Fatalf("archive entries = %#v", entries)
	}
}

func TestCompressionPanelContractsExposeFailuresAndPartialCoverage(t *testing.T) {
	if FormatTokens(999) != "999" || FormatTokens(1_000) != "1.0K" || FormatTokens(9_999) != "10.0K" || FormatTokens(10_000) != "10K" || FormatTokens(10_500) != "11K" {
		t.Fatalf("token formatting changed at display boundaries")
	}
	empty := FormatPanel(PanelInput{Result: ApplyResult{Errors: []string{"bad range"}, Warnings: []string{"retry"}}})
	if !strings.Contains(empty, "0 blocks created") || !strings.Contains(empty, "error: bad range") || !strings.Contains(empty, "warn: retry") {
		t.Fatalf("empty panel = %q", empty)
	}
	state := CreateInitialState("s", "/archive")
	state.MessageRefs = MessageRefMap{ByRaw: map[string]string{"covered": "m00001", "live": "m00002"}, ByRef: map[string]string{"m00001": "covered", "m00002": "live"}}
	state.Blocks = []CompressionBlock{{BlockID: "b2", Tier: 2, Active: true}}
	panel := FormatPanel(PanelInput{
		BeforeTokens: 2_000,
		AfterTokens:  500,
		Result: ApplyResult{
			State:             state,
			BlocksCreated:     []CompressionBlock{{BlockID: "b1", Tier: 1, StartRef: "m00001", EndRef: "m00002", ArchivePath: "/archive/b1.md", EffectiveMessageIDs: []string{"covered"}}},
			SurvivingBlockIDs: []string{"b2", "missing"},
			Errors:            []string{"partial"},
			Warnings:          []string{"protected"},
		},
	})
	for _, want := range []string{"2.0K -> 500 tokens (~1.5K reclaimed)", "b1(T1)=m00001-m00002*", "b2(T2), missing", "error: partial", "warn: protected"} {
		if !strings.Contains(panel, want) {
			t.Fatalf("panel missing %q: %s", want, panel)
		}
	}
	if PanelBlockCount(panel) != 1 || spanHasUncovered(CompressionBlock{StartRef: "bad", EndRef: "m00002"}, state, nil) {
		t.Fatalf("panel count/span = %d / %v", PanelBlockCount(panel), spanHasUncovered(CompressionBlock{StartRef: "bad", EndRef: "m00002"}, state, nil))
	}
}

func TestPruningKeepsProviderValidExchangesAndStableAnchors(t *testing.T) {
	msgs := []CoreMessage{
		{ID: "task", Role: RoleUser, ContentType: CTText, Text: "keep task"},
		{ID: "covered", Role: RoleAssistant, ContentType: CTText, Text: "old"},
	}
	state := CreateInitialState("s", "/archive")
	state.Blocks = []CompressionBlock{
		{BlockID: "b2", Active: true, EffectiveMessageIDs: []string{"covered"}, Summary: "second"},
		{BlockID: "b1", Active: true, EffectiveMessageIDs: []string{"covered"}, Summary: "first"},
	}
	pruned := prune(NodeIO{Messages: msgs, State: state}, PipelineContext{})
	if len(pruned.Messages) != 3 || pruned.Messages[0].ID != "task" || pruned.Messages[1].ID != SummaryMessageID("b1") || pruned.Messages[2].ID != SummaryMessageID("b2") {
		t.Fatalf("pruned summary order = %#v", pruned.Messages)
	}

	exchanges := []CoreMessage{
		{ID: "reason-gone", ContentType: CTReasoning},
		{ID: "text", Role: RoleUser, ContentType: CTText},
		{ID: "reason-live", ContentType: CTReasoning},
		{ID: "call-live", Role: RoleAssistant, ContentType: CTToolCall, ToolName: "Read", ToolCallID: "ok"},
		{ID: "call-orphan", Role: RoleAssistant, ContentType: CTToolCall, ToolName: "Read", ToolCallID: "missing"},
		{ID: "compress", Role: RoleAssistant, ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "compress"},
		{ID: "result-compress", ContentType: CTToolResult, ToolCallID: "compress"},
		{ID: "result-orphan", ContentType: CTToolResult, ToolCallID: "orphan"},
		{ID: "result-live", ContentType: CTToolResult, ToolCallID: "ok"},
	}
	kept := stripOrphanedReasoning(stripOrphanedToolResults(stripOrphanedToolCalls(exchanges)))
	ids := make([]string, 0, len(kept))
	for _, m := range kept {
		ids = append(ids, m.ID)
	}
	if !slices.Equal(ids, []string{"text", "reason-live", "call-live", "compress", "result-compress", "result-live"}) {
		t.Fatalf("exchange cleanup = %#v", ids)
	}

	covered := map[string]bool{"reason-live": true, "compress": true}
	keepReasoningForVisibleTurns(exchanges, covered)
	if covered["reason-live"] {
		t.Fatal("reasoning paired with visible call remained covered")
	}
	keepCompressPairsWhole(exchanges, covered)
	if covered["compress"] || covered["result-compress"] {
		t.Fatalf("compress pair remained split: %#v", covered)
	}
	if !isAssistantAct(exchanges[3]) || isAssistantAct(exchanges[0]) {
		t.Fatal("assistant act classification changed")
	}
}

func TestRebuildReplaysOnlyRecordedSuccessfulCompression(t *testing.T) {
	cfg := DefaultConfig(1_000)
	cfg.PreserveRecentMessages, cfg.PreserveRecentTokens = 0, 0
	cfg.Compress.MinCompressRange, cfg.Compress.MinSummaryLength = 1, 1
	good := `{"content":[{"startId":"m00001","endId":"m00001","summary":"summary"}]}`
	msgs := []CoreMessage{
		{ID: "source", Role: RoleAssistant, ContentType: CTText, Text: "source material"},
		{ID: "failed", Role: RoleAssistant, ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "failed", Text: good},
		{ID: "bad", Role: RoleAssistant, ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "bad", Text: "not json"},
		{ID: "bad-result", ContentType: CTToolResult, ToolName: CompressToolName, ToolCallID: "bad", Text: "b9(T1)=m00001-m00001"},
		{ID: "good", Role: RoleAssistant, ContentType: CTToolCall, ToolName: CompressToolName, ToolCallID: "good", Text: good},
		{ID: "good-result", ContentType: CTToolResult, ToolName: CompressToolName, ToolCallID: "good", Text: "b1(T1)=m00001-m00001"},
	}
	rebuilt := RebuildStateFromLog(RebuildInput{Messages: msgs, Config: cfg, Archiver: &memoryArchiver{}, SessionID: "s", ArchiveRoot: "/archive", CreatedAt: "now", Now: 1})
	if rebuilt.Replayed != 1 || rebuilt.Skipped != 2 || len(rebuilt.State.Blocks) != 1 || rebuilt.State.Blocks[0].CompressCallID != "good" {
		t.Fatalf("rebuild result = %#v", rebuilt)
	}
	pruned, state := RunPruneOnly(msgs, rebuilt.State, cfg)
	if len(state.Blocks) != 1 || !slices.ContainsFunc(pruned, isRenderedSummaryMessage) {
		t.Fatalf("prune-only replay = %#v / %#v", pruned, state)
	}
}

func TestRecommendationContractsProtectAndMergeDeterministically(t *testing.T) {
	state := CreateInitialState("s", "/archive")
	msgs := []CoreMessage{
		{ID: "a", Role: RoleAssistant, ContentType: CTText, Text: "one"},
		{ID: "guard-1", Role: RoleAssistant, ContentType: CTToolCall, ToolName: "Guard", Text: "two"},
		{ID: "guard-2", Role: RoleAssistant, ContentType: CTToolCall, ToolName: "Guard", Text: "three"},
		{ID: "user", Role: RoleUser, ContentType: CTText, Text: "four"},
	}
	for i, m := range msgs {
		ref := IndexToRef(i + 1)
		state.MessageRefs.ByRaw[m.ID], state.MessageRefs.ByRef[ref] = ref, m.ID
	}
	cfg := DefaultConfig(100)
	cfg.PreserveRecentMessages, cfg.PreserveRecentTokens = 0, 1
	protected := ComputeProtectedRefs(msgs, state, cfg)
	if !protected["m00004"] || protected["m00001"] {
		t.Fatalf("token-tail protection = %#v", protected)
	}
	cfg.ProtectedTools = []string{"guard"}
	ranges, protectedRuns := BuildCompressibleRanges(msgs, state, cfg, nil, func(string) int { return 1 })
	if len(protectedRuns) != 1 || protectedRuns[0].StartRef != "m00002" || protectedRuns[0].EndRef != "m00003" || protectedRuns[0].Count != 2 || !slices.Equal(protectedRuns[0].Tools, []string{"Guard"}) {
		t.Fatalf("protected ranges = %#v", protectedRuns)
	}
	if len(ranges) != 2 || ranges[0].StartRef != "m00001" || ranges[1].EndRef != "m00004" {
		t.Fatalf("compressible ranges = %#v", ranges)
	}
	grouped := groupCompressible([]scanned{
		{ref: "m1", tokens: 1}, {ref: "m2", tokens: 1}, {ref: "m3", tokens: 1}, {ref: "m4", tokens: 1, isUser: true}, {ref: "m5", tokens: 1, gapBefore: true},
	})
	if len(grouped) != 3 || grouped[0].Count != 3 || grouped[1].UserMsgs != 1 || grouped[2].StartRef != "m5" {
		t.Fatalf("grouped ranges = %#v", grouped)
	}
	merged := MergeRangesToThreshold([]RangeInfo{
		{StartRef: "m1", EndRef: "m1", Count: 2, Tokens: 2, Chars: 2, ToolPct: 50},
		{StartRef: "m2", EndRef: "m2", Count: 1, Tokens: 1, Chars: 2, ToolPct: 100, UserMsgs: 1},
	}, 10)
	if len(merged) != 1 || merged[0].Count != 3 || merged[0].ToolPct != 67 || merged[0].TextPct != 33 || merged[0].UserMsgs != 1 || len(ViableRanges(merged)) != 0 {
		t.Fatalf("merged ranges = %#v", merged)
	}
	state.Blocks = []CompressionBlock{{BlockID: "late", Active: true, StartRef: "m00004", EndRef: "m00004"}, {BlockID: "early", Active: true, StartRef: "m00001", EndRef: "m00001"}}
	spans := ActiveBlockSpans(state)
	if len(spans) != 2 || spans[0].BlockID != "early" || spans[1].BlockID != "late" {
		t.Fatalf("active spans = %#v", spans)
	}
}

func TestParseCompressArgsRecoversSupportedProviderShapes(t *testing.T) {
	valid := ParseCompressArgs([]byte(`{"topic":"release","summaryMaxChars":77,"content":[{"startId":"m1","endRef":"m2","summary":"kept"}]}`))
	if !valid.Diagnostics.Ok || valid.Diagnostics.Kind != ParseOK || valid.TopLevelTopic != "release" || valid.SummaryMaxChars == nil || *valid.SummaryMaxChars != 77 || len(valid.Ranges) != 1 {
		t.Fatalf("valid parse = %#v", valid)
	}
	if got := valid.Ranges[0]; got.StartRef != "m1" || got.EndRef != "m2" || got.Topic != "release" || got.Summary != "kept" {
		t.Fatalf("valid range = %#v", got)
	}

	stringified := ParseCompressArgs([]byte("```json\n{\"content\": \"[{\\\"startRef\\\":\\\"m3\\\",\\\"endRef\\\":\\\"m4\\\",\\\"summary\\\":\\\"recovered\\\"},]\"}\n```"))
	if !stringified.Diagnostics.Ok || len(stringified.Ranges) != 1 || stringified.Ranges[0].StartRef != "m3" {
		t.Fatalf("stringified trailing-comma parse = %#v", stringified)
	}

	partial := ParseCompressArgs([]byte(`{"content":[{"startId":"m1","endId":"m2","summary":"ok"},{"startId":"m3"}]}`))
	if !partial.Diagnostics.Ok || partial.Diagnostics.InvalidItems != 1 || len(partial.Ranges) != 1 {
		t.Fatalf("partial parse = %#v", partial)
	}
	for _, tc := range []struct {
		raw  string
		kind CompressParseKind
	}{
		{"", ParseEmptyInput},
		{"null", ParseEmptyInput},
		{"[]", ParseMalformedJSON},
		{"{}", ParseMissingContent},
		{"{\"content\":{}}", ParseContentNotList},
		{"{", ParseMalformedJSON},
	} {
		got := ParseCompressArgs([]byte(tc.raw))
		if got.Diagnostics.Ok || got.Diagnostics.Kind != tc.kind || len(got.Ranges) != 0 {
			t.Fatalf("ParseCompressArgs(%q) = %#v", tc.raw, got)
		}
	}
}

func TestRecommendationAndNudgesRespectProtectionCadenceAndPressure(t *testing.T) {
	text := strings.Repeat("x", 1_000)
	msgs := []CoreMessage{
		{ID: "one", Role: RoleAssistant, ContentType: CTText, Text: text},
		{ID: "two", Role: RoleAssistant, ContentType: CTToolResult, ToolName: "Read", Text: text},
		{ID: "three", Role: RoleUser, ContentType: CTText, Text: text},
		{ID: "four", Role: RoleAssistant, ContentType: CTText, Text: text},
		{ID: "five", Role: RoleAssistant, ContentType: CTText, Text: text},
	}
	state := CreateInitialState("s", "/a")
	for i, m := range msgs {
		ref := IndexToRef(i + 1)
		state.MessageRefs.ByRaw[m.ID] = ref
		state.MessageRefs.ByRef[ref] = m.ID
	}
	cfg := DefaultConfig(1_000)
	cfg.PreserveRecentMessages = 1
	cfg.PreserveRecentTokens = 0
	cfg.Compress.MinCompressRange = 1
	protected := ComputeProtectedRefs(msgs, state, cfg)
	if !protected["m00003"] || !protected["m00005"] || protected["m00002"] {
		t.Fatalf("protected refs = %#v", protected)
	}
	ranges, protectedRuns := BuildCompressibleRanges(msgs, state, cfg, protected, func(s string) int { return len(s) / 4 })
	if len(ranges) != 2 || ranges[0].StartRef != "m00001" || ranges[0].EndRef != "m00002" || ranges[0].ToolPct != 50 || len(protectedRuns) != 0 {
		t.Fatalf("range partition = %#v; protected = %#v", ranges, protectedRuns)
	}
	rec := BuildRecommendation(msgs, state, cfg, func(s string) int { return len(s) / 4 })
	if rec.NothingToCompress || len(rec.CompressibleRanges) != 2 || rec.CompressibleRanges[0].Tokens != 500 || rec.CompressibleRanges[1].StartRef != "m00004" {
		t.Fatalf("recommendation = %#v", rec)
	}

	cfg.PreserveRecentMessages, cfg.PreserveRecentTokens = 0, 0
	cfg.Nudge.GrowthRatio, cfg.Nudge.GrowthFloor, cfg.Nudge.GrowthCap = 0.1, 10, 100
	cfg.Nudge.MinGrowthFloor, cfg.Nudge.MinGrowthRatio = 10, 0.1
	minimum := 20
	cfg.Nudge.MinPressureBenefitTokens = &minimum
	pressure := DecideNudge(DecideNudgeInput{Messages: msgs, State: state, Config: cfg, TokenCount: 800, Recommendation: rec, CountTokens: func(s string) int { return len(s) / 4 }})
	if !pressure.ShouldInject || pressure.Tier != 1 || !pressure.Breakdown.OverLimit {
		t.Fatalf("pressure nudge = %#v", pressure)
	}
	state.Nudge.LastNudgeShownTokens = 695
	state.Nudge.LastPerMessageNudgeTokens = 695
	belowCadence := DecideNudge(DecideNudgeInput{Messages: msgs, State: state, Config: cfg, TokenCount: 700, Recommendation: rec, CountTokens: func(s string) int { return len(s) / 4 }})
	if belowCadence.ShouldInject || !strings.Contains(belowCadence.Reason, "below cadence") {
		t.Fatalf("cadence nudge = %#v", belowCadence)
	}

	breakdown := ComputeContextBreakdown([]CoreMessage{
		{Text: SummaryHeader + " summary"},
		{ContentType: CTToolResult, Text: "tool"},
		{Text: "```go\ncode\n```"},
		{Text: "plain"},
	}, func(s string) int { return len(s) })
	if breakdown["summaries"] == 0 || breakdown["tool"] != 4 || breakdown["code"] == 0 || breakdown["text"] != 5 {
		t.Fatalf("context breakdown = %#v", breakdown)
	}
}

func TestProcessTurnProjectsRefsAndInjectsOnlyForUsefulPressure(t *testing.T) {
	msgs := make([]CoreMessage, 0, 5)
	for i := 0; i < 5; i++ {
		msgs = append(msgs, CoreMessage{ID: IndexToRef(i + 1), Role: RoleAssistant, ContentType: CTText, Text: strings.Repeat("x", 1_000)})
	}
	cfg := DefaultConfig(1_000)
	cfg.PreserveRecentMessages, cfg.PreserveRecentTokens = 0, 0
	cfg.Compress.MinCompressRange = 1
	cfg.Nudge.GrowthRatio, cfg.Nudge.GrowthFloor, cfg.Nudge.GrowthCap = 0.1, 10, 100
	cfg.Nudge.MinGrowthFloor, cfg.Nudge.MinGrowthRatio = 10, 0.1
	minimum := 20
	cfg.Nudge.MinPressureBenefitTokens = &minimum
	result := ProcessTurn(ProcessTurnInput{
		Messages: msgs, State: CreateInitialState("s", "/a"), Config: cfg, TokenCount: 800,
		CountTokens: func(s string) int { return len(s) / 4 },
	})
	if result.Nudge == nil || !result.Nudge.ShouldInject || result.Nudge.Tier != 1 {
		t.Fatalf("pressure projection nudge = %#v", result.Nudge)
	}
	if len(result.State.MessageRefs.ByRaw) != len(msgs) || result.State.Nudge.LastNudgeShownTokens != 800 {
		t.Fatalf("projected state = %#v", result.State)
	}
	for _, m := range msgs {
		if _, ok := result.State.MessageRefs.ByRaw[m.ID]; !ok {
			t.Fatalf("message %q did not get a ref", m.ID)
		}
	}
	if got := ProjectedTokenCount(msgs, result.State, cfg, func(s string) int { return len(s) / 4 }); got != 1_250 {
		t.Fatalf("projected token count = %d", got)
	}
}
