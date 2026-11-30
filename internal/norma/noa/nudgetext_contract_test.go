package noa

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNudgeTextContractsAcrossPressureAndTiers(t *testing.T) {
	base := NudgeDecision{
		CompressibleRanges: []RangeInfo{{StartRef: "m00001", EndRef: "m00002", Count: 2, Tokens: 1400, ToolPct: 75, TextPct: 25, UserMsgs: 1, Dangerous: true}},
		ProtectedRanges:    []ProtectedRange{{StartRef: "m00003", EndRef: "m00003", Count: 1, Tokens: 100, Tools: []string{"Read"}}},
		ActiveBlockSpans:   []BlockSpan{{BlockID: "b1", Tier: 1, StartRef: "m00001", EndRef: "m00002"}},
		ContextBreakdown:   map[string]int{"system": 10, "tool": 1200, "text": 300},
		Breakdown:          NudgeBreakdown{Growth: 200},
	}
	custom := "custom efficiency"
	voice, text := RenderNudgeText(base, NudgeSections{EfficiencyNote: &custom})
	if voice != VoiceGentle || !strings.Contains(text, custom) || !strings.Contains(text, "WARNING: Not recommended") || !strings.Contains(text, "Active blocks") || !strings.Contains(text, "TIP: Compress all ranges") {
		t.Fatalf("gentle nudge = %q / %q", voice, text)
	}

	emergency := base
	emergency.Breakdown.Emergency = true
	emergency.TruncatedCount = 2
	header := "compress immediately"
	voice, text = RenderNudgeText(emergency, NudgeSections{EmergencyHeader: &header})
	if voice != VoiceEmergency || !strings.Contains(text, header) || !strings.Contains(text, "2 tool result(s) were mechanically truncated") || strings.Contains(text, "WHEN TO COMPRESS") {
		t.Fatalf("emergency nudge = %q / %q", voice, text)
	}

	tier2 := base
	tier2.Tier = 2
	tier2.TruncatedCount = 1
	tier2.TierTargetBlocks = []CompressionBlock{{BlockID: "b2", Tier: 1, EffectiveMessageIDs: []string{"a", "b"}, CompressedTokens: 2000, Summary: "summary", Topic: "auth"}}
	guide2 := "tier two guide"
	voice, text = RenderNudgeText(tier2, NudgeSections{T2Guidance: &guide2})
	if voice != VoiceGentle || !strings.Contains(text, "[TIER 2 DISTILLATION TRIGGER]") || !strings.Contains(text, guide2) || !strings.Contains(text, `startId: "b2"`) || !strings.Contains(text, "1 tool result") {
		t.Fatalf("tier two nudge = %q / %q", voice, text)
	}

	tier3 := tier2
	tier3.Tier = 3
	tier3.Breakdown.OverLimit = true
	tier3.TierTargetBlocks[0].Tier = 2
	guide3 := "tier three guide"
	voice, text = RenderNudgeText(tier3, NudgeSections{T3Guidance: &guide3})
	if voice != VoiceEmergency || !strings.Contains(text, "[EMERGENCY -- TIER 3 CONDENSATION]") || !strings.Contains(text, guide3) || !strings.Contains(text, Tier3Rules) {
		t.Fatalf("tier three nudge = %q / %q", voice, text)
	}
}

func TestNudgeFormattingContracts(t *testing.T) {
	d := NudgeDecision{ContextBreakdown: map[string]int{"text": 300, "tool": 2000}, Breakdown: NudgeBreakdown{Growth: 700}}
	if got := FormatBreakdown(d); !strings.Contains(got, "2.0K tool | 300 text") || !strings.Contains(got, "+700 since last nudge") {
		t.Fatalf("breakdown = %q", got)
	}
	if got := FormatBreakdown(NudgeDecision{}); got != "" {
		t.Fatalf("empty breakdown = %q", got)
	}

	ranges := FormatRanges(
		[]RangeInfo{{StartRef: "m00001", EndRef: "m00002", Count: 2, Tokens: 900, ToolPct: 40, TextPct: 60, UserMsgs: 2, Dangerous: true}},
		[]ProtectedRange{{StartRef: "m00002", EndRef: "m00003", Count: 2, Tokens: 100, Tools: []string{"Read", "Bash"}}},
	)
	if !strings.Contains(ranges, "1.0K") || !strings.Contains(ranges, "900 compressible | 100 protected: Read, Bash") || !strings.Contains(ranges, "2 user msgs") || !strings.Contains(ranges, "WARNING") {
		t.Fatalf("merged ranges = %q", ranges)
	}
	if got := FormatRanges(nil, nil); !strings.Contains(got, "No specific ranges") {
		t.Fatalf("empty ranges = %q", got)
	}
	if got := FormatRanges(nil, []ProtectedRange{{StartRef: "m00004", EndRef: "m00004", Count: 1, Tokens: 20, Tools: []string{"Bash"}}}); !strings.Contains(got, "[PROTECTED: Bash -- not compressible]") {
		t.Fatalf("protected-only ranges = %q", got)
	}
	if got := FormatRanges([]RangeInfo{{StartRef: "m00005", EndRef: "m00005", Count: 1, Tokens: 20, ToolPct: 10, TextPct: 90}}, nil); !strings.Contains(got, "[tool 10% | text 90%]") {
		t.Fatalf("compressible-only ranges = %q", got)
	}

	spans := make([]BlockSpan, 10)
	for i := range spans {
		spans[i] = BlockSpan{BlockID: fmt.Sprintf("b%d", i+1), Tier: 1, StartRef: "m00001", EndRef: "m00002"}
	}
	if got := FormatBlockMap(spans); !strings.Contains(got, "...+2 older") || strings.Contains(got, "b1(T1)") || !strings.Contains(got, "b10(T1)") {
		t.Fatalf("block map = %q", got)
	}
	blocks := []CompressionBlock{{BlockID: "b7", Tier: 2, EffectiveMessageIDs: []string{"a", "b"}, CompressedTokens: 1200, Summary: "short", Topic: "login"}}
	if got := FormatTierTargetBlocks(blocks); !strings.Contains(got, "Target tier-2 blocks to distill (1)") || !strings.Contains(got, `"login"`) {
		t.Fatalf("tier targets = %q", got)
	}
	if got := FormatTierTargetBlocks(nil); !strings.Contains(got, "none") {
		t.Fatalf("empty tier targets = %q", got)
	}
	protected := formatRangeLine(mergedRange{startRef: "m1", endRef: "m1", count: 1, tokens: 5, protectedTokens: 5, protectedTools: []string{"Vault"}})
	if !strings.Contains(protected, "[PROTECTED: Vault -- not compressible]") {
		t.Fatalf("protected range line = %q", protected)
	}
	mixed := formatRangeLine(mergedRange{startRef: "m1", endRef: "m2", count: 2, tokens: 10, compressibleTokens: 6, protectedTokens: 4, protectedTools: []string{"Vault"}, userMsgs: 2, dangerous: true})
	for _, want := range []string{"[6 compressible | 4 protected: Vault]", "2 user msgs", "WARNING: Not recommended"} {
		if !strings.Contains(mixed, want) {
			t.Fatalf("mixed range missing %q: %q", want, mixed)
		}
	}
}

func TestCompressionParserRecoveryContracts(t *testing.T) {
	tooLong := strings.Repeat("x", rawPrefixLen+1)
	parsed := ParseCompressArgs([]byte(tooLong))
	if parsed.Diagnostics.Length != len(tooLong) || len(parsed.Diagnostics.RawPrefix) != rawPrefixLen || parsed.Diagnostics.Kind != ParseMalformedJSON {
		t.Fatalf("long malformed input = %#v", parsed.Diagnostics)
	}

	if repaired, ok := tailRepair(`[ {"startId":"m1","endId":"m2","summary":"ok"}`); ok || repaired != nil {
		t.Fatalf("missing bracket tail repair = %#v, %v", repaired, ok)
	}
	if repaired, ok := tailRepair(`[{"startId":"m1","endId":"m2","summary":"ok"}]`); ok || repaired != nil {
		t.Fatalf("complete input unexpectedly repaired = %#v, %v", repaired, ok)
	}
	if repaired, ok := tailRepair(`[{"startId":"m1","endId":"m2","summary":"ok"]`); !ok || len(repaired) != 1 {
		t.Fatalf("tail repair = %#v, %v", repaired, ok)
	}

	salvaged, ok := salvageContentEntries(`{"content":[{"startId":"m1","endId":"m2","summary":"kept, with { braces }"},{"startId":"m3"`)
	if !ok || len(salvaged) != 1 || salvaged[0]["summary"] != "kept, with { braces }" {
		t.Fatalf("salvaged entries = %#v, %v", salvaged, ok)
	}
	if entries, ok := salvageContentEntries("no array here"); ok || entries != nil {
		t.Fatalf("invalid salvage = %#v, %v", entries, ok)
	}
	escaped, ok := salvageContentEntries(`{"content":[{"startId":"m1","endId":"m2","summary":"escaped \"quote\" and \\ slash"},{"startId":"m3"`)
	if !ok || len(escaped) != 1 || escaped[0]["summary"] != `escaped "quote" and \ slash` {
		t.Fatalf("escaped salvage = %#v, %v", escaped, ok)
	}
	parsed = ParseCompressArgs([]byte(`{"content":[{"startId":"m1","endId":"m2","summary":"kept"},{"startId":"m3"`))
	if !parsed.Diagnostics.Salvaged || !parsed.Diagnostics.Ok || len(parsed.Ranges) != 1 || parsed.Ranges[0].StartRef != "m1" {
		t.Fatalf("salvaged parser result = %#v", parsed)
	}

	if got := stripTrailingCommas(`{"summary":"comma,]", "content":[1,],}`); got != `{"summary":"comma,]", "content":[1]}` {
		t.Fatalf("trailing comma strip = %q", got)
	}
	if got := escapeRawNewlinesInStrings("{\"summary\":\"one\ntwo\tthree\r\"}"); got != "{\"summary\":\"one\\ntwo\\tthree\\r\"}" {
		t.Fatalf("newline escape = %q", got)
	}
	if arr, ok := tryParseLenientArray("[\"one\ntwo\"]"); !ok || len(arr) != 1 || arr[0] != "one\ntwo" {
		t.Fatalf("lenient string array = %#v, %v", arr, ok)
	}

	max := 77
	d := &CompressParseDiagnostics{}
	ranges := entriesToRanges([]map[string]any{
		{"startRef": " m1 ", "endRef": "m2", "summary": " summary ", "summaryMaxChars": float64(9)},
		{"messageId": "m3", "summary": "same-ref", "topic": "child"},
		{"startId": "", "endId": "m4", "summary": "bad"},
	}, "parent", &max, d)
	if len(ranges) != 2 || ranges[0].StartRef != "m1" || *ranges[0].SummaryMaxChars != 9 || ranges[1].EndRef != "m3" || ranges[1].Topic != "child" || d.InvalidItems != 1 || !strings.Contains(d.InvalidReasons[0], "missing startId") {
		t.Fatalf("entry ranges = %#v diagnostics=%#v", ranges, d)
	}
	if n := intField(map[string]any{"n": json.Number("12")}, "n"); n == nil || *n != 12 {
		t.Fatalf("json number = %#v", n)
	}
	if n := intField(map[string]any{"n": json.Number("bad")}, "n"); n != nil {
		t.Fatalf("bad json number = %#v", n)
	}
}

func TestNudgePolicyTierAndCadenceContracts(t *testing.T) {
	cfg := DefaultConfig(1000)
	cfg.Nudge.GrowthRatio, cfg.Nudge.GrowthFloor, cfg.Nudge.GrowthCap = 0.1, 20, 80
	cfg.Nudge.MinGrowthFloor, cfg.Nudge.MinGrowthRatio = 15, 0.5
	cfg.Nudge.Tier2GrowthMultiplier = 1.5
	cfg.Tiers.Enabled, cfg.Tiers.Tier2Trigger, cfg.Tiers.Tier3Trigger = true, 2, 2
	if resolveAdaptiveGrowth(0, cfg.Nudge) != 20 || resolveAdaptiveGrowth(1000, cfg.Nudge) != 80 || growthFloorOf(80, cfg.Nudge) != 40 || NudgeGrowthFloor(cfg) != 40 {
		t.Fatal("growth policy did not clamp deterministically")
	}

	tiers := map[Tier]tierPending{
		1: {pending: 10},
		2: {pending: 90, count: 2, blocks: []CompressionBlock{{BlockID: "b1"}}},
		3: {pending: 30, count: 1},
	}
	d := NudgeDecision{ContextUsage: 0.8}
	decidePressure(&d, tiers, cfg, 100)
	if d.ShouldInject || !strings.Contains(d.Reason, "only 90") {
		t.Fatalf("minimum-benefit pressure decision = %#v", d)
	}
	decidePressure(&d, tiers, cfg, 50)
	if !d.ShouldInject || d.Tier != 2 || len(d.TierTargetBlocks) != 1 {
		t.Fatalf("tier-two pressure decision = %#v", d)
	}

	state := CreateInitialState("s", "/tmp/s")
	in := DecideNudgeInput{State: state, TokenCount: 100, Config: cfg}
	d = NudgeDecision{ContextUsage: 0.3}
	decideGrowth(&d, in, map[Tier]tierPending{1: {pending: 80}, 2: {}, 3: {}}, cfg, 80, 40)
	if !d.ShouldInject || d.Tier != 1 {
		t.Fatalf("tier-one growth decision = %#v", d)
	}
	d = NudgeDecision{ContextUsage: 0.5}
	t2 := tierPending{pending: 120, count: 2, blocks: []CompressionBlock{{BlockID: "b2"}}}
	state.Nudge.LastShownByTier[2] = 80
	in.State = state
	decideGrowth(&d, in, map[Tier]tierPending{1: {pending: 1}, 2: t2, 3: {}}, cfg, 80, 40)
	if d.ShouldInject || !strings.Contains(d.Reason, "blocked: T2") {
		t.Fatalf("tier-two cadence block = %#v", d)
	}
	in.TokenCount = 120
	d = NudgeDecision{ContextUsage: 0.5}
	decideGrowth(&d, in, map[Tier]tierPending{1: {pending: 1}, 2: t2, 3: {}}, cfg, 80, 40)
	if !d.ShouldInject || d.Tier != 2 || len(d.TierTargetBlocks) != 1 {
		t.Fatalf("tier-two growth decision = %#v", d)
	}

	t3 := tierPending{pending: 120, count: 2, blocks: []CompressionBlock{{BlockID: "b3", Tier: 2}}}
	in.State.Nudge.LastShownByTier[3] = 100
	d = NudgeDecision{ContextUsage: 0.5}
	decideGrowth(&d, in, map[Tier]tierPending{1: {pending: 1}, 2: {pending: 1}, 3: t3}, cfg, 80, 40)
	if d.ShouldInject || !strings.Contains(d.Reason, "blocked: T3") {
		t.Fatalf("tier-three cadence block = %#v", d)
	}
	in.TokenCount = 140
	d = NudgeDecision{ContextUsage: 0.5}
	decideGrowth(&d, in, map[Tier]tierPending{1: {pending: 1}, 2: {pending: 1}, 3: t3}, cfg, 80, 40)
	if !d.ShouldInject || d.Tier != 3 || len(d.TierTargetBlocks) != 1 {
		t.Fatalf("tier-three growth decision = %#v", d)
	}

	computeCfg := cfg
	computeCfg.Compress.MinCompressRange = 1
	pending := computeTierPending(DecideNudgeInput{
		Config:         computeCfg,
		Recommendation: Recommendation{CompressibleRanges: []RangeInfo{{Chars: 1, Tokens: 12}}},
		State: CompressionState{Blocks: []CompressionBlock{
			{BlockID: "b1", Tier: 1, Active: true, Summary: "aaa"},
			{BlockID: "b2", Tier: 2, Active: true, Summary: "bbbb"},
			{BlockID: "inactive", Tier: 1, Active: false, Summary: "ignored"},
		}},
	}, func(s string) int { return len(s) })
	if pending[1].pending != 12 || pending[2].pending != 3 || pending[2].count != 1 || pending[3].pending != 4 || pending[3].count != 1 {
		t.Fatalf("tier pending = %#v", pending)
	}

	state.Nudge.LastPerMessageNudgeTokens = 200
	state.Nudge.LastNudgeShownTokens = 180
	state.Nudge.LastShownByTier[2] = 180
	stampNudge(&state, cfg, 100, NudgeDecision{})
	if state.Nudge.LastPerMessageNudgeTokens != 100 || state.Nudge.LastNudgeShownTokens != 0 || len(state.Nudge.LastShownByTier) != 0 {
		t.Fatalf("collapsed-context reanchor = %#v", state.Nudge)
	}
	stampNudge(&state, cfg, 150, NudgeDecision{ShouldInject: true, Tier: 3})
	if state.Nudge.LastNudgeShownTokens != 150 || state.Nudge.LastShownByTier[3] != 150 || !tierCadenceReady(state, 2, 200, 40) {
		t.Fatalf("nudge stamp = %#v", state.Nudge)
	}
}
