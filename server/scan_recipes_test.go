package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"forge/agent/behavior"
	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

const scanRecipeHost = "192.0.2.10"

func loadServiceEnumRecipes(t *testing.T) *recipes.Set {
	t.Helper()
	set, err := recipes.LoadSkill(filepath.Join("..", "skills"), "service-enum-recipes")
	if err != nil {
		t.Fatalf("load service-enum-recipes: %v", err)
	}
	return set
}

func scanRecipeByID(t *testing.T, set *recipes.Set, id string) recipes.Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found in service-enum-recipes", id)
	return recipes.Recipe{}
}

func scanStepCommand(t *testing.T, rec recipes.Recipe) string {
	t.Helper()
	for _, step := range rec.Steps {
		if step.NeedsLLM != nil && !*step.NeedsLLM {
			cmd, _ := step.Params["command"].(string)
			return cmd
		}
	}
	t.Fatalf("recipe %q has no executable command step", rec.ID)
	return ""
}

func scanPriorHasAuth(state []string) bool {
	for _, s := range state {
		if strings.EqualFold(strings.TrimSpace(s), "target-authorization-confirmed") {
			return true
		}
	}
	return false
}

func scanRulePriorHasAuth(state string) bool {
	return strings.Contains(strings.ToLower(state), "target-authorization-confirmed")
}

func assertScanFlags(t *testing.T, id, cmd string, want ...string) {
	t.Helper()
	for _, flag := range want {
		if !strings.Contains(cmd, flag) {
			t.Errorf("%s command %q missing %q", id, cmd, flag)
		}
	}
	for _, banned := range []string{"-sC", "--script", "exploit"} {
		if strings.Contains(cmd, banned) {
			t.Errorf("%s command %q contains exploit/NSE flag %q", id, cmd, banned)
		}
	}
}

func TestScanRecipesReconScopeFlagsAndNoise(t *testing.T) {
	set, err := rules.LoadDir(filepath.Join("..", "agent", "rules"))
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	recs := loadServiceEnumRecipes(t)

	tcpRule := ruleByID(t, set, "nmap-service-enum")
	if scanRulePriorHasAuth(tcpRule.Match.PriorState) {
		t.Fatalf("nmap-service-enum rule still requires target authorization: %q", tcpRule.Match.PriorState)
	}
	udpRule := ruleByID(t, set, "nmap-udp-scan")
	if scanRulePriorHasAuth(udpRule.Match.PriorState) {
		t.Fatalf("nmap-udp-scan rule still requires target authorization: %q", udpRule.Match.PriorState)
	}
	if udpRule.Match.GoalType != "recon" || udpRule.Match.AssetType != "ip" {
		t.Fatalf("nmap-udp-scan match = %s/%s, want recon/ip", udpRule.Match.GoalType, udpRule.Match.AssetType)
	}
	if udpRule.Noise != 4 {
		t.Fatalf("nmap-udp-scan rule noise = %d, want 4", udpRule.Noise)
	}
	for _, rule := range []rules.Rule{tcpRule, udpRule} {
		if rule.Action.Kind() != "skill" || rule.Action.Skill != "service-enum-recipes" || !rule.Action.ReadOnly() {
			t.Fatalf("rule %s action = %+v, want a read-only service-enum-recipes skill", rule.ID, rule.Action)
		}
		score, ok := rule.Score(rules.State{GoalType: "recon", AssetTypes: []string{"ip"}})
		if !ok || score == 0 {
			t.Fatalf("rule %s does not dispatch recon/ip without authorization (score=%d ok=%v)", rule.ID, score, ok)
		}
		t.Logf("rule=%s match=%s/%s prior=%q noise=%d dispatch_score=%d",
			rule.ID, rule.Match.GoalType, rule.Match.AssetType, rule.Match.PriorState, rule.Noise, score)
	}
	for _, id := range []string{"ldap-rootdse-anonymous", "smb-share-enum", "ssh-auth-methods"} {
		if scanRulePriorHasAuth(ruleByID(t, set, id).Match.PriorState) {
			t.Errorf("rule %s still requires target-authorization-confirmed", id)
		}
	}

	tcp := scanRecipeByID(t, recs, "nmap-service-enum")
	if scanPriorHasAuth(tcp.Match.PriorState) {
		t.Fatalf("nmap-service-enum recipe still requires target authorization: %v", tcp.Match.PriorState)
	}
	tcpCmd := scanStepCommand(t, tcp)
	t.Logf("recipe=%s prior=%v noise=%d command=%s", tcp.ID, tcp.Match.PriorState, tcp.Noise, tcpCmd)
	assertScanFlags(t, tcp.ID, tcpCmd,
		"--top-ports 1000", "-T2", "--max-rate", "--scan-delay", "--max-retries", "--randomize-hosts", "-sV", "--version-light")
	if last := tcp.Steps[len(tcp.Steps)-1]; last.NeedsLLM == nil || !*last.NeedsLLM {
		t.Fatal("nmap-service-enum must keep the planner handoff")
	}
	if tcp.Noise != 3 {
		t.Fatalf("nmap-service-enum noise = %d, want 3", tcp.Noise)
	}

	udp := scanRecipeByID(t, recs, "nmap-udp-scan")
	if scanPriorHasAuth(udp.Match.PriorState) {
		t.Fatalf("nmap-udp-scan recipe still requires target authorization: %v", udp.Match.PriorState)
	}
	udpCmd := scanStepCommand(t, udp)
	t.Logf("recipe=%s prior=%v noise=%d command=%s", udp.ID, udp.Match.PriorState, udp.Noise, udpCmd)
	assertScanFlags(t, udp.ID, udpCmd,
		"-sU", "--top-ports 20", "-T2", "--max-rate", "--scan-delay", "--max-retries", "--randomize-hosts")
	if udp.Noise != 4 {
		t.Fatalf("nmap-udp-scan recipe noise = %d, want 4", udp.Noise)
	}
	if last := udp.Steps[len(udp.Steps)-1]; last.NeedsLLM == nil || !*last.NeedsLLM {
		t.Fatal("nmap-udp-scan must hand off to the planner")
	}
}

// scanRecorder records whether two tool calls ever overlap.
type scanRecorder struct {
	mu        sync.Mutex
	active    int
	maxActive int
	calls     int
}

func (r *scanRecorder) run(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	r.mu.Lock()
	r.active++
	if r.active > r.maxActive {
		r.maxActive = r.active
	}
	r.calls++
	r.mu.Unlock()

	// Widen the window so a parallel runner would show overlap immediately.
	time.Sleep(2 * time.Millisecond)

	r.mu.Lock()
	r.active--
	r.mu.Unlock()
	return actool.Text("scan ok"), nil
}

func runScanRecipes(t *testing.T, now func() time.Time) (slept []time.Duration, rec *scanRecorder, maxConcurrency int) {
	t.Helper()
	rec = &scanRecorder{}
	tool := actool.Build(actool.Spec{
		Name:     "Bash",
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: rec.run,
	})
	profile := behavior.New(behavior.Options{
		Config: behavior.Config{
			DwellMin: 1 * time.Millisecond, DwellMax: 2 * time.Millisecond,
			InterHostMin: 50 * time.Millisecond, InterHostMax: 50 * time.Millisecond,
			WorkHoursStart: 9, WorkHoursEnd: 18,
			MaxConcurrency: 2,
		},
		Seed: 1,
		Now:  now,
		Sleep: func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			return nil
		},
	})
	inv := &recipeToolInvoker{
		tools:     map[string]actool.CoreTool{"bash": tool},
		workDir:   t.TempDir(),
		maxOutput: recipes.MaxOutputBytes,
		behavior:  profile,
	}
	set := loadServiceEnumRecipes(t)
	for _, id := range []string{"nmap-service-enum", "nmap-udp-scan"} {
		rec := scanRecipeByID(t, set, id)
		res, err := recipes.RunWithTransport(context.Background(), inv, nil, rec, map[string]any{"host": scanRecipeHost})
		if err != nil {
			t.Fatalf("%s run: %v", id, err)
		}
		if res.LLMCalls != 0 || !res.Handoff {
			t.Fatalf("%s result llm_calls=%d handoff=%v, want 0/true", id, res.LLMCalls, res.Handoff)
		}
		if len(res.Steps) != 1 || !res.Steps[0].OK {
			t.Fatalf("%s steps = %+v, want one ok scan step before the handoff", id, res.Steps)
		}
	}
	return slept, rec, profile.MaxConcurrency()
}

func TestScanRecipesRunSequentiallyAndThrottleOffHours(t *testing.T) {
	inside := func() time.Time { return time.Date(2026, time.January, 5, 10, 0, 0, 0, time.Local) }
	outside := func() time.Time { return time.Date(2026, time.January, 5, 2, 0, 0, 0, time.Local) }

	inSlept, inRec, concurrency := runScanRecipes(t, inside)
	if concurrency != 2 {
		t.Fatalf("max_concurrency = %d, want 2", concurrency)
	}
	if inRec.calls != 2 || inRec.maxActive != 1 {
		t.Fatalf("in-hours calls=%d maxActive=%d, want 2/1 (sequential)", inRec.calls, inRec.maxActive)
	}
	if len(inSlept) != 2 {
		t.Fatalf("in-hours pacing samples = %d, want one per scan step", len(inSlept))
	}
	for i, d := range inSlept {
		if d <= 0 || d > 5*time.Millisecond {
			t.Fatalf("in-hours step %d delay = %s, want the short dwell only", i, d)
		}
	}
	t.Logf("in-hours delays=%v maxActive=%d calls=%d max_concurrency=%d", inSlept, inRec.maxActive, inRec.calls, concurrency)

	outSlept, outRec, _ := runScanRecipes(t, outside)
	if outRec.calls != 2 || outRec.maxActive != 1 {
		t.Fatalf("off-hours calls=%d maxActive=%d, want 2/1 (sequential)", outRec.calls, outRec.maxActive)
	}
	if len(outSlept) != 2 {
		t.Fatalf("off-hours pacing samples = %d, want one per scan step", len(outSlept))
	}
	for i, d := range outSlept {
		if d < 50*time.Millisecond {
			t.Fatalf("off-hours step %d delay = %s, want the inter-host throttle added", i, d)
		}
	}
	t.Logf("off-hours delays=%v maxActive=%d calls=%d (inter-host throttle added)", outSlept, outRec.maxActive, outRec.calls)
	for i := range inSlept {
		if outSlept[i] <= inSlept[i] {
			t.Fatalf("step %d off-hours delay %s is not above in-hours delay %s", i, outSlept[i], inSlept[i])
		}
	}
}
