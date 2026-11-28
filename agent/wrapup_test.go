package agent

import (
	"strings"
	"testing"
	"unicode"

	"forge/internal/norma/harness"
)

func TestWrapupPromptsAreEnglish(t *testing.T) {
	all := map[string]string{
		"settleWrapUpPrompt":        settleWrapUpPrompt,
		"plannerWrapUpDefault":      plannerWrapUpDefault,
		"mainAgentWrapUpDefault":    mainAgentWrapUpDefault,
		"genericWrapUpDefault":      genericWrapUpDefault,
		"workerTaskTimeoutDefault":  workerTaskTimeoutDefault,
		"plannerTaskTimeoutDefault": plannerTaskTimeoutDefault,
	}

	hasScript := func(s string, table *unicode.RangeTable) bool {
		for _, r := range s {
			if unicode.Is(table, r) {
				return true
			}
		}
		return false
	}

	for name, prompt := range all {
		if hasScript(prompt, unicode.Hangul) || hasScript(prompt, unicode.Han) {
			t.Errorf("%s contains Hangul or Han characters: %q", name, prompt)
		}
	}

	mustContain := func(name, prompt string, parts ...string) {
		for _, part := range parts {
			if !strings.Contains(prompt, part) {
				t.Errorf("%s must retain instruction %q", name, part)
			}
		}
	}
	mustContain("settleWrapUpPrompt", settleWrapUpPrompt,
		"insert_assets", "record_fact", "report_finding", "one sentence", "plain text")
	mustContain("workerTaskTimeoutDefault", workerTaskTimeoutDefault,
		"insert_assets", "record_fact", "report_finding", "one sentence", "plain text")
	mustContain("genericWrapUpDefault", genericWrapUpDefault, "one sentence", "plain text")
	mustContain("mainAgentWrapUpDefault", mainAgentWrapUpDefault, "one sentence", "plain text")
	mustContain("plannerWrapUpDefault", plannerWrapUpDefault, "add_intent", "prove_goal", "TodoWrite")
	mustContain("plannerTaskTimeoutDefault", plannerTaskTimeoutDefault, "prove_goal")
}

func TestWrapupDefaultsRouting(t *testing.T) {
	if WrapupDefault("worker") != settleWrapUpPrompt {
		t.Error("worker per-run default is not settleWrapUpPrompt")
	}
	if WrapupDefault("planner") != plannerWrapUpDefault {
		t.Error("planner per-run default is not plannerWrapUpDefault")
	}
	if WrapupDefault("mainagent") != mainAgentWrapUpDefault {
		t.Error("mainagent per-run default is not mainAgentWrapUpDefault")
	}
	if WrapupDefault("unknown-agent") != genericWrapUpDefault {
		t.Error("unknown agent did not use genericWrapUpDefault")
	}
	if TaskTimeoutWrapupDefault("worker") != workerTaskTimeoutDefault {
		t.Error("worker task-timeout default is not workerTaskTimeoutDefault")
	}
	if TaskTimeoutWrapupDefault("planner") != plannerTaskTimeoutDefault {
		t.Error("planner task-timeout default is not plannerTaskTimeoutDefault")
	}
	if TaskTimeoutWrapupDefault("mainagent") != "" {
		t.Error("mainagent must not have a task-timeout prompt")
	}
	if workerTaskTimeoutDefault == settleWrapUpPrompt {
		t.Error("worker per-run and task-timeout prompts must differ")
	}
	if plannerTaskTimeoutDefault == plannerWrapUpDefault {
		t.Error("planner per-run and task-timeout prompts must differ")
	}
}

func TestWrapupSettlementUsesOneToolsDisabledConclusion(t *testing.T) {
	for _, agentKey := range []string{"worker", "planner", "mainagent", "custom"} {
		t.Run(agentKey, func(t *testing.T) {
			settlement := wrapupSettlement(agentKey, []string{"Bash"})
			if settlement.MaxTurns != 1 {
				t.Fatalf("conclusion max turns = %d, want 1", settlement.MaxTurns)
			}
			if !settlement.DisableAllTools {
				t.Fatal("conclusion fallback must disable every tool")
			}
			if !settlement.ConcludeOnEmptyOutput {
				t.Fatal("conclusion fallback must run for unusable empty output")
			}
		})
	}
}

func TestTaskDeadlineSettlementKeepsClampedPromptRouting(t *testing.T) {
	t.Setenv("FORGE_LANG", "en")
	clamped := wrapupSettlementForTask("worker", nil, true)
	if got := clamped.PromptByReason[harness.ReasonTimeout]; got != withWrapupLang(workerTaskTimeoutDefault) {
		t.Fatalf("timeout prompt = %q, want task-timeout prompt", got)
	}
	if got := clamped.PromptByReason[harness.ReasonMaxTurns]; got != withWrapupLang(settleWrapUpPrompt) {
		t.Fatalf("max-turns prompt = %q, want per-run prompt", got)
	}
	if clamped.MaxTurns != 1 || !clamped.DisableAllTools || !clamped.ConcludeOnEmptyOutput {
		t.Fatalf("clamped conclusion config = %+v", clamped)
	}

	unclamped := wrapupSettlementForTask("worker", nil, false)
	if len(unclamped.PromptByReason) != 0 || unclamped.Prompt != withWrapupLang(settleWrapUpPrompt) {
		t.Fatalf("unclamped settlement must use per-run prompt: %+v", unclamped)
	}
}

func TestWrapupOverridesKeepPrecedence(t *testing.T) {
	oldPrompt, oldTurns := WrapupOverride, WrapupMaxTurnsOverride
	oldTaskPrompt, oldTaskTurns := WrapupTaskTimeoutOverride, WrapupTaskTimeoutTurnsOverride
	t.Cleanup(func() {
		WrapupOverride, WrapupMaxTurnsOverride = oldPrompt, oldTurns
		WrapupTaskTimeoutOverride, WrapupTaskTimeoutTurnsOverride = oldTaskPrompt, oldTaskTurns
	})
	WrapupOverride = func(string) (string, bool) { return "custom per-run", true }
	WrapupMaxTurnsOverride = func(string) (int, bool) { return 3, true }
	WrapupTaskTimeoutOverride = func(string) (string, bool) { return "custom task timeout", true }
	WrapupTaskTimeoutTurnsOverride = func(string) (int, bool) { return 2, true }

	settlement := wrapupSettlementForTask("worker", nil, true)
	if !strings.Contains(settlement.Prompt, "custom per-run") || settlement.MaxTurns != 2 {
		t.Fatalf("task override did not win: %+v", settlement)
	}
	if !strings.Contains(settlement.PromptByReason[harness.ReasonTimeout], "custom task timeout") {
		t.Fatalf("task prompt override did not win: %+v", settlement.PromptByReason)
	}
}
