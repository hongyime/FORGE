package agent

import (
	"strings"

	"forge/internal/norma/harness"
)

// Built-in wrap-up prompts are injected when a run reaches its turn or wall-clock
// budget. The conclusion turn is transcript-only and has no tools.
//
// Administrators may override each prompt through agents.wrapup_prompt. Only the
// prompt body is configurable; conclusion tool policy remains code-owned.

// WrapupOverride, if set, returns the stored wrap-up prompt for an agent key and
// whether a non-empty one exists. Wired by the server to the agents table (like
// PromptOverride for system prompts). nil / empty uses the built-in default.
var WrapupOverride func(agentKey string) (string, bool)

// WrapupMaxTurnsOverride, if set, returns the admin-configured turn budget for the
// wrap-up phase of an agent and whether a positive one exists. Wired to the agents
// table. nil / non-positive uses the built-in per-agent default (wrapupTurnDefaults).
var WrapupMaxTurnsOverride func(agentKey string) (int, bool)

// Built-in prompts are selected by agent key. Worker retains its historical
// settleWrapUpPrompt; custom agents use the generic fallback.
var wrapupDefaults = map[string]string{
	"worker":    settleWrapUpPrompt,
	"planner":   plannerWrapUpDefault,
	"mainagent": mainAgentWrapUpDefault,
}

// wrapupTurnDefaults is the conclusion budget for each agent. A positive admin
// override wins; the built-in default is one bounded conclusion turn.
var wrapupTurnDefaults = map[string]int{
	"worker":    1,
	"planner":   1,
	"mainagent": 1,
}

const genericWrapupTurns = 1

const plannerWrapUpDefault = "This planning round has reached its budget, but the task may be resumed in a later round. Do not invent new work merely to finish this round. Based only on the confirmed transcript, return one sentence of plain text that states the current planning conclusion. Do not use tools such as add_intent, prove_goal, or TodoWrite."

const mainAgentWrapUpDefault = "This interaction has reached its budget. Do not start new exploration or actions. Based only on the confirmed transcript, return one sentence of plain text that states the current status, key conclusion, and recommended next step."

const genericWrapUpDefault = "This run has reached its budget. Based only on the confirmed transcript, return one sentence of plain text stating what was completed and the key conclusion."

// WrapupDefault returns the built-in default wrap-up prompt for an agent key.
// used by the admin UI as the "restore default" value and empty-field placeholder.
func WrapupDefault(agentKey string) string {
	if d, ok := wrapupDefaults[agentKey]; ok {
		return d
	}
	return genericWrapUpDefault
}

// WrapupTurnsDefault returns the built-in wrap-up turn budget for an agent key.
// used by the admin UI as the "0 = default N" hint.
func WrapupTurnsDefault(agentKey string) int {
	if n, ok := wrapupTurnDefaults[agentKey]; ok {
		return n
	}
	return genericWrapupTurns
}

// resolveWrapup returns the effective wrap-up prompt: the DB override (if set and
// non-empty) over the built-in default.
func resolveWrapup(agentKey string) string {
	if WrapupOverride != nil {
		if t, ok := WrapupOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return WrapupDefault(agentKey)
}

// resolveWrapupTurns returns the effective wrap-up turn budget: a positive DB
// override over the built-in per-agent default.
func resolveWrapupTurns(agentKey string) int {
	if WrapupMaxTurnsOverride != nil {
		if v, ok := WrapupMaxTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return WrapupTurnsDefault(agentKey)
}

// wrapupSettlement builds the settlement config for an agent's run. Prompt and the
// turn budget are admin-editable per agent; disabled tools are code-owned policy so
// a user can't edit away the "stop probing" guardrail. Resolved fresh each run
// (reads DB live), so edits apply on the next run without a restart.
func wrapupSettlement(agentKey string, disabledTools []string) *harness.Settlement {
	return &harness.Settlement{
		Prompt:                withWrapupLang(resolveWrapup(agentKey)),
		DisabledTools:         disabledTools,
		DisableAllTools:       true,
		ConcludeOnEmptyOutput: true,
		MaxTurns:              resolveWrapupTurns(agentKey),
	}
}

// withWrapupLang appends the code-owned output-language directive because the
// settlement prompt is injected outside the ordinary system-prompt construction.
// The directive controls only the displayed conclusion.
// A Korean directive already comes from the system prompt, so preserve that
// legacy request shape by not appending a duplicate directive.
func withWrapupLang(prompt string) string {
	if strings.TrimSpace(prompt) == "" {
		return prompt
	}
	lang := resolveOutputLang()
	if lang == "ko" {
		return prompt
	}
	return prompt + langDirective(lang)
}

// Task-timeout prompts are distinct from per-run prompts. A per-run timeout only
// ends the current run; a task timeout ends the entire task. Only worker and
// planner have task-timeout prompts.

// WrapupTaskTimeoutOverride and its turns counterpart are backed by
// agents.task_timeout_wrapup_prompt and _max_turns for worker and planner.
var (
	WrapupTaskTimeoutOverride      func(agentKey string) (string, bool)
	WrapupTaskTimeoutTurnsOverride func(agentKey string) (int, bool)
)

var taskTimeoutWrapupDefaults = map[string]string{
	"worker":  workerTaskTimeoutDefault,
	"planner": plannerTaskTimeoutDefault,
}

const workerTaskTimeoutDefault = "The task-wide time limit has been reached and this task will not continue. Do not start commands, probing, or other actions. Based only on the confirmed transcript, return one sentence of plain text stating the key conclusion for this intent; do not use insert_assets, record_fact, or report_finding."

const plannerTaskTimeoutDefault = "The task-wide time limit has been reached and this task will not continue. Based only on the confirmed transcript, state the final goal assessment in one sentence of plain text. Do not create new intents or use tools such as prove_goal."

// TaskTimeoutWrapupDefault returns an agent's built-in task-timeout prompt for
// admin placeholders and restoring defaults.
func TaskTimeoutWrapupDefault(agentKey string) string {
	return taskTimeoutWrapupDefaults[agentKey] // unconfigured roles return an empty prompt
}

// resolveTaskTimeoutWrapup chooses a non-empty DB override over the built-in
// default. An empty result means the role falls back to its per-run prompt.
func resolveTaskTimeoutWrapup(agentKey string) string {
	if WrapupTaskTimeoutOverride != nil {
		if t, ok := WrapupTaskTimeoutOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return TaskTimeoutWrapupDefault(agentKey)
}

func resolveTaskTimeoutTurns(agentKey string) int {
	if WrapupTaskTimeoutTurnsOverride != nil {
		if v, ok := WrapupTaskTimeoutTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return resolveWrapupTurns(agentKey) // use the per-run turn budget by default
}

// wrapupSettlementForTask builds settlement for a worker or planner run with a
// task deadline. A clamped timeout uses the task-timeout prompt, while max turns
// within the remaining deadline uses the per-run prompt. Without clamping both
// terminal reasons use the per-run prompt. PromptByReason is selected when the
// harness observes the actual terminal reason.
func wrapupSettlementForTask(agentKey string, disabledTools []string, clamped bool) *harness.Settlement {
	perRun := withWrapupLang(resolveWrapup(agentKey))
	st := &harness.Settlement{
		Prompt:                perRun,
		DisabledTools:         disabledTools,
		DisableAllTools:       true,
		ConcludeOnEmptyOutput: true,
		MaxTurns:              resolveWrapupTurns(agentKey),
	}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(agentKey); tt != "" {
			st.PromptByReason = map[harness.TerminalReason]string{
				harness.ReasonTimeout:  withWrapupLang(tt), // task deadline reached
				harness.ReasonMaxTurns: perRun,             // turns exhausted before deadline
			}
			st.MaxTurns = resolveTaskTimeoutTurns(agentKey)
		}
	}
	return st
}
