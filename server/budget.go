package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"forge/config"
	"forge/db"
)

// budgetExhaustedReason is the stable machine-readable stop reason recorded when
// the per-task LLM budget blocks the planner. Tests and the UI key off this exact
// string rather than the human summary.
const budgetExhaustedReason = "llm budget exhausted"

// LLMBudgetLimit returns the effective per-task LLM-call budget.
// <0 = unlimited, 0 = no LLM calls, N>0 = at most N calls per task.
func (e *Engine) LLMBudgetLimit() int { return e.llmBudgetLimit() }

// LLMBudgetUsed returns the task's monotonic LLM-call count, the same counter the
// engine budget gate compares against the limit.
func (e *Engine) LLMBudgetUsed(taskID string) int64 { return e.TotalLLMCalls(taskID) }

// LLMBudgetExhausted reports whether the task's LLM budget currently blocks the
// planner. Read-only: deterministic work is unaffected by the budget.
func (e *Engine) LLMBudgetExhausted(taskID string) bool { return e.llmBudgetExhausted(taskID) }

func (e *Engine) llmBudgetLimit() int {
	if e.llmBudgetFn != nil {
		return e.llmBudgetFn()
	}
	// Read from DB settings first, fall back to config file.
	if e.m != nil && e.m.pg != nil {
		v, ok, _ := e.m.pg.GetSetting(settingLLMBudget)
		if ok && v != "" {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err == nil {
				return n
			}
		}
	}
	return config.LLMBudgetPerTask()
}

func (e *Engine) llmBudgetExhausted(taskID string) bool {
	budget := e.llmBudgetLimit()
	if budget < 0 {
		return false
	}
	return e.TotalLLMCalls(taskID) >= int64(budget)
}

// recordBudgetDecision writes the machine-readable stop reason for a blocked
// planner round. It deliberately does not touch the intent frontier or the LLM
// counter, so deterministic work can proceed in the same round.
func (e *Engine) recordBudgetDecision(t *Task, budget int, calls int64) {
	meta := map[string]any{
		"decision_source": "budget",
		"budget":          budget,
		"llm_calls":       calls,
		"reason":          budgetExhaustedReason,
	}
	raw, _ := json.Marshal(meta)
	e.emitActivity(t, db.Activity{
		Worker: "planner",
		Kind:   "decision",
		Summary: fmt.Sprintf(
			"LLM budget exhausted (%d/%d LLM calls used); planner skipped, deterministic work continues",
			calls, budget),
		Metadata: raw,
	})
}
