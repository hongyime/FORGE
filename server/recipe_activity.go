package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
	"forge/server/evidence"
)

func (e *Engine) recordRecipeDecision(t *Task, rule rules.Rule, rec recipes.Recipe, res recipes.Result, runErr error, status string, intentID int64, score int) {
	meta := map[string]any{
		"decision_source": "rule",
		"rule_id":         rule.ID,
		"recipe_id":       rec.ID,
		"recipe_status":   status,
		"step_count":      len(res.Steps),
		"llm_calls":       0,
		"match_score":     score,
		"noise":           rec.Noise,
	}
	if res.Handoff {
		meta["handoff"] = true
		meta["handoff_step_index"] = res.StepIndex
		meta["handoff_reason"] = res.HandoffReason
	}
	if runErr != nil {
		meta["error"] = boundRecipeText(runErr.Error(), 500)
		if res.Err != nil && len(res.Steps) > 0 {
			meta["failed_step_index"] = res.Steps[len(res.Steps)-1].Index
		}
	}
	terminal := status != "aborted" || (!errors.Is(runErr, context.Canceled) && !errors.Is(runErr, context.DeadlineExceeded))
	meta["recipe_terminal"] = terminal
	raw, _ := json.Marshal(meta)
	summary := fmt.Sprintf("Deterministic recipe %s (%s): %s in %d step(s), llm_calls=0", rec.ID, rule.Action.Skill, status, len(res.Steps))
	act := db.Activity{Worker: "planner", Kind: "decision", Summary: summary, Metadata: raw}
	if intentID > 0 {
		act.NodeID = &intentID
	}
	e.emitActivity(t, act)
}

func (e *Engine) recordRecipeStep(t *Task, rule rules.Rule, rec recipes.Recipe, step recipes.StepRecord) {
	meta := map[string]any{
		"decision_source": "rule",
		"rule_id":         rule.ID,
		"recipe_id":       rec.ID,
		"step_index":      step.Index,
		"step_count":      len(rec.Steps),
		"ok":              step.OK,
		"duration_ms":     step.DurationMS,
		"llm_calls":       0,
	}
	if step.Error != "" {
		meta["error"] = boundRecipeText(redactRecipeOutput(step.Error), 300)
	}
	raw, _ := json.Marshal(meta)
	summary := fmt.Sprintf("Recipe %s step %d/%d: %s ok", rec.ID, step.Index+1, len(rec.Steps), step.Tool)
	if !step.OK {
		summary = fmt.Sprintf("Recipe %s step %d/%d: %s failed: %s", rec.ID, step.Index+1, len(rec.Steps), step.Tool, boundRecipeText(redactRecipeOutput(step.Error), 200))
	}
	e.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: "tool", Tool: step.Tool, IsError: !step.OK,
		Summary: summary, Detail: boundRecipeText(redactRecipeOutput(step.Output), recipeStepOutputCap), Metadata: raw,
	})
	if e.m != nil && t != nil {
		started := time.Now().UTC().Add(-time.Duration(step.DurationMS) * time.Millisecond)
		ended := time.Now().UTC()
		exitStatus := 0
		if !step.OK {
			exitStatus = 1
		}
		em := evidence.ExecutionManifest{
			TaskID:       t.ID,
			StepIndex:    step.Index,
			Tool:         step.Tool,
			Version:      "1.0",
			ArgumentHash: evidence.HashString(step.Tool),
			StdoutHash:   evidence.HashBytes([]byte(step.Output)),
			StderrHash:   evidence.HashBytes([]byte(step.Error)),
			StartedAt:    started,
			EndedAt:      ended,
			ExitStatus:   exitStatus,
			Target:       t.Goal,
			TokenCost:    e.m.TaskTokenCost(context.Background(), t.ID, t.Store),
			FindingCount: e.m.TaskFindingCount(context.Background(), t.ID, t.Store),
		}
		_ = e.m.RecordExecutionManifest(context.Background(), &em)
	}
}

func (e *Engine) recipeAlreadyApplied(t *Task, ruleID, recipeID string) bool {
	return e.appliedRecipeIDs(t, ruleID)[strings.ToLower(recipeID)]
}

// appliedRecipeIDs returns the recipes that already ran to a terminal state for
// this rule, so a rule that owns several recipes can advance to the next one
// instead of re-running the first match forever.
func (e *Engine) appliedRecipeIDs(t *Task, ruleID string) map[string]bool {
	applied := map[string]bool{}
	if t == nil || t.Store == nil {
		return applied
	}
	acts, _, err := t.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		return applied
	}
	for _, a := range acts {
		var meta struct {
			RuleID         string `json:"rule_id"`
			RecipeID       string `json:"recipe_id"`
			RecipeTerminal bool   `json:"recipe_terminal"`
		}
		if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &meta) != nil {
			continue
		}
		if meta.RuleID == ruleID && meta.RecipeID != "" && meta.RecipeTerminal {
			applied[strings.ToLower(meta.RecipeID)] = true
		}
	}
	return applied
}

func recipeVars(t *Task, rule rules.Rule, assets []*db.Asset) map[string]any {
	vars := map[string]any{"goal": t.Goal, "objective": t.Goal, "task_id": t.ID}
	for k, v := range rule.Action.Params {
		if k == "read_only" || k == "purpose" || v == nil {
			continue
		}
		vars[k] = v
	}
	if _, ok := vars["port"]; !ok && rule.Match.Port != "" {
		vars["port"] = rule.Match.Port
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		if _, ok := vars["host"]; !ok {
			if h := recipeAssetHost(a); h != "" {
				vars["host"] = h
			}
		}
		if _, ok := vars["url"]; !ok && a.URL != "" {
			vars["url"] = a.URL
		}
		if _, ok := vars["domain"]; !ok {
			if a.Domain != "" {
				vars["domain"] = a.Domain
			} else if a.RootDomain != "" {
				vars["domain"] = a.RootDomain
			}
		}
		if _, ok := vars["ip"]; !ok && a.IP != "" {
			vars["ip"] = a.IP
		}
	}
	return vars
}

func recipeAssetHost(a *db.Asset) string {
	if a.Domain != "" {
		return a.Domain
	}
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if a.RootDomain != "" {
		return a.RootDomain
	}
	return a.IP
}

func boundRecipeText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

var sensitiveRecipeHeader = regexp.MustCompile(`(?im)^\s*(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:`)

// redactRecipeOutput removes credential-bearing header values before tool
// output is persisted on an activity row. It is deliberately narrow: only a
// known header line is rewritten, so ordinary recon output is untouched.
func redactRecipeOutput(s string) string {
	if s == "" || !sensitiveRecipeHeader.MatchString(s) {
		return s
	}
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if sensitiveRecipeHeader.MatchString(line) {
			if colon := strings.IndexByte(line, ':'); colon >= 0 {
				lines[i] = line[:colon+1] + " [redacted]"
			}
		}
	}
	return strings.Join(lines, "\n")
}
