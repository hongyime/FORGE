package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/config"
	"forge/db"
)

const (
	// cleanupRuleID dispatches the cleanup pack from the engine stop path.
	cleanupRuleID = "objectives-met-cleanup"
	// cleanupPendingToken is the synthesized prior-state token that makes the
	// cleanup rule match only when the task is ending.
	cleanupPendingToken = "cleanup-pending"
	// cleanupActivityPageSize is the activity page size used to collect inverses.
	cleanupActivityPageSize = 1000
	// cleanupResidualVulnClass / Name identify the residual audit finding.
	cleanupResidualVulnClass = "cleanup-residual"
	cleanupResidualName      = "Post-operation residual audit"
)

// Cleanup trigger reason, recorded on the cleanup activity row. Cleanup runs
// only when the task is ending (objective or goal met); LLM budget exhaustion
// stops planner calls but leaves the task live, so it is not a cleanup trigger.
const cleanupReasonObjectiveMet = "objective-met"

// cleanupInverses reads the task's inverse activity rows in application order and
// reports every row it cannot use as a gap. A gap makes the rendered script fail
// closed and lands in the residual audit; it is never dropped silently.
func (e *Engine) cleanupInverses(t *Task) cleanupInverseSet {
	var set cleanupInverseSet
	if t == nil || t.Store == nil {
		set.Gaps = append(set.Gaps, "task store unavailable")
		return set
	}
	// Paginate: a long engagement logs far more than one page of activity, and
	// the earliest inverses still belong to the cleanup pass.
	cursor := int64(0)
	for {
		acts, next, err := t.Store.ActivityList(nil, cursor, cleanupActivityPageSize)
		if err != nil {
			set.Gaps = append(set.Gaps, "inverse rows unreadable: "+err.Error())
			return set
		}
		for _, a := range acts {
			if a.Kind != "inverse" {
				continue
			}
			var rec recipeInverseRecord
			if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &rec) != nil {
				set.Gaps = append(set.Gaps, fmt.Sprintf("inverse activity %d is not a readable record", a.ID))
				continue
			}
			if strings.TrimSpace(rec.Action) == "" || strings.TrimSpace(rec.Inverse) == "" || strings.TrimSpace(rec.Target) == "" {
				set.Gaps = append(set.Gaps, fmt.Sprintf("inverse activity %d is incomplete (action/inverse/target)", a.ID))
				continue
			}
			set.Records = append(set.Records, rec)
		}
		if len(acts) < cleanupActivityPageSize || next <= cursor {
			return set
		}
		cursor = next
	}
}

// cleanupUndoScriptFor renders the undo script the cleanup recipe receives.
// allow_log_tampering is read here: log wiping is gated, never default.
func (e *Engine) cleanupUndoScriptFor(t *Task) string {
	return cleanupUndoScript(e.cleanupInverses(t), config.AllowLogTampering())
}

// runCleanupForTask executes the cleanup pass before the task is marked done.
// The state token is synthesized because the rule layer's derived state never
// carries an objective verdict. Idempotent: the recipe layer dedupes a terminal
// recipe, so a repeated stop-path evaluation is a no-op.
func (e *Engine) runCleanupForTask(ctx context.Context, t *Task, reason string) {
	if e == nil || t == nil || e.ruleSet == nil {
		return
	}
	rule, ok := cleanupRuleFrom(e.ruleSet)
	if !ok {
		log.Printf("[cleanup] task %s: rule %s missing; cleanup skipped", t.ID, cleanupRuleID)
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "cleanup",
			Summary: "cleanup rule missing: " + cleanupRuleID})
		return
	}
	if e.recipeAlreadyApplied(t, rule.ID, cleanupUndoRecipeID) {
		return
	}
	// An open intent means the engagement is still running, so cleanup must wait.
	if t.Store == nil {
		return
	}
	if open, err := t.Store.CountOpenIntents(); err != nil || open > 0 {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	assets, err := e.taskAssets(taskID)
	if err != nil {
		log.Printf("[cleanup] task %s: read assets: %v", t.ID, err)
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "cleanup",
		Summary: fmt.Sprintf("cleanup pass before task end (%s); llm_calls=0", reason)})
	st := rules.State{GoalType: "post", PriorState: []string{cleanupPendingToken}}
	handled, err := e.tryRuleRecipe(ctx, t, rule, st, assets)
	if err != nil {
		log.Printf("[cleanup] task %s: %v", t.ID, err)
	}
	if !handled {
		log.Printf("[cleanup] task %s: cleanup recipe unavailable", t.ID)
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "cleanup", IsError: true,
			Summary: "cleanup recipe unavailable; residual not silently dropped"})
	}
}

// cleanupRuleFrom finds the cleanup rule in a loaded set.
func cleanupRuleFrom(set *rules.Set) (rules.Rule, bool) {
	if set == nil {
		return rules.Rule{}, false
	}
	for _, r := range set.Rules() {
		if r.ID == cleanupRuleID {
			return r, true
		}
	}
	return rules.Rule{}, false
}

// recordCleanupResidual turns the cleanup step output into the residual audit:
// a low-severity finding plus a cleanup_residual activity row naming what was
// touched, restored, verified and what remains.
func (e *Engine) recordCleanupResidual(t *Task, rec recipes.Recipe, res recipes.Result) {
	if e == nil || t == nil || t.Store == nil || rec.ID != cleanupUndoRecipeID {
		return
	}
	var output strings.Builder
	for _, step := range res.Steps {
		output.WriteString(step.Output)
		output.WriteString("\n")
	}
	report := buildCleanupResidual(e.cleanupInverses(t), output.String())
	meta, _ := json.Marshal(map[string]any{
		"decision_source": "rule",
		"rule_id":         cleanupRuleID,
		"recipe_id":       rec.ID,
		"kind":            "cleanup_residual",
		"touched":         report.Touched,
		"restored":        report.Restored,
		"verified":        report.Verified,
		"remains":         report.Remains,
		"unverified":      report.Unverified,
		"logs":            report.Logs,
		"llm_calls":       0,
	})
	e.emitActivity(t, db.Activity{Worker: "cleanup", Kind: "cleanup_residual",
		Summary:  report.Summary(),
		Metadata: meta,
		IsError:  len(report.Remains) > 0 || len(report.Unverified) > 0})
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	assets, _ := e.taskAssets(taskID)
	if _, err := t.Store.AddStandaloneFinding(taskID, 0, cleanupResidualVulnClass,
		cleanupResidualName, db.SeverityLow, report.Summary(),
		boundRecipeText(output.String(), 4000), "cleanup", ruleAnchors(rules.Rule{}, assets)); err != nil {
		log.Printf("[cleanup] task %s: record residual finding: %v", t.ID, err)
	}
}
