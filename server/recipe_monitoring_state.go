package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
)

// forge-monitor is the only marker this file owns. It reports what a recipe
// observed about the host so the next dispatch round can pick the OS- or
// provider-specific recipe; the inverse/tripwire markers live in
// server/recipe_guard.go.
const monitorMarker = "forge-monitor "

// monitorRecord is one monitoring observation reported by a recipe step.
type monitorRecord struct {
	OS       string `json:"os"`
	Provider string `json:"provider"`
}

// parseMonitorRecord returns the last monitor marker in the output (a step that
// reports twice means the later observation wins).
func parseMonitorRecord(output string) (monitorRecord, bool) {
	var (
		last monitorRecord
		ok   bool
	)
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, monitorMarker) {
			continue
		}
		var rec monitorRecord
		if json.Unmarshal([]byte(strings.TrimPrefix(line, monitorMarker)), &rec) != nil {
			continue
		}
		last, ok = rec, true
	}
	return last, ok
}

// newestMonitor returns the last monitoring observation of a recipe run.
func newestMonitor(steps []recipes.StepRecord) (monitorRecord, bool) {
	for i := len(steps) - 1; i >= 0; i-- {
		if rec, ok := parseMonitorRecord(steps[i].Output); ok {
			return rec, true
		}
	}
	return monitorRecord{}, false
}

// activityMonitor is the metadata shape recordMonitorObservation writes.
type activityMonitor struct {
	Monitor monitorRecord `json:"monitor"`
}

// monitoringTokens derives the recipe-selection tokens for OS and cloud
// provider from the recorded observations. OS and provider resolve
// independently so a later observation of one never erases the other; the newest
// observation of each field wins.
func monitoringTokens(acts []db.Activity) []string {
	var os, provider string
	for i := len(acts) - 1; i >= 0 && (os == "" || provider == ""); i-- {
		if len(acts[i].Metadata) == 0 {
			continue
		}
		var meta activityMonitor
		if json.Unmarshal(acts[i].Metadata, &meta) != nil {
			continue
		}
		if os == "" {
			os = strings.ToLower(strings.TrimSpace(meta.Monitor.OS))
		}
		if provider == "" {
			provider = strings.ToLower(strings.TrimSpace(meta.Monitor.Provider))
		}
	}
	var tokens []string
	if os != "" {
		tokens = append(tokens, "os-"+os)
	}
	if provider != "" {
		tokens = append(tokens, "cloud-provider-"+provider, "cloud-provider")
	}
	return tokens
}

// monitoringTokensForTask reads the task's activity and derives the tokens.
func (e *Engine) monitoringTokensForTask(t *Task) []string {
	if t == nil || t.Store == nil {
		return nil
	}
	acts, _, err := t.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		return nil
	}
	return monitoringTokens(acts)
}

// recordMonitorObservation persists what a recipe observed, so the next idle
// round can select the OS- or provider-specific recipe. One row per run: the
// newest observation of each field wins, so repeated runs never accumulate.
func (e *Engine) recordMonitorObservation(t *Task, rec recipes.Recipe, steps []recipes.StepRecord) {
	mon, ok := newestMonitor(steps)
	if !ok || (mon.OS == "" && mon.Provider == "") {
		return
	}
	meta, _ := json.Marshal(map[string]any{
		"decision_source": "rule",
		"recipe_id":       rec.ID,
		"kind":            "monitor",
		"monitor":         mon,
	})
	e.emitActivity(t, db.Activity{
		Worker:   "recipe",
		Kind:     "monitor",
		Summary:  fmt.Sprintf("Monitoring observation from %s: os=%s provider=%s", rec.ID, orUnknown(mon.OS), orUnknown(mon.Provider)),
		Metadata: meta,
	})
}

func orUnknown(v string) string {
	if strings.TrimSpace(v) == "" {
		return "unknown"
	}
	return v
}

// recipeMulti reports whether a rule owns more than one recipe for the same
// dispatch state (params.recipe_multi). Without it the rule layer keeps the
// pre-existing single-recipe behaviour.
func recipeMulti(rule rules.Rule) bool {
	v, ok := rule.Action.Params["recipe_multi"].(bool)
	return ok && v
}

// nextUnappliedRecipe returns the highest-scoring recipe that matches st and has
// not run for this rule yet, so a multi-recipe rule can advance through its
// per-OS stages instead of stopping at the first one.
func (e *Engine) nextUnappliedRecipe(t *Task, ruleID string, set *recipes.Set, st recipes.State) (recipes.Recipe, int, bool) {
	if set == nil {
		return recipes.Recipe{}, 0, false
	}
	applied := e.appliedRecipeIDs(t, ruleID)
	var (
		best      recipes.Recipe
		bestScore = -1
		found     bool
	)
	for _, rec := range set.Recipes() {
		score, ok := rec.Score(st)
		if !ok || applied[strings.ToLower(rec.ID)] {
			continue
		}
		if !found || score > bestScore {
			best, bestScore, found = rec, score, true
		}
	}
	return best, bestScore, found
}

// taskIDInt parses the task's string id for the fact/asset paths.
func taskIDInt(t *Task) (int64, bool) {
	if t == nil {
		return 0, false
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}
