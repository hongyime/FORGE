package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"forge/agent/recipes"
	"forge/agent/rules"
	"forge/db"
)

// recipeTargetTransport dispatches a recipe's target step to the task's own
// bash tool, which is the authorized foothold shell the worker already uses.
type recipeTargetTransport struct{ inv recipes.ToolInvoker }

func (t recipeTargetTransport) Run(ctx context.Context, command string) (string, error) {
	return t.inv.Call(ctx, "bash", map[string]any{"command": command})
}

// maxRecipeInversesPerStep bounds how many inverse records one step may emit,
// so a pathological output cannot flood the activity log.
const maxRecipeInversesPerStep = 64

// recipeInverseRecord is the machine-readable inverse a destructive recipe step
// prints as a single `inverse_json=` line. The cleanup pass reads these records
// from the activity log.
type recipeInverseRecord struct {
	Action  string `json:"action"`
	Inverse string `json:"inverse"`
	Target  string `json:"target"`
}

func parseRecipeInverses(output string) []recipeInverseRecord {
	const marker = "inverse_json="
	var out []recipeInverseRecord
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, marker) {
			continue
		}
		var rec recipeInverseRecord
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, marker)), &rec); err != nil {
			continue
		}
		if strings.TrimSpace(rec.Action) == "" || strings.TrimSpace(rec.Inverse) == "" || strings.TrimSpace(rec.Target) == "" {
			continue
		}
		out = append(out, rec)
		if len(out) >= maxRecipeInversesPerStep {
			break
		}
	}
	return out
}

// recordRecipeInverses persists one activity row per inverse a step emitted. The
// metadata is the stable contract ticket 31 consumes; the summary is for humans.
func (e *Engine) recordRecipeInverses(t *Task, rule rules.Rule, rec recipes.Recipe, step recipes.StepRecord) {
	for _, inv := range parseRecipeInverses(step.Output) {
		meta, _ := json.Marshal(map[string]any{
			"decision_source": "rule",
			"rule_id":         rule.ID,
			"recipe_id":       rec.ID,
			"step_index":      step.Index,
			"kind":            "inverse",
			"action":          inv.Action,
			"inverse":         inv.Inverse,
			"target":          inv.Target,
		})
		e.emitActivity(t, db.Activity{
			Worker:   "recipe",
			Kind:     "inverse",
			Summary:  fmt.Sprintf("Inverse recorded for %s: %s", inv.Target, inv.Inverse),
			Metadata: meta,
		})
	}
}

// recordRecipeTripwire turns every positive OPSEC signal from a recipe run into
// a tripwire fact and a halted asset, using the same persistence path as
// record_fact's tripwire_suspect flag. Honeytoken, honeypot, sandbox and
// too-clean markers all feed the one containment flow.
func (e *Engine) recordRecipeTripwire(t *Task, rec recipes.Recipe, res recipes.Result, assets []*db.Asset) {
	signals := recipeOpsecSignals(res)
	if len(signals) == 0 {
		return
	}
	asset := tripwireAsset(assets)
	if asset == nil {
		return
	}
	e.containOpsecSignals(t, asset, rec.ID, signals)
}

// tripwireAsset picks the host-like asset the recipe ran against.
func tripwireAsset(assets []*db.Asset) *db.Asset {
	for _, typ := range []string{"host", "ip", "service"} {
		for _, a := range assets {
			if a != nil && a.ID > 0 && strings.EqualFold(a.Type, typ) {
				return a
			}
		}
	}
	for _, a := range assets {
		if a != nil && a.ID > 0 {
			return a
		}
	}
	return nil
}
