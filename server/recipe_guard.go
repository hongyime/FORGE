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

// recordRecipeTripwire turns a positive sandbox/decoy signal from a recipe run
// into a tripwire fact and a halted asset, using the same persistence path as
// record_fact's tripwire_suspect flag.
func (e *Engine) recordRecipeTripwire(t *Task, rec recipes.Recipe, res recipes.Result, assets []*db.Asset) {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil || t.Store == nil {
		return
	}
	signal := ""
	for _, step := range res.Steps {
		if strings.Contains(step.Output, "sandbox_detected=yes") {
			signal = "sandbox_detected=yes"
			break
		}
	}
	if signal == "" {
		return
	}
	asset := tripwireAsset(assets)
	if asset == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	reason := fmt.Sprintf("Sandbox/decoy signal during %s: %s", rec.ID, signal)
	nodeID, err := t.Store.AddNode(db.KindFact, map[string]any{
		"summary":          reason,
		"kind":             "observation",
		"tripwire_suspect": true,
		"recipe_id":        rec.ID,
	}, 5, "confirmed", "recipe", []int64{asset.ID})
	if err != nil {
		log.Printf("[recipe] task %s: record tripwire fact: %v", t.ID, err)
	}
	result, err := e.m.pg.RecordTripwireSuspect(db.TripwireSuspectRequest{
		TaskID: taskID, AssetID: asset.ID, NodeID: nodeID, Reason: reason,
		Config: db.TripwireConfig{SuspectThreshold: config.TripwireSuspectThreshold()},
	})
	if err != nil {
		log.Printf("[recipe] task %s: tripwire asset %d: %v", t.ID, asset.ID, err)
		return
	}
	meta, _ := json.Marshal(map[string]any{
		"decision_source": "rule",
		"recipe_id":       rec.ID,
		"kind":            "tripwire",
		"asset_id":        asset.ID,
		"asset_state":     result.State,
		"hits":            result.Hits,
		"changed":         result.Changed,
		"finding_id":      result.FindingID,
		"signal":          signal,
	})
	e.emitActivity(t, db.Activity{
		Worker:   "recipe",
		Kind:     "tripwire",
		Summary:  fmt.Sprintf("Sandbox signal in %s: asset %d now %s", rec.ID, asset.ID, result.State),
		Metadata: meta,
	})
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
