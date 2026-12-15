package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"forge/agent/recipes"
	"forge/db"
	bannerpkg "forge/server/banner"
	"forge/server/phase"
)

const (
	typedVulnSkill    = "nuclei-recipes"
	typedVulnRecipe   = "nuclei-exposure-pack"
	typedVulnMaxPorts = 16
)

// typedVulnCandidate is one recorded service with the banner CVE templates the
// local corpus selected for it. Everything is plain data so the branch stays
// deterministic.
type typedVulnCandidate struct {
	port       int
	target     string
	candidates []string
	assetIDs   []int64
}

// runTypedVuln is the deterministic vuln phase: enumerate banner candidates for
// at most 16 recorded services, run the nuclei exposure recipe once per
// candidate, and persist confirmed matcher hits. No LLM is called.
func (s *Server) runTypedVuln(ctx context.Context, t *Task, kind string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := typedReconTaskID(t)
	if taskID <= 0 {
		return nil, fmt.Errorf("typed vuln: invalid task id")
	}
	if proceed, reason := s.phaseGate(t, kind, phase.PhaseVuln); !proceed {
		s.recordTypedVulnDecision(t, "skipped", 0, 0, reason)
		return []string{phaseSkipEvidence(phase.PhaseVuln, reason)}, nil
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil, fmt.Errorf("typed vuln: read facts: %w", err)
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil, fmt.Errorf("typed vuln: read assets: %w", err)
	}
	candidates := typedVulnCandidates(typedEnumHost(s.ladderGoal(t)), facts, assets)
	if len(candidates) == 0 {
		if err := recordTypedVulnCandidateNode(t, taskID, nil, "no candidates matched the Phase 3 corpus; Phase 4 remains eligible for speculative task-scoped testing"); err != nil {
			return nil, err
		}
		s.recordTypedVulnDecision(t, "completed", 0, 0, "no_candidates")
		return []string{"vuln completed findings=0 candidates=0"}, nil
	}

	set, err := s.engine.recipeSet(typedVulnSkill)
	if err != nil {
		return nil, s.blockTypedVuln(taskID, "nuclei-recipes pack missing")
	}
	rec, ok := typedVulnRecipeFrom(set)
	if !ok {
		return nil, s.blockTypedVuln(taskID, "nuclei-recipes pack missing")
	}

	inv, cleanup := s.engine.recipeInvoker(ctx, t)
	defer cleanup()
	if inv == nil {
		return nil, fmt.Errorf("typed vuln: recipe invoker unavailable")
	}
	anchors := typedReconAnchors(assets)
	host := typedEnumHost(s.ladderGoal(t))
	evidence := make([]string, 0, len(candidates))
	findings, missingRuns := 0, 0
	missingBinary := ""
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, c := range candidates {
		targetsFile, err := s.typedVulnTargetsFile(t, c.port, c.target)
		if err != nil {
			recordErr(err)
			continue
		}
		vars := typedReconVars(t)
		vars["target"] = c.target
		vars["port"] = c.port
		vars["targets_file"] = targetsFile
		vars["candidates"] = strings.Join(c.candidates, " ")
		res, step, errText := typedEnumRunRecipe(ctx, inv, rec, vars)
		status := typedEnumStepStatus(step)
		missing := ""
		if name, ok := recipes.BinaryMissingName(step); ok && !res.Handoff {
			missing, status = name, "skipped"
			if missingBinary == "" {
				missingBinary = name
			}
		}
		if res.Handoff {
			status = "handoff"
			recordErr(s.typedVulnHandoff(t, rec, res, anchors))
		}
		confirmed := 0
		if step.OK {
			ids := c.assetIDs
			if len(ids) == 0 {
				ids = anchors
			}
			if len(ids) == 0 {
				if aid, aerr := s.recordTypedEnumServiceAsset(t, host, typedOpenPort{Port: c.port, Protocol: "tcp"}); aerr == nil && aid > 0 {
					ids = []int64{aid}
					anchors = append(anchors, aid)
				}
			}
			rep, rerr := recordConfirmedNuclei(ctx, t.Store, taskID, host, ids, []byte(step.Output))
			if rerr != nil {
				recordErr(rerr)
				status = "error"
			} else {
				confirmed = rep.Confirmed
			}
		}
		findings += confirmed
		fields := map[string]any{
			"port": c.port, "target": c.target, "candidates": c.candidates, "findings": confirmed,
		}
		if missing != "" {
			fields["binary_missing"] = missing
			fields["reason"] = "binary_missing: " + missing
			missingRuns++
		}
		recordErr(s.recordTypedRecipeStep(t, "vuln", rec.ID, step.Tool, fields, status, step.Output, errText, rec.Noise, anchors))
		if missing != "" {
			evidence = append(evidence, fmt.Sprintf("vuln %s skipped findings=0 reason=binary_missing:%s", c.target, missing))
		} else {
			evidence = append(evidence, fmt.Sprintf("vuln %s %s findings=%d", c.target, status, confirmed))
		}
	}
	decision, decisionReason := "completed", ""
	if missingRuns > 0 && missingRuns == len(candidates) {
		decision, decisionReason = "skipped", "binary_missing: "+missingBinary
	}
	s.recordTypedVulnDecision(t, decision, len(candidates), findings, decisionReason)
	if findings == 0 {
		if err := recordTypedVulnCandidateNode(t, taskID, anchors, "Phase 3 completed without a confirmed signature; Phase 4 remains eligible for speculative task-scoped testing"); err != nil {
			return evidence, err
		}
	}
	if firstErr != nil {
		return evidence, firstErr
	}
	return evidence, nil
}

// recordTypedVulnCandidateNode keeps every completed Phase 3 task represented
// in the formal graph without mislabeling a clean scan as a confirmed finding.
func recordTypedVulnCandidateNode(t *Task, taskID int64, assetIDs []int64, summary string) error {
	if t == nil || t.Store == nil || taskID <= 0 {
		return fmt.Errorf("typed vuln: cannot record task candidate node")
	}
	_, err := t.Store.AddNode(db.KindFact, map[string]any{
		"summary": summary,
		"phase":   "vuln",
		"status":  "candidate",
		"task_id": taskID,
	}, 0, "confirmed", "typed-vuln", assetIDs)
	return err
}

func (s *Server) blockTypedVuln(taskID int64, reason string) error {
	if err := s.blockTypedPhase(taskID, reason); err != nil {
		return err
	}
	return fmt.Errorf("%s", reason)
}

func typedVulnRecipeFrom(set *recipes.Set) (recipes.Recipe, bool) {
	for _, rec := range set.Recipes() {
		if rec.ID == typedVulnRecipe {
			return rec, true
		}
	}
	return recipes.Recipe{}, false
}

// typedVulnCandidates reduces the enumerate facts to bounded open services whose
// banner the local corpus maps to CVE templates or which present an exposed web
// service for the exposure scanner. No candidates means the phase skips before
// any tool runs.
func typedVulnCandidates(host string, facts []*db.Node, assets []*db.Asset) []typedVulnCandidate {
	ports := typedReconOpenPorts(facts, assets)
	var out []typedVulnCandidate
	for _, p := range ports {
		if len(out) >= typedVulnMaxPorts {
			break
		}
		banner := p.Banner
		if banner == "" {
			banner = typedVulnBannerFor(facts, p.Port)
		}
		parsed := bannerpkg.ParseServiceBanner(banner)
		candidates, _, _ := bannerCandidates(parsed, bannerCorpusK)
		if len(candidates) == 0 && !isTypedVulnWebCandidate(p, parsed) {
			continue
		}
		out = append(out, typedVulnCandidate{
			port:       p.Port,
			target:     typedEnumNucleiTarget(host, p.Port),
			candidates: candidates,
			assetIDs:   typedVulnAssetIDs(assets, p.Port),
		})
	}
	return out
}

func isTypedVulnWebCandidate(p typedOpenPort, parsed bannerpkg.ParsedBanner) bool {
	if parsed.Product == "nginx" || parsed.Product == "apache" {
		return true
	}
	switch p.Port {
	case 80, 443, 8000, 8080, 8081, 8443, 8888:
		return true
	}
	svc := strings.ToLower(strings.TrimSpace(p.Service))
	return strings.HasPrefix(svc, "http") || svc == "https" || strings.Contains(svc, "http")
}

func typedVulnBannerFor(facts []*db.Node, port int) string {
	for _, n := range facts {
		if n == nil {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		for _, key := range []string{"output", "detail"} {
			text, ok := payload[key].(string)
			if !ok {
				continue
			}
			if _, banner := typedNmapServiceLine(text, port); banner != "" {
				return banner
			}
			if port == 80 || port == 443 {
				if sv := extractServerHeaderBanner(text); sv != "" {
					return sv
				}
			}
		}
	}
	return ""
}

func typedVulnAssetIDs(assets []*db.Asset, port int) []int64 {
	var ids []int64
	for _, a := range assets {
		if a == nil || a.Port == nil || *a.Port != port || !strings.EqualFold(a.Type, "service") {
			continue
		}
		ids = append(ids, a.ID)
	}
	return ids
}

func (s *Server) typedVulnTargetsFile(t *Task, port int, target string) (string, error) {
	if s == nil || s.m == nil || s.m.dir == "" {
		return "", fmt.Errorf("typed vuln: no data directory for the targets file")
	}
	dir := filepath.Join(s.m.dir, "recipes", t.ID)
	if err := os.MkdirAll(dir, workspaceDirMode); err != nil {
		return "", fmt.Errorf("typed vuln: targets dir: %w", err)
	}
	path := filepath.Join(dir, fmt.Sprintf("vuln-targets-%d.txt", port))
	if err := os.WriteFile(path, []byte(target+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("typed vuln: targets file: %w", err)
	}
	return path, nil
}

func (s *Server) typedVulnHandoff(t *Task, rec recipes.Recipe, res recipes.Result, anchors []int64) error {
	id, created, err := s.enqueueTypedHandoff(t, rec.ID, "vuln", res.HandoffReason, rec.Noise, anchors)
	if err != nil {
		return err
	}
	if created {
		s.recordTypedHandoffDecision(t, rec.ID, "vuln", res.HandoffReason, id)
	}
	return nil
}

// recordTypedRecipeStep writes the per-step activity row and fact for the vuln
// and exploit phases, with the same audit fields the enumerate path records.
func (s *Server) recordTypedRecipeStep(t *Task, phaseName, recipeID, tool string, fields map[string]any, status, output, errText string, noise int, anchors []int64) error {
	if status == "error" || strings.Contains(strings.ToLower(output), "429") {
		s.noteProviderRateLimit(recipeID, output, errText)
	}
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       recipeID,
		"phase":           phaseName,
		"tool":            tool,
		"status":          status,
		"noise":           clampLadderNoise(noise),
		"llm_calls":       0,
	}
	for k, v := range fields {
		meta[k] = v
	}
	if errText != "" {
		meta["error"] = boundRecipeText(redactRecipeOutput(errText), 300)
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: "tool", Tool: tool, IsError: status == "error",
		Summary:  fmt.Sprintf("%s recipe %s: %s %s", phaseName, recipeID, tool, status),
		Detail:   boundRecipeText(redactRecipeOutput(output), recipeStepOutputCap),
		Metadata: raw,
	})

	payload := map[string]any{
		"summary":         fmt.Sprintf("%s %s: %s", phaseName, recipeID, status),
		"kind":            phaseName,
		"phase":           phaseName,
		"provenance":      "recipe",
		"decision_source": "recipe",
		"recipe_id":       recipeID,
		"tool":            tool,
		"status":          status,
		"confidence":      "observed",
		"llm_calls":       0,
	}
	for k, v := range fields {
		payload[k] = v
	}
	if output != "" {
		payload["output"] = boundRecipeText(redactRecipeOutput(output), 2000)
	}
	if _, err := t.Store.AddNode(db.KindFact, payload, 4, "confirmed", "recipe", anchors); err != nil {
		return fmt.Errorf("typed %s: record %s fact: %w", phaseName, recipeID, err)
	}
	return nil
}

func (s *Server) recordTypedVulnDecision(t *Task, status string, candidates, findings int, reason string) {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       "typed-vuln",
		"phase":           "vuln",
		"recipe_status":   status,
		"candidates":      candidates,
		"findings":        findings,
		"llm_calls":       0,
	}
	if reason != "" {
		meta["reason"] = reason
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "planner", Kind: "decision",
		Summary: fmt.Sprintf("Deterministic vuln (%s): %d candidate(s), %d confirmed finding(s), llm_calls=0",
			status, candidates, findings),
		Metadata: raw,
	})
}
