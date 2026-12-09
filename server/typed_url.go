package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"forge/agent/recipes"
	"forge/db"
	"forge/server/phase"
)

const (
	typedURLFFUFRecipe      = "ffuf-content-discovery"
	typedURLWellKnownRecipe = "http-wellknown-harvest"
	// typedURLMaxDiscoveredEndpoints bounds the endpoint assets one enumerate
	// output can add, matching the enumerate path's fixed ceilings.
	typedURLMaxDiscoveredEndpoints = 200
)

// typedURLTarget is the literal url goal split into the parts the web recipes
// declare. Kept plain so the dispatch stays deterministic.
type typedURLTarget struct {
	URL  string
	Host string
	Port int
}

func typedURLTargetFor(goal string) (typedURLTarget, bool) {
	raw := strings.TrimSpace(goal)
	if !strings.Contains(raw, "://") && strings.Contains(raw, "/") {
		host, _, _ := strings.Cut(raw, "/")
		if hostPort, _, err := net.SplitHostPort(host); err == nil {
			host = hostPort
		}
		if net.ParseIP(host) != nil || isBareDomain(host) {
			raw = "https://" + raw
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return typedURLTarget{}, false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return typedURLTarget{}, false
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if rawPort := u.Port(); rawPort != "" {
		if parsed, perr := strconv.Atoi(rawPort); perr == nil {
			port = parsed
		}
	}
	return typedURLTarget{URL: raw, Host: u.Hostname(), Port: port}, true
}

func typedURLVars(t *Task, target typedURLTarget) map[string]any {
	vars := typedReconVars(t)
	vars["url"] = target.URL
	vars["host"] = target.Host
	vars["port"] = target.Port
	if domain := db.DomainKey(target.Host); domain != "" {
		vars["domain"] = domain
	}
	return vars
}

func typedURLRecipeByID(set *recipes.Set, id string) (recipes.Recipe, bool) {
	if set == nil {
		return recipes.Recipe{}, false
	}
	for _, rec := range set.Recipes() {
		if rec.ID == id {
			return rec, true
		}
	}
	return recipes.Recipe{}, false
}

// runTypedURLRecon runs the bounded web fingerprint for a url goal. A missing
// web-discovery pack blocks the phase instead of falling back to the stub.
func (s *Server) runTypedURLRecon(ctx context.Context, t *Task) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := typedReconTaskID(t)
	target, ok := typedURLTargetFor(s.ladderGoal(t))
	if !ok {
		return nil, s.blockTypedURL(taskID, "url goal is not a valid http(s) URL")
	}
	set, err := s.engine.recipeSet(typedEnumWebSkill)
	if err != nil {
		return nil, s.blockTypedURL(taskID, "web-discovery-recipes pack missing")
	}
	rec, ok := typedURLRecipeByID(set, typedEnumFingerprintRecipe)
	if !ok {
		return nil, s.blockTypedURL(taskID, "web-discovery-recipes pack missing")
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil, fmt.Errorf("typed url recon: read assets: %w", err)
	}
	inv, cleanup := s.engine.recipeInvoker(ctx, t)
	defer cleanup()
	if inv == nil {
		return nil, fmt.Errorf("typed url recon: recipe invoker unavailable")
	}
	anchors := typedReconAnchors(assets)
	res, runErr := recipes.RunWithTransport(ctx, inv, recipeTargetTransport{inv: inv}, rec, typedURLVars(t, target))
	if res.Handoff {
		if err := s.typedURLHandoff(t, "recon", rec, res, anchors); err != nil && runErr == nil {
			runErr = err
		}
	}
	status, recordErr := s.recordTypedURLRecipe(t, "recon", typedEnumWebSkill, rec, res, runErr, anchors)
	if runErr == nil {
		if id, aerr := s.recordTypedEnumEndpointAsset(t, target.URL); aerr != nil && recordErr == nil {
			recordErr = aerr
		} else if id > 0 {
			s.recordTypedReconAnchor(t, id)
		}
	}
	s.recordTypedURLDecision(t, "recon", rec.ID, status, len(res.Steps), runErr)
	evidence := []string{fmt.Sprintf("recon web fingerprint %s %s", target.URL, status)}
	if recordErr != nil {
		return evidence, recordErr
	}
	return evidence, runErr
}

// runTypedURLEnumerate runs the bounded content-discovery and well-known
// harvest recipes, recording every discovered endpoint asset. Pack absence
// blocks; an individual missing recipe is only evidence.
func (s *Server) runTypedURLEnumerate(ctx context.Context, t *Task) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := typedReconTaskID(t)
	target, ok := typedURLTargetFor(s.ladderGoal(t))
	if !ok {
		return nil, s.blockTypedURL(taskID, "url goal is not a valid http(s) URL")
	}
	set, err := s.engine.recipeSet(typedEnumWebSkill)
	if err != nil {
		return nil, s.blockTypedURL(taskID, "web-discovery-recipes pack missing")
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil, fmt.Errorf("typed url enumerate: read assets: %w", err)
	}
	inv, cleanup := s.engine.recipeInvoker(ctx, t)
	defer cleanup()
	if inv == nil {
		return nil, fmt.Errorf("typed url enumerate: recipe invoker unavailable")
	}
	anchors := typedReconAnchors(assets)
	vars := typedURLVars(t, target)
	evidence := []string{}
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, recipeID := range []string{typedURLFFUFRecipe, typedURLWellKnownRecipe} {
		rec, ok := typedURLRecipeByID(set, recipeID)
		if !ok {
			evidence = append(evidence, fmt.Sprintf("enumerate %s missing from %s", recipeID, typedEnumWebSkill))
			continue
		}
		res, runErr := recipes.RunWithTransport(ctx, inv, recipeTargetTransport{inv: inv}, rec, vars)
		if res.Handoff {
			recordErr(s.typedURLHandoff(t, "enumerate", rec, res, anchors))
		}
		status, recordStepErr := s.recordTypedURLRecipe(t, "enumerate", typedEnumWebSkill, rec, res, runErr, anchors)
		recordErr(recordStepErr)
		for _, step := range res.Steps {
			if !step.OK {
				continue
			}
			for _, discovered := range typedURLDiscoveredEndpoints(step.Output) {
				id, aerr := s.recordTypedEnumEndpointAsset(t, discovered)
				recordErr(aerr)
				if id > 0 {
					s.recordTypedReconAnchor(t, id)
				}
			}
		}
		s.recordTypedURLDecision(t, "enumerate", rec.ID, status, len(res.Steps), runErr)
		evidence = append(evidence, fmt.Sprintf("enumerate %s %s steps=%d", rec.ID, status, len(res.Steps)))
	}
	if rec, ok := typedURLRecipeByID(set, typedLoginDiscoverRecipe); ok {
		res, runErr := recipes.RunWithTransport(ctx, inv, recipeTargetTransport{inv: inv}, rec, vars)
		status, recordStepErr := s.recordTypedURLRecipe(t, "enumerate", typedEnumWebSkill, rec, res, runErr, anchors)
		recordErr(recordStepErr)
		s.recordTypedURLDecision(t, "enumerate", rec.ID, status, len(res.Steps), runErr)
		evidence = append(evidence, fmt.Sprintf("enumerate %s %s steps=%d", rec.ID, status, len(res.Steps)))
	}
	if firstErr != nil {
		return evidence, firstErr
	}
	return evidence, nil
}

// runTypedURLVuln runs the nuclei exposure recipe once against the literal url.
// A missing pack blocks; an unusable goal skips before any tool call.
func (s *Server) runTypedURLVuln(ctx context.Context, t *Task) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := typedReconTaskID(t)
	if proceed, reason := s.phaseGate(t, "url", phase.PhaseVuln); !proceed {
		s.recordTypedURLDecision(t, "vuln", "typed-url-vuln", "skipped", 0, nil)
		return []string{phaseSkipEvidence(phase.PhaseVuln, reason)}, nil
	}
	target, ok := typedURLTargetFor(s.ladderGoal(t))
	if !ok {
		s.recordTypedURLDecision(t, "vuln", "typed-url-vuln", "skipped", 0, nil)
		return []string{phaseSkipEvidence(phase.PhaseVuln, GateReasonNoWebTarget)}, nil
	}
	set, err := s.engine.recipeSet(typedVulnSkill)
	if err != nil {
		return nil, s.blockTypedURL(taskID, "nuclei-recipes pack missing")
	}
	rec, ok := typedVulnRecipeFrom(set)
	if !ok {
		return nil, s.blockTypedURL(taskID, "nuclei-recipes pack missing")
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil, fmt.Errorf("typed url vuln: read assets: %w", err)
	}
	targetsFile, err := s.typedVulnTargetsFile(t, target.Port, target.URL)
	if err != nil {
		return nil, err
	}
	inv, cleanup := s.engine.recipeInvoker(ctx, t)
	defer cleanup()
	if inv == nil {
		return nil, fmt.Errorf("typed url vuln: recipe invoker unavailable")
	}
	anchors := typedReconAnchors(assets)
	vars := typedURLVars(t, target)
	vars["target"] = target.URL
	vars["targets_file"] = targetsFile
	res, step, errText := typedEnumRunRecipe(ctx, inv, rec, vars)
	status := typedEnumStepStatus(step)
	if res.Handoff {
		status = "handoff"
		if err := s.typedURLHandoff(t, "vuln", rec, res, anchors); err != nil {
			return nil, err
		}
	}
	confirmed := 0
	if step.OK {
		assetIDs := typedURLEndpointAssetIDs(assets, target.URL)
		if len(assetIDs) == 0 {
			assetIDs = anchors
		}
		if len(assetIDs) == 0 {
			if aid, aerr := s.recordTypedEnumEndpointAsset(t, target.URL); aerr == nil && aid > 0 {
				assetIDs = []int64{aid}
				anchors = append(anchors, aid)
			}
		}
		rep, rerr := recordConfirmedNuclei(ctx, t.Store, taskID, target.Host, assetIDs, []byte(step.Output))
		if rerr != nil {
			return nil, rerr
		}
		confirmed = rep.Confirmed
	}
	fields := map[string]any{"url": target.URL, "target": target.URL, "findings": confirmed}
	if err := s.recordTypedRecipeStep(t, "vuln", rec.ID, step.Tool, fields, status, step.Output, errText, rec.Noise, anchors); err != nil {
		return nil, err
	}
	if confirmed == 0 {
		if err := recordTypedVulnCandidateNode(t, taskID, anchors, "Phase 3 completed without a confirmed URL signature; Phase 4 remains eligible for speculative task-scoped testing"); err != nil {
			return nil, err
		}
	}
	s.recordTypedURLDecision(t, "vuln", rec.ID, status, 1, nil)
	evidence := []string{fmt.Sprintf("vuln %s %s findings=%d", target.URL, status, confirmed)}
	return evidence, nil
}

func (s *Server) blockTypedURL(taskID int64, reason string) error {
	if err := s.blockTypedPhase(taskID, reason); err != nil {
		return err
	}
	return fmt.Errorf("%s", reason)
}

// recordTypedURLRecipe writes every executed step under the URL phase name and
// returns the recipe-level status.
func (s *Server) recordTypedURLRecipe(t *Task, phaseName, skill string, rec recipes.Recipe, res recipes.Result, runErr error, anchors []int64) (string, error) {
	status := "completed"
	if res.Handoff {
		status = "handoff"
	}
	if runErr != nil {
		status = "error"
	}
	var firstErr error
	for _, step := range res.Steps {
		fields := map[string]any{"pack": skill}
		if err := s.recordTypedRecipeStep(t, phaseName, rec.ID, step.Tool, fields, typedEnumStepStatus(step), step.Output, step.Error, rec.Noise, anchors); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return status, firstErr
}

func (s *Server) typedURLHandoff(t *Task, phaseName string, rec recipes.Recipe, res recipes.Result, anchors []int64) error {
	id, created, err := s.enqueueTypedHandoff(t, rec.ID, phaseName, res.HandoffReason, rec.Noise, anchors)
	if err != nil {
		return err
	}
	if created {
		s.recordTypedHandoffDecision(t, rec.ID, phaseName, res.HandoffReason, id)
	}
	return nil
}

func (s *Server) recordTypedURLDecision(t *Task, phaseName, recipeID, status string, steps int, runErr error) {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       recipeID,
		"recipe_status":   status,
		"phase":           phaseName,
		"steps":           steps,
		"llm_calls":       0,
	}
	if runErr != nil {
		meta["error"] = boundRecipeText(runErr.Error(), 500)
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "planner", Kind: "decision",
		Summary:  fmt.Sprintf("Deterministic url %s (%s): %s in %d step(s), llm_calls=0", phaseName, recipeID, status, steps),
		Metadata: raw,
	})
}

// typedURLDiscoveredEndpoints extracts the absolute http(s) URLs a discovery
// recipe printed, bounded so one noisy tool cannot create thousands of assets.
func typedURLDiscoveredEndpoints(output string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		for _, field := range strings.Fields(line) {
			candidate := strings.Trim(field, "\"'`,;)[]")
			if !isHTTPURL(candidate) || seen[candidate] {
				continue
			}
			seen[candidate] = true
			out = append(out, candidate)
			if len(out) >= typedURLMaxDiscoveredEndpoints {
				return out
			}
		}
	}
	return out
}

func typedURLEndpointAssetIDs(assets []*db.Asset, rawURL string) []int64 {
	var ids []int64
	for _, a := range assets {
		if a == nil || !strings.EqualFold(a.Type, "endpoint") {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(a.URL), strings.TrimSpace(rawURL)) {
			ids = append(ids, a.ID)
		}
	}
	return ids
}
