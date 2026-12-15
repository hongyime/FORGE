package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"forge/agent/recipes"
	"forge/db"
	"forge/server/evidence"
	"forge/server/phase"
	"forge/server/ptr"
)

// typedReconSkill is the deterministic pack the typed ladder loads for recon.
const typedReconSkill = "recon-recipes"

// typedReconRunner executes the recon and enumerate phases of a typed
// ip/domain goal. It uses the same recipe runner, guard, behavior pacing and
// HTTP realism as the rule layer; it never calls an LLM.
type typedReconRunner struct {
	s    *Server
	t    *Task
	kind string
}

func (r typedReconRunner) RunPhase(ctx context.Context, _ int64, p phase.Phase) ([]string, error) {
	switch p {
	case phase.PhaseRecon:
		return r.s.runTypedRecon(ctx, r.t, r.kind)
	case phase.PhaseEnumerate:
		return r.s.runTypedEnumerate(ctx, r.t, r.kind)
	default:
		return nil, fmt.Errorf("typed recon: unsupported phase %s", p)
	}
}

// typedReconOutcome is the normalized per-step result recorded as an activity
// row and a fact: ok, skipped (keyed connector without a key) or error.
type typedReconOutcome struct {
	status string
	values []string
	dns    map[string][]string
	ports  []typedOpenPort
}

func (s *Server) runTypedRecon(ctx context.Context, t *Task, kind string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rec, err := s.typedReconRecipe(kind)
	if err != nil {
		return nil, err
	}
	taskID := typedReconTaskID(t)
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil, fmt.Errorf("typed recon: read assets: %w", err)
	}
	inv, cleanup := s.engine.recipeInvoker(ctx, t)
	defer cleanup()

	res, runErr := recipes.RunWithTransportHook(ctx, inv, recipeTargetTransport{inv: inv}, rec, typedReconVarsFor(t, s.ladderGoal(t)),
		func(index int, step recipes.Step, _ map[string]any) {
			s.recordTypedReconStepStart(t, rec, index, step.Tool)
		})
	anchors := typedReconAnchors(assets)
	evidence := make([]string, 0, len(res.Steps))
	views := make([]reconStepView, 0, len(res.Steps))
	var firstErr error
	for _, step := range res.Steps {
		out := classifyTypedReconStep(step)
		s.recordTypedReconStep(t, rec, step, out)
		if err := s.recordTypedReconAssets(t, rec, step, out); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := s.recordTypedReconFact(t, rec, step, out, anchors); err != nil && firstErr == nil {
			firstErr = err
		}
		views = append(views, reconStepView{Tool: step.Tool, Output: step.Output, DNS: out.dns, Values: out.values})
		evidence = append(evidence, fmt.Sprintf("recon %s step %d/%d %s %s",
			rec.ID, step.Index+1, len(rec.Steps), step.Tool, out.status))
	}
	status := "completed"
	if runErr != nil {
		status = "aborted"
	}
	var intentID int64
	if res.Handoff {
		status = "handoff"
		id, _, herr := s.enqueueTypedHandoff(t, rec.ID, "recon", res.HandoffReason, rec.Noise, anchors)
		if herr != nil {
			status = "aborted"
			if firstErr == nil {
				firstErr = herr
			}
		} else {
			intentID = id
		}
	}
	s.recordTypedReconDecision(t, rec, res, runErr, status, intentID)
	if err := s.recordReconContract(t, kind, views); err != nil && firstErr == nil {
		firstErr = err
	}
	if firstErr != nil {
		return evidence, firstErr
	}
	return evidence, runErr
}

func (s *Server) typedReconRecipe(kind string) (recipes.Recipe, error) {
	set, err := s.engine.recipeSet(typedReconSkill)
	if err != nil {
		return recipes.Recipe{}, fmt.Errorf("typed recon: load %s: %w", typedReconSkill, err)
	}
	id := kind + "-recon"
	for _, rec := range set.Recipes() {
		if rec.ID == id {
			return rec, nil
		}
	}
	return recipes.Recipe{}, fmt.Errorf("typed recon: recipe %s not found in %s", id, typedReconSkill)
}

func typedReconTaskID(t *Task) int64 {
	if t == nil {
		return 0
	}
	id, _ := strconv.ParseInt(t.ID, 10, 64)
	return id
}

// typedReconVars seeds every host placeholder from the literal goal. The recipe
// only substitutes the placeholders it actually declares, so setting all three
// is harmless and keeps the runner independent of which asset rows exist yet.
func typedReconVars(t *Task) map[string]any {
	goal := ""
	if t != nil {
		goal = t.Goal
	}
	return typedReconVarsFor(t, goal)
}

func typedReconVarsFor(t *Task, target string) map[string]any {
	goal := strings.TrimSpace(target)
	if goal == "" && t != nil {
		goal = strings.TrimSpace(t.Goal)
	}
	id := ""
	if t != nil {
		id = t.ID
	}
	return map[string]any{
		"goal": goal, "objective": goal, "task_id": id,
		"host": goal, "domain": goal, "ip": goal,
	}
}

func typedReconAnchors(assets []*db.Asset) []int64 {
	var ids []int64
	for _, a := range assets {
		if a == nil || a.ID <= 0 {
			continue
		}
		ids = append(ids, a.ID)
		if len(ids) >= 50 {
			break
		}
	}
	return ids
}

// classifyTypedReconStep reduces one step record to the audited status. Keyed
// connectors that report not_configured are a skip, not a failed ladder step.
func classifyTypedReconStep(step recipes.StepRecord) typedReconOutcome {
	out := typedReconOutcome{status: "ok"}
	if !step.OK {
		out.status = "error"
		return out
	}
	if strings.HasPrefix(strings.ToLower(step.Tool), connectorToolPrefix) {
		var payload connectorToolResult
		if err := json.Unmarshal([]byte(step.Output), &payload); err == nil {
			out.values = payload.Values
			if payload.Status == "not_configured" {
				out.status = "skipped"
			}
			return out
		}
	}
	if strings.EqualFold(step.Tool, "bash") {
		out.dns = parseDNSEnumOutput(step.Output)
		out.ports = typedParseNmapOpenPorts(step.Output)
	}
	return out
}

// parseDNSEnumOutput reads the labelled "== TYPE" sections the domain recipe
// prints, so every record type is recorded separately.
func parseDNSEnumOutput(output string) map[string][]string {
	records := map[string][]string{}
	current := ""
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "==") {
			current = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "==")))
			continue
		}
		if current == "" || line == "" {
			continue
		}
		records[current] = append(records[current], line)
	}
	return records
}

// recordTypedReconStepStart marks a recon step as running before the recipe
// runner calls it, so the UI shows progress while a long scan runs.
func (s *Server) recordTypedReconStepStart(t *Task, rec recipes.Recipe, index int, tool string) {
	meta := map[string]any{
		"decision_source": "recipe",
		"phase":           "recon",
		"recipe_id":       rec.ID,
		"step_index":      index,
		"step_count":      len(rec.Steps),
		"tool":            tool,
		"status":          "started",
		"noise":           clampLadderNoise(rec.Noise),
		"llm_calls":       0,
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: "tool", Tool: tool,
		Summary:  fmt.Sprintf("Recon recipe %s step %d/%d: %s started", rec.ID, index+1, len(rec.Steps), tool),
		Metadata: raw,
	})
}

// recordTypedReconStep writes the per-step activity row with the same audit
// fields the rule recipes use, but under decision_source=recipe.
func (s *Server) recordTypedReconStep(t *Task, rec recipes.Recipe, step recipes.StepRecord, out typedReconOutcome) {
	meta := map[string]any{
		"decision_source": "recipe",
		"phase":           "recon",
		"recipe_id":       rec.ID,
		"step_index":      step.Index,
		"step_count":      len(rec.Steps),
		"tool":            step.Tool,
		"status":          out.status,
		"noise":           clampLadderNoise(rec.Noise),
		"ok":              step.OK,
		"duration_ms":     step.DurationMS,
		"llm_calls":       0,
	}
	if step.Error != "" {
		meta["error"] = boundRecipeText(redactRecipeOutput(step.Error), 300)
	}
	raw, _ := json.Marshal(meta)
	summary := fmt.Sprintf("Recon recipe %s step %d/%d: %s %s", rec.ID, step.Index+1, len(rec.Steps), step.Tool, out.status)
	s.engine.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: "tool", Tool: step.Tool, IsError: !step.OK,
		Summary: summary, Detail: boundRecipeText(redactRecipeOutput(step.Output), recipeStepOutputCap), Metadata: raw,
	})
}

// recordTypedReconFact persists one fact per step so the activity stream and the
// exploration graph both show what recon actually returned.
func (s *Server) recordTypedReconFact(t *Task, rec recipes.Recipe, step recipes.StepRecord, out typedReconOutcome, anchors []int64) error {
	payload := map[string]any{
		"summary":         fmt.Sprintf("recon %s step %d (%s): %s", rec.ID, step.Index+1, step.Tool, out.status),
		"kind":            "recon",
		"provenance":      "recipe",
		"decision_source": "recipe",
		"recipe_id":       rec.ID,
		"tool":            step.Tool,
		"status":          out.status,
		"confidence":      "observed",
	}
	if len(out.values) > 0 {
		payload["values"] = out.values
	}
	if len(out.dns) > 0 {
		payload["dns"] = out.dns
	}
	if len(out.ports) > 0 {
		payload["open_ports"] = out.ports
	}
	if step.Output != "" {
		payload["output"] = boundRecipeText(redactRecipeOutput(step.Output), 2000)
	}
	if _, err := t.Store.AddNode(db.KindFact, payload, 4, "confirmed", "recipe", anchors); err != nil {
		return fmt.Errorf("typed recon: record %s step %d fact: %w", rec.ID, step.Index+1, err)
	}
	if s.m != nil && t != nil {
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
			TokenCost:    s.m.TaskTokenCost(context.Background(), t.ID, t.Store),
			FindingCount: s.m.TaskFindingCount(context.Background(), t.ID, t.Store),
		}
		if err := s.m.RecordExecutionManifest(context.Background(), &em); err != nil {
			return fmt.Errorf("typed recon: record execution manifest: %w", err)
		}
	}
	if strings.EqualFold(step.Tool, "bash") && s.m != nil {
		if err := s.m.campaignRecordRecon(context.Background(), s.ladderGoal(t), campaignReconFacts{
			OpenPorts: len(out.ports), Resolves: len(out.dns) > 0,
		}); err != nil {
			return fmt.Errorf("typed recon: rank campaign work: %w", err)
		}
	}
	return nil
}

// recordTypedReconAssets writes the deterministic asset-graph side of recon.
// ptr_correlate already upserts its confirmed pairs; here DNS records become
// subdomains and the URL-bearing connectors become endpoint assets.
func (s *Server) recordTypedReconAssets(t *Task, rec recipes.Recipe, step recipes.StepRecord, out typedReconOutcome) error {
	if out.status == "error" {
		return nil
	}
	as := s.engine.assets()
	if as == nil {
		return nil
	}
	taskID := typedReconTaskID(t)
	var firstErr error
	record := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	switch strings.ToLower(step.Tool) {
	case "ptr_correlate":
		var correl ptr.Correlation
		if err := json.Unmarshal([]byte(step.Output), &correl); err != nil {
			return nil
		}
		for _, pair := range correl.Pairs {
			if !pair.Confirmed {
				continue
			}
			for _, ip := range pair.IPs {
				recordType := "AAAA"
				if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
					recordType = "A"
				}
				id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{
					Domain: pair.Domain, RecordType: recordType, RecordValue: []string{ip}, TaskID: taskID,
				})
				record(err)
				if err == nil && id > 0 {
					s.recordTypedReconAnchor(t, id)
				}
			}
		}
	case "bash":
		host := db.DomainKey(s.ladderGoal(t))
		if host == "" {
			return nil
		}
		for recordType, values := range out.dns {
			if len(values) == 0 {
				continue
			}
			id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{
				Domain: host, RecordType: recordType, RecordValue: values, TaskID: taskID,
			})
			record(err)
			if err == nil && id > 0 {
				s.recordTypedReconAnchor(t, id)
			}
		}
		if len(out.ports) > 0 {
			ip := typedParseNmapReportIP(step.Output)
			if ip == "" && net.ParseIP(host) != nil {
				ip = host
			}
			if ip == "" {
				if assets, aerr := s.engine.taskAssets(taskID); aerr == nil {
					for _, a := range assets {
						if a != nil && strings.EqualFold(strings.TrimSpace(a.Type), "ip") && a.IP != "" {
							ip = a.IP
							break
						}
					}
				}
			}
			if ip != "" {
				portServices := make([]db.PortService, 0, len(out.ports))
				for _, p := range out.ports {
					name := strings.ToLower(strings.TrimSpace(p.Service))
					if name == "" {
						name = "unknown"
					}
					portServices = append(portServices, db.PortService{
						Port:    p.Port,
						Service: name,
					})
				}
				id, err := as.UpsertIP(db.UpsertIPReq{
					IP:           ip,
					BoundDomains: []string{host},
					OpenPorts:    portServices,
					TaskID:       taskID,
				})
				record(err)
				if err == nil && id > 0 {
					s.recordTypedReconAnchor(t, id)
				}
			}
			for _, p := range out.ports {
				name := strings.ToLower(strings.TrimSpace(p.Service))
				if name == "" {
					name = "unknown"
				}
				req := db.UpsertOtherServiceReq{
					Domain:      host,
					IP:          ip,
					Port:        p.Port,
					ServiceName: name,
					TaskID:      taskID,
				}
				id, err := as.UpsertOtherService(req)
				record(err)
				if err == nil && id > 0 {
					s.recordTypedReconAnchor(t, id)
				}
			}
		}
	case connectorToolPrefix + "crtsh":
		var discovered []string
		for _, raw := range out.values {
			host, ok := typedReconHost(raw)
			if !ok {
				continue
			}
			id, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host, TaskID: taskID})
			record(err)
			if err == nil && id > 0 {
				s.recordTypedReconAnchor(t, id)
			}
			discovered = append(discovered, host)
		}
		if len(discovered) > 0 {
			s.enqueueDiscoveredTargets(discovered, "subdomain")
		}
	case connectorToolPrefix + "wayback", connectorToolPrefix + "urlscan":
		var discovered []string
		for _, raw := range out.values {
			if !isHTTPURL(raw) {
				continue
			}
			id, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: raw, Method: "GET", TaskID: taskID})
			record(err)
			if err == nil && id > 0 {
				s.recordTypedReconAnchor(t, id)
			}
			if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
				discovered = append(discovered, u.Hostname())
			}
		}
		if len(discovered) > 0 {
			s.enqueueDiscoveredTargets(discovered, "subdomain")
		}
	}
	if firstErr != nil {
		return fmt.Errorf("typed recon: record %s step %d assets: %w", rec.ID, step.Index+1, firstErr)
	}
	return nil
}

// recordTypedReconAnchor links a newly discovered asset to the task's root fact
// so the asset graph stays traceable to the run that found it.
func (s *Server) recordTypedReconAnchor(t *Task, assetID int64) {
	if t == nil || t.Store == nil || assetID <= 0 {
		return
	}
	if begin, _ := t.Store.OriginFactID(); begin > 0 {
		_ = t.Store.Anchor(begin, assetID)
	}
}

func typedReconHost(raw string) (string, bool) {
	host := db.DomainKey(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
	if host == "" || net.ParseIP(host) != nil || !validPayloadHost(host) {
		return "", false
	}
	return host, true
}

// typedParseNmapReportIP extracts the target IP address from standard nmap
// output lines such as "Nmap scan report for example.com (93.184.215.14)" or
// "Nmap scan report for 127.0.0.1".
func typedParseNmapReportIP(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Nmap scan report for ") {
			continue
		}
		target := strings.TrimPrefix(line, "Nmap scan report for ")
		if idx := strings.Index(target, "("); idx >= 0 {
			if end := strings.Index(target[idx:], ")"); end >= 0 {
				candidate := strings.TrimSpace(target[idx+1 : idx+end])
				if net.ParseIP(candidate) != nil {
					return candidate
				}
			}
		}
		candidate := strings.TrimSpace(target)
		if net.ParseIP(candidate) != nil {
			return candidate
		}
	}
	return ""
}

func isHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

// recordTypedReconDecision writes the recipe-level provenance row.
func (s *Server) recordTypedReconDecision(t *Task, rec recipes.Recipe, res recipes.Result, runErr error, status string, intentID int64) {
	skipped := 0
	for _, step := range res.Steps {
		if classifyTypedReconStep(step).status == "skipped" {
			skipped++
		}
	}
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       rec.ID,
		"recipe_status":   status,
		"step_count":      len(res.Steps),
		"skipped_steps":   skipped,
		"llm_calls":       0,
	}
	if res.Handoff {
		meta["handoff"] = true
		meta["handoff_step_index"] = res.StepIndex
		meta["handoff_reason"] = res.HandoffReason
	}
	if runErr != nil {
		meta["error"] = boundRecipeText(runErr.Error(), 500)
	}
	raw, _ := json.Marshal(meta)
	act := db.Activity{
		Worker: "planner", Kind: "decision",
		Summary:  fmt.Sprintf("Deterministic recipe %s (typed recon): %s in %d step(s), llm_calls=0", rec.ID, status, len(res.Steps)),
		Metadata: raw,
	}
	if intentID > 0 {
		act.NodeID = &intentID
	}
	s.engine.emitActivity(t, act)
}
