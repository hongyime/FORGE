package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"forge/agent/recipes"
	"forge/config"
	"forge/db"
	"forge/server/phase"
)

const (
	typedPostCleanupSkill = "cleanup-recipes"
	// typedPostMaxRecipesPerPack bounds one pack so a broad precondition set can
	// never turn the deterministic post phase into an unbounded tool storm.
	typedPostMaxRecipesPerPack = 8
	// typedCleanupTimeout bounds the asynchronous terminal cleanup pass.
	typedCleanupTimeout = 90 * time.Second
)

// typedPostPacks is the deterministic post-exploitation order. Cleanup is not
// part of the ladder step: it runs only from the terminal path through
// runTypedPostCleanup.
var typedPostPacks = []string{
	"persistence-recipes",
	"privesc-recipes",
	"lateral-recipes-ad",
	"credential-recipes",
	"exfil-recipes",
	"chain-recipes",
}

// typedPostDestructiveGate is the seam tests pin without touching the on-disk
// config. Production reads allow_destructive_data_ops.
var typedPostDestructiveGate = config.AllowDestructiveDataOps

// runTypedPost is the deterministic post phase. It proceeds only on a real
// foothold (exploit evidence or a fact/finding carrying produces: foothold) and
// otherwise records the skip. With a foothold it runs the post packs whose
// recipe preconditions are satisfied, with llm_calls=0 throughout.
func (s *Server) runTypedPost(ctx context.Context, t *Task, kind string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := typedReconTaskID(t)
	if taskID <= 0 {
		return nil, fmt.Errorf("typed post: invalid task id")
	}
	if proceed, reason := s.phaseGate(t, kind, phase.PhasePost); !proceed {
		s.recordTypedPostDecision(t, "skipped", 0, 0, reason)
		_ = s.markTacticalSkipped(t, taskID, reason)
		return []string{phaseSkipEvidence(phase.PhasePost, reason)}, nil
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil, fmt.Errorf("typed post: read facts: %w", err)
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil, fmt.Errorf("typed post: read assets: %w", err)
	}
	sat := s.typedPostStateSet(taskID, facts, true)
	if osName := typedHostOS(facts); osName != "" {
		sat["os-"+osName] = true
	}
	return s.runTacticalPost(ctx, t, kind, taskID, facts, assets, sat)
}

// runTypedPostCleanup runs the cleanup pack. It is exposed for the terminal path
// only: the ladder tail or the objective-met stop path calls it, never the post
// phase itself.
func (s *Server) runTypedPostCleanup(ctx context.Context, t *Task, kind string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := typedReconTaskID(t)
	if taskID <= 0 {
		return nil, fmt.Errorf("typed post cleanup: invalid task id")
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil, fmt.Errorf("typed post cleanup: read facts: %w", err)
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil, fmt.Errorf("typed post cleanup: read assets: %w", err)
	}
	sat := s.typedPostStateSet(taskID, facts, true)
	sat["cleanup-pending"] = true
	return s.runTypedPostPacks(ctx, t, taskID, []string{typedPostCleanupSkill}, typedPostVars(t, kind, s.ladderGoal(t), assets, facts), sat, typedReconAnchors(assets), nil)
}

func typedCleanupDoneKey(taskID int64) string {
	return fmt.Sprintf("cleanup:done:%d", taskID)
}

// typedCleanupTerminalHook is the terminal-path caller of runTypedPostCleanup.
// It fires only for a typed-ladder task with a foothold and hands the actual
// cleanup to a goroutine so the terminal status write is never delayed.
func (s *Server) typedCleanupTerminalHook(id int64, status string) {
	if s == nil || s.m == nil || s.m.PG() == nil || id <= 0 {
		return
	}
	task, ok := s.m.Task(strconv.FormatInt(id, 10))
	if !ok || task == nil {
		return
	}
	kind, ok := classifyTypedGoal(task.Goal)
	if !ok {
		return
	}
	facts, err := task.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return
	}
	if foothold, _ := s.typedPostFoothold(id, task, facts); !foothold {
		return
	}
	go s.runTypedCleanupAsync(task, kind, id, status)
}

func (s *Server) runTypedCleanupAsync(task *Task, kind string, taskID int64, status string) {
	key := typedCleanupDoneKey(taskID)
	won, err := s.m.PG().CompareAndSwapSchedState(key, "", "running")
	if err != nil || !won {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), typedCleanupTimeout)
	defer cancel()
	_, cleanupErr := s.runTypedPostCleanup(ctx, task, kind)
	outcome := "completed"
	if cleanupErr != nil {
		outcome = "error"
		log.Printf("[post] task %d: terminal cleanup failed: %v", taskID, cleanupErr)
	}
	defer func() { _ = s.m.PG().SetSchedState(key, outcome) }()
	if s.engine == nil {
		return
	}
	meta := map[string]any{
		"terminal_status": status,
		"outcome":         outcome,
		"llm_calls":       0,
	}
	if cleanupErr != nil {
		meta["error"] = boundRecipeText(redactRecipeOutput(cleanupErr.Error()), 200)
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(task, db.Activity{
		Worker: "system", Kind: "cleanup", IsError: cleanupErr != nil,
		Summary:  fmt.Sprintf("typed cleanup after %s: %s; llm_calls=0", status, outcome),
		Metadata: raw,
	})
}

// typedPostFoothold reports the post gate: exploit evidence saying exploitation
// succeeded, or a confirmed fact/finding whose payload says produces: foothold.
func (s *Server) typedPostFoothold(taskID int64, t *Task, facts []*db.Node) (bool, string) {
	if s.m != nil && s.m.PG() != nil {
		if rows, err := s.m.PG().Load(taskID); err == nil {
			for _, row := range rows {
				if row == nil || row.Phase != phase.PhaseExploit {
					continue
				}
				for _, ev := range row.Evidence {
					if strings.Contains(ev, EvidenceExploitationSucceeded) {
						return true, "exploit evidence"
					}
				}
			}
		}
	}
	for _, n := range facts {
		if typedPostPayloadFoothold(n) {
			return true, "foothold fact"
		}
	}
	if t != nil && t.Store != nil {
		if findings, err := t.Store.ListByKind(db.KindFinding, 200); err == nil {
			for _, n := range findings {
				if typedPostPayloadFoothold(n) {
					return true, "foothold finding"
				}
			}
		}
	}
	return false, ""
}

func typedPostPayloadFoothold(n *db.Node) bool {
	if n == nil || len(n.Payload) == 0 {
		return false
	}
	var payload map[string]any
	if json.Unmarshal(n.Payload, &payload) != nil {
		return false
	}
	if typedPostProducesFoothold(payload["produces"]) {
		return true
	}
	if meta, ok := payload["metadata"].(map[string]any); ok {
		return typedPostProducesFoothold(meta["produces"])
	}
	return false
}

func typedPostProducesFoothold(value any) bool {
	switch v := value.(type) {
	case string:
		return strings.EqualFold(strings.TrimSpace(v), EvidenceFoothold)
	case []string:
		for _, item := range v {
			if strings.EqualFold(strings.TrimSpace(item), EvidenceFoothold) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.EqualFold(strings.TrimSpace(s), EvidenceFoothold) {
				return true
			}
		}
	}
	return false
}

// typedPostStateSet derives the satisfied precondition tokens from recorded
// state. A foothold proves code execution; credential facts prove a credential
// handle; other pack-specific tokens come from explicit fact payload keys or
// lists so a recipe is never run on a guess.
func (s *Server) typedPostStateSet(taskID int64, facts []*db.Node, foothold bool) map[string]bool {
	sat := map[string]bool{}
	if s.m != nil && s.m.PG() != nil {
		if ok, err := s.m.PG().HasApproval(taskID, db.ApprovalTargetAuthorization); err == nil && ok {
			sat[EvidenceTargetAuthorizationConfirmed] = true
		}
	}
	if foothold {
		sat["foothold"] = true
		sat["foothold-established"] = true
		sat["code-exec"] = true
	}
	for _, n := range facts {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		if kind, _ := payload["kind"].(string); strings.EqualFold(kind, credFactKind) {
			sat["creds"] = true
			sat["credential-handle-present"] = true
			sat["domain-credential-handle-present"] = true
		}
		for _, key := range []string{"preconditions", "produces", "tags"} {
			values, _ := payload[key].([]any)
			for _, v := range values {
				if name, ok := v.(string); ok && strings.TrimSpace(name) != "" {
					sat[strings.TrimSpace(name)] = true
				}
			}
		}
		for name, value := range payload {
			switch v := value.(type) {
			case bool:
				if v {
					sat[name] = true
				}
			case string:
				if strings.TrimSpace(v) != "" {
					sat[name] = true
				}
			}
		}
	}
	return sat
}

func typedPostVars(t *Task, kind, goal string, assets []*db.Asset, facts []*db.Node) map[string]any {
	vars := typedReconVarsFor(t, goal)
	host := typedEnumHost(goal)
	if kind == "url" {
		if u, err := url.Parse(strings.TrimSpace(goal)); err == nil && u.Hostname() != "" {
			host = u.Hostname()
			vars["url"] = strings.TrimSpace(goal)
		}
	} else {
		for _, a := range assets {
			if a != nil && strings.EqualFold(a.Type, "endpoint") && isHTTPURL(a.URL) {
				vars["url"] = a.URL
				break
			}
		}
	}
	vars["host"] = host
	if cmd := validatedCommand(facts); cmd != "" {
		vars["cron_command"] = cmd
		vars["run_key_command"] = cmd
	}
	return vars
}

// runTypedPostPacks loads each pack, filters recipes by precondition, and runs
// them through the same invoker, transport hook and step recorder the other
// typed phases use. A pack that cannot be loaded or a recipe whose declared
// variables are unavailable is skipped with evidence, never a failure.
func (s *Server) runTypedPostPacks(ctx context.Context, t *Task, taskID int64, skills []string, vars map[string]any, sat map[string]bool, anchors []int64, found *[]string) ([]string, error) {
	inv, cleanup := s.engine.recipeInvoker(ctx, t)
	defer cleanup()
	if inv == nil {
		return nil, fmt.Errorf("typed post: recipe invoker unavailable")
	}
	evidence := []string{}
	recipesRun, recipesRefused, recipesSkipped := 0, 0, 0
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, skill := range skills {
		set, err := s.engine.recipeSet(skill)
		if err != nil {
			evidence = append(evidence, fmt.Sprintf("post %s unavailable", skill))
			continue
		}
		run := 0
		hostOS := typedHostOSFromSat(sat)
		for _, rec := range set.Recipes() {
			if !tacticalRecipeAllowed(skill, hostOS, rec) {
				continue
			}
			limit := typedPostMaxRecipesPerPack
			if skill == "privesc-recipes" || skill == "lolbins-recipes" {
				limit = tacticalRecipeBound
			}
			if run >= limit {
				evidence = append(evidence, fmt.Sprintf("post %s bounded at %d", skill, limit))
				break
			}
			if !typedPostPreconditionsMet(rec.Preconditions, sat) {
				continue
			}
			run++
			rvars := make(map[string]any, len(vars)+4)
			for k, v := range vars {
				rvars[k] = v
			}
			rvars["allow_log_tampering"] = logTamperingGate()
			rvars["allow_destructive_data_ops"] = typedPostDestructiveGate()
			if recipeDeclaresVar(rec, cleanupUndoScriptVar) {
				rvars[cleanupUndoScriptVar] = s.engine.cleanupUndoScriptFor(t)
			}
			if gate := typedPostGateOff(rec); gate != "" {
				recipesRefused++
				recordErr(s.recordTypedRecipeStep(t, "post", rec.ID, typedPostRecipeTool(rec), map[string]any{
					"pack": skill, "gate": gate, "produces": rec.Produces,
				}, "refused", "", gate+"=false; no command emitted", rec.Noise, anchors))
				evidence = append(evidence, fmt.Sprintf("post %s %s refused gate=%s", skill, rec.ID, gate))
				continue
			}
			res, runErr := recipes.RunWithTransport(ctx, inv, recipeTargetTransport{inv: inv}, rec, rvars)
			status := "completed"
			switch {
			case runErr != nil && strings.Contains(runErr.Error(), "missing var"):
				status = "skipped"
				recipesSkipped++
			case runErr != nil:
				status = "error"
			case res.Handoff:
				status = "handoff"
			}
			if res.Handoff {
				recordErr(s.typedPostHandoff(t, rec, res, anchors))
			}
			fields := map[string]any{"pack": skill, "produces": rec.Produces}
			if len(res.Steps) > 0 {
				for _, step := range res.Steps {
					recordErr(s.recordTypedRecipeStep(t, "post", rec.ID, step.Tool, fields, typedEnumStepStatus(step), step.Output, step.Error, rec.Noise, anchors))
				}
			} else {
				errText := ""
				if runErr != nil {
					errText = runErr.Error()
				}
				recordErr(s.recordTypedRecipeStep(t, "post", rec.ID, typedPostRecipeTool(rec), fields, status, "", errText, rec.Noise, anchors))
			}
			if status != "skipped" {
				recipesRun++
			}
			if status == "completed" || status == "handoff" {
				hosts := noteTacticProduces(t, sat, rec, res)
				if found != nil {
					*found = append(*found, hosts...)
				}
			}
			evidence = append(evidence, fmt.Sprintf("post %s %s %s steps=%d", skill, rec.ID, status, len(res.Steps)))
		}
	}
	s.recordTypedPostDecision(t, "completed", recipesRun, recipesRefused, "")
	if recipesRun == 0 && recipesRefused == 0 && recipesSkipped == 0 {
		evidence = append(evidence, "post no eligible recipes")
	}
	if firstErr != nil {
		return evidence, firstErr
	}
	return evidence, nil
}

func typedPostPreconditionsMet(preconditions []string, sat map[string]bool) bool {
	for _, name := range preconditions {
		name = strings.TrimSpace(name)
		if name == "" || name == recipes.Wildcard {
			continue
		}
		if !sat[name] {
			return false
		}
	}
	return true
}

// typedPostGateOff returns the config gate a recipe declares and that is
// currently off. A gated recipe is not dispatched at all, so no command reaches
// the target; the refusal is recorded as a no-op fact.
func typedPostGateOff(rec recipes.Recipe) string {
	for _, v := range rec.Vars {
		switch v {
		case "allow_log_tampering":
			if !logTamperingGate() {
				return v
			}
		case "allow_destructive_data_ops":
			if !typedPostDestructiveGate() {
				return v
			}
		}
	}
	return ""
}

func typedPostRecipeTool(rec recipes.Recipe) string {
	if len(rec.Steps) == 0 {
		return ""
	}
	return rec.Steps[0].Tool
}

func (s *Server) typedPostHandoff(t *Task, rec recipes.Recipe, res recipes.Result, anchors []int64) error {
	id, created, err := s.enqueueTypedHandoff(t, rec.ID, "post", res.HandoffReason, rec.Noise, anchors)
	if err != nil {
		return err
	}
	if created {
		s.recordTypedHandoffDecision(t, rec.ID, "post", res.HandoffReason, id)
	}
	return nil
}

func (s *Server) recordTypedPostDecision(t *Task, status string, run, refused int, reason string) {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       "typed-post",
		"phase":           "post",
		"recipe_status":   status,
		"recipes_run":     run,
		"recipes_refused": refused,
		"llm_calls":       0,
	}
	if reason != "" {
		meta["reason"] = reason
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "planner", Kind: "decision",
		Summary: fmt.Sprintf("Deterministic post (%s): %d recipe(s) ran, %d refused by a config gate, llm_calls=0",
			status, run, refused),
		Metadata: raw,
	})
}
