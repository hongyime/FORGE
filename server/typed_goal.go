package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"forge/db"
	"forge/server/autopilot"
	"forge/server/phase"
)

// classifyTypedGoal reports whether goal is a single literal target (ip, domain,
// or url) rather than free-text prose. Typed goals take the deterministic phase
// ladder; everything else keeps the existing LLM planner flow.
//
// Intake already stores an intake target as the typed literal goal, so both
// intake-created and literal-goal tasks take this deterministic path.
func classifyTypedGoal(goal string) (string, bool) {
	g := strings.TrimSpace(goal)
	if g == "" || strings.ContainsAny(g, " \t\r\n") {
		return "", false
	}
	if strings.Contains(g, "://") {
		u, err := url.Parse(g)
		if err != nil || u.Hostname() == "" {
			return "", false
		}
		return "url", true
	}
	if strings.Contains(g, "/") {
		host, _, _ := strings.Cut(g, "/")
		if hostPort, _, err := net.SplitHostPort(host); err == nil {
			host = hostPort
		}
		if net.ParseIP(host) != nil || isBareDomain(host) {
			return "url", true
		}
	}
	host := strings.TrimSuffix(g, ".")
	if net.ParseIP(host) != nil {
		return "ip", true
	}
	if isBareDomain(host) {
		return "domain", true
	}
	return "", false
}

func isBareDomain(value string) bool {
	if len(value) > 253 || !strings.Contains(value, ".") {
		return false
	}
	labels := strings.Split(value, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			ok := r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !ok {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	if len(last) < 2 {
		return false
	}
	for _, r := range last {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return true
		}
	}
	return false
}

func (s *Server) typedGoalRunner(t *Task, kind string) autopilot.Runner {
	if s.phaseRunnerFn != nil {
		return s.phaseRunnerFn(t, kind)
	}
	return typedLadderRunner{s: s, t: t, kind: kind}
}

// typedLadderRunner dispatches a typed goal's phases to the deterministic phase
// runners. Scope applies to every kind; recon and enumerate keep the ip/domain
// recipe runner.
type typedLadderRunner struct {
	s    *Server
	t    *Task
	kind string
}

func (r typedLadderRunner) RunPhase(ctx context.Context, taskID int64, p phase.Phase) ([]string, error) {
	evidence, err := r.runPhase(ctx, taskID, p)
	if err == nil && r.s != nil && r.s.m != nil && r.s.m.PG() != nil {
		if boundary, class, ok := coverageMarkForPhase(p); ok {
			_ = r.s.m.PG().SetCoverageStatus(taskID, boundary, class, db.CoverageStatusCovered)
		}
	}
	return evidence, err
}

// coverageMarkForPhase maps a completed ladder phase onto the boundary x class
// cell it exercises.
func coverageMarkForPhase(p phase.Phase) (boundary, class string, ok bool) {
	switch p {
	case phase.PhaseScope, phase.PhaseRecon:
		return "external", "recon", true
	case phase.PhaseEnumerate:
		return "external", "web", true
	case phase.PhaseVuln:
		return "external", "auth", true
	case phase.PhaseExploit:
		return "authenticated", "web", true
	case phase.PhasePost:
		return "authenticated", "api", true
	}
	return "", "", false
}

func (r typedLadderRunner) runPhase(ctx context.Context, taskID int64, p phase.Phase) ([]string, error) {
	kind := r.s.ladderKind(r.t, r.kind)
	switch p {
	case phase.PhaseScope:
		return scopeRunner{s: r.s, t: r.t, kind: kind}.RunPhase(ctx, taskID, p)
	case phase.PhaseRecon:
		if kind == "ip" || kind == "domain" {
			return r.s.runTypedRecon(ctx, r.t, kind)
		}
		if kind == "url" {
			return r.s.runTypedURLRecon(ctx, r.t)
		}
	case phase.PhaseEnumerate:
		if kind == "ip" || kind == "domain" {
			return r.s.runTypedEnumerate(ctx, r.t, kind)
		}
		if kind == "url" {
			return r.s.runTypedURLEnumerate(ctx, r.t)
		}
	case phase.PhaseVuln:
		if kind == "ip" || kind == "domain" {
			return r.s.runTypedVuln(ctx, r.t, kind)
		}
		if kind == "url" {
			return r.s.runTypedURLVuln(ctx, r.t)
		}
	case phase.PhaseExploit:
		return r.s.runTypedExploit(ctx, r.t, kind)
	case phase.PhasePost:
		return r.s.runTypedPost(ctx, r.t, kind)
	case phase.PhaseReport:
		return r.s.runTypedReport(ctx, r.t, kind)
	}
	return nil, fmt.Errorf("typed ladder: unsupported phase %s", p)
}

// blockTypedPhase marks the task's current phase blocked with reason. The
// autopilot loop treats the follow-up error as a stop, not a retry.
func (s *Server) blockTypedPhase(taskID int64, reason string) error {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return fmt.Errorf("%s", reason)
	}
	if err := phase.NewEngine(s.m.PG()).Block(taskID, reason); err != nil {
		return fmt.Errorf("%s: %w", reason, err)
	}
	return nil
}

// launchTypedGoalLadder starts the deterministic ladder in the background for a
// resume or restart, where startTaskEngine is not the entry point. It returns
// false for free-text goals so the caller keeps the existing planner path.
func (s *Server) launchTypedGoalLadder(t *Task) bool {
	if _, ok := classifyTypedGoal(t.Goal); !ok {
		return false
	}
	go func() {
		ctx := s.engine.execContextFor(s.ctx, t.ID)
		if !s.runTypedGoalEngine(ctx, t) {
			s.engine.Run(s.ctx, t)
		}
	}()
	return true
}

// runTypedGoalEngine hands a typed goal to the persisted phase machine and the
// autopilot scheduler instead of the LLM planner. It returns false (leaving the
// legacy flow untouched) when the goal is free text, the database is missing, or
// the task id cannot be parsed.
func (s *Server) runTypedGoalEngine(ctx context.Context, t *Task) bool {
	kind, ok := classifyTypedGoal(t.Goal)
	if !ok {
		return false
	}
	if s.m == nil || s.m.PG() == nil {
		log.Printf("[phase] task %s: typed %s goal but no database for phase rows; using the planner path", t.ID, kind)
		return false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		log.Printf("[phase] task %s: invalid task id for typed %s goal; using the planner path", t.ID, kind)
		return false
	}

	store := s.m.PG()
	if err := s.bootstrapLadderIteration(store, t, taskID, kind); err != nil {
		log.Printf("[phase] task %s: ladder iteration: %v", t.ID, err)
		if s.engine != nil {
			s.engine.markTypedLadderFailed(t, "ladder_blocked")
		} else {
			_, _ = s.m.SetTaskStatusGuarded(t.ID, "failed")
		}
		return true
	}

	loopOpts := s.phaseLoopOpts
	if loopOpts.Behavior == nil {
		loopOpts.Behavior = newBehaviorProfile()
	}
	runner := s.typedGoalRunner(t, kind)
	if s.engine != nil {
		runner = progressRunner{s: s, t: t, inner: runner}
	}
	loop := autopilot.New(
		phase.NewEngine(store),
		runner,
		store,
		loopOpts,
	)
	heartbeatDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(targetLeaseHeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-heartbeatDone:
				return
			case <-ticker.C:
				if s.m != nil {
					s.m.HeartbeatTaskLeases(taskID)
				}
			}
		}
	}()
	defer close(heartbeatDone)

	for {
		if err := ensurePendingScope(store, taskID); err != nil {
			log.Printf("[phase] task %s: create phase row: %v", t.ID, err)
			if s.engine != nil {
				s.engine.markTypedLadderFailed(t, "ladder_blocked")
			}
			return true
		}
		if err := loop.Run(ctx, taskID); err != nil {
			if ctx.Err() != nil {
				return true
			}
			log.Printf("[phase] task %s: autopilot stopped: %v", t.ID, err)
			if s.engine != nil {
				s.engine.markTypedLadderFailed(t, "ladder_blocked")
			} else if s.m != nil {
				_, _ = s.m.SetTaskStatusGuarded(t.ID, "failed")
			}
			return true
		}
		if !typedLadderComplete(store, taskID) {
			if ctx.Err() != nil {
				return true
			}
			log.Printf("[phase] task %s: ladder stopped before the report phase; no planner handoff", t.ID)
			if s.engine != nil {
				s.engine.markTypedLadderFailed(t, "ladder_blocked")
			} else if s.m != nil {
				_, _ = s.m.SetTaskStatusGuarded(t.ID, "failed")
			}
			return true
		}
		if ctx.Err() != nil {
			return true
		}
		cont, err := s.advanceLadderCampaign(ctx, t, taskID)
		if err != nil {
			if ctx.Err() != nil {
				return true
			}
			log.Printf("[phase] task %s: campaign advance: %v", t.ID, err)
			if s.engine != nil {
				s.engine.markTypedLadderFailed(t, "ladder_blocked")
			}
			return true
		}
		if !cont {
			// Exhausted queue or budget. The planner does not choose the next target.
			s.finishLadderCampaign(t, taskID)
			return true
		}
	}
}

func ensurePendingScope(store *db.DB, taskID int64) error {
	records, err := store.Load(taskID)
	if err != nil {
		return err
	}
	if len(records) > 0 {
		return nil
	}
	return store.Upsert(&phase.Record{
		TaskID: taskID, Phase: phase.PhaseScope, Status: phase.Pending,
		UpdatedAt: time.Now().UTC(),
	})
}

// typedNoLLMTerminalReason is the recorded reason when the ladder finishes but
// no planner can run. The queued handoff may still escalate on a later resume.
const typedNoLLMTerminalReason = "llm unavailable; deterministic report is final"

// typedPlannerAvailable reports whether the ladder handoff can actually start
// the planner. Availability is decided before engine.Run so an unconfigured or
// budget-blocked task cannot sit in "running" forever.
func (s *Server) typedPlannerAvailable(t *Task) bool {
	if s == nil || s.engine == nil || t == nil {
		return false
	}
	if s.plannerAvailableFn != nil {
		return s.plannerAvailableFn(t)
	}
	if s.engine.llmBudgetExhausted(t.ID) {
		return false
	}
	return s.engine.ReadyFor(t)
}

// markTypedLadderTerminal records the terminal decision and moves the task to
// done through the manager's existing guarded status path. The first terminal
// writer wins, so a concurrent timeout/completion is not overwritten.
func (e *Engine) markTypedLadderTerminal(t *Task, reason string, plannerStarted bool) {
	if e == nil || t == nil {
		return
	}
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       typedLadderRecipeID,
		"recipe_status":   "terminal",
		"phase":           "ladder",
		"reason":          reason,
		"planner_started": plannerStarted,
		"llm_calls":       0,
	}
	if e.m != nil && e.m.dir != "" {
		meta["report_md"] = filepath.Join(e.m.dir, "tasks", t.ID, "report.md")
		meta["report_html"] = filepath.Join(e.m.dir, "tasks", t.ID, "report.html")
	}
	raw, _ := json.Marshal(meta)
	e.emitActivity(t, db.Activity{
		Worker: "planner", Kind: "decision",
		Summary:  "Deterministic ladder terminal: " + reason,
		Metadata: raw,
	})
	if e.m != nil {
		if _, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
			log.Printf("[phase] task %s: terminal status update failed: %v", t.ID, err)
		}
	}
}

// markTypedLadderFailed records the failure decision and moves the task to
// failed through the manager's guarded status path, ensuring concurrency slots
// and target leases are released cleanly.
func (e *Engine) markTypedLadderFailed(t *Task, reason string) {
	if e == nil || t == nil {
		return
	}
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       typedLadderRecipeID,
		"recipe_status":   "terminal",
		"task_status":     "failed",
		"phase":           "ladder",
		"reason":          reason,
		"planner_started": false,
		"llm_calls":       0,
	}
	raw, _ := json.Marshal(meta)
	e.emitActivity(t, db.Activity{
		Worker: "planner", Kind: "decision",
		Summary:  "Deterministic ladder failed: " + reason,
		Metadata: raw,
	})
	if e.m != nil {
		if _, err := e.m.SetTaskStatusGuarded(t.ID, "failed"); err != nil {
			log.Printf("[phase] task %s: terminal failure status update failed: %v", t.ID, err)
		}
	}
}

// typedLadderFinished reports whether the task's persisted phase ladder already
// ended at report/done. Used by the planner error path to decide whether a
// deterministic report exists to close the task on.
func (e *Engine) typedLadderFinished(t *Task) bool {
	if e == nil || e.m == nil || e.m.PG() == nil || t == nil {
		return false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return false
	}
	return typedLadderComplete(e.m.PG(), taskID)
}

func typedLadderComplete(store *db.DB, taskID int64) bool {
	records, err := store.Load(taskID)
	if err != nil || len(records) == 0 {
		return false
	}
	last := records[len(records)-1]
	return last != nil && last.Phase == phase.PhaseReport && last.Status == phase.Done
}

// typedLadderRecipeID is the provenance id of the ladder-completion handoff; a
// needs_llm recon or enumerate step hands off under its own recipe id instead.
const typedLadderRecipeID = "typed-ladder"

// handOffTypedLadder queues the planner handoff for a finished deterministic
// ladder and reports whether the planner/worker loops should start. The intent
// is deterministic, so it is queued even when the LLM budget blocks escalation;
// only the planner start is skipped, leaving the handoff for a later resume.
func (s *Server) handOffTypedLadder(t *Task, kind string) bool {
	if t == nil || s.engine == nil {
		return false
	}
	assets, err := s.engine.taskAssets(typedReconTaskID(t))
	if err != nil {
		log.Printf("[phase] task %s: read assets for ladder handoff: %v", t.ID, err)
	}
	reason := fmt.Sprintf("deterministic %s ladder complete; decide the next move", kind)
	id, created, err := s.enqueueTypedHandoff(t, typedLadderRecipeID, "ladder", reason, ladderPhaseNoise, typedReconAnchors(assets))
	if err != nil {
		log.Printf("[phase] task %s: ladder handoff intent: %v", t.ID, err)
		return false
	}
	if created {
		s.recordTypedHandoffDecision(t, typedLadderRecipeID, "ladder", reason, id)
	}
	if s.engine.llmBudgetExhausted(t.ID) {
		s.engine.recordBudgetDecision(t, s.engine.llmBudgetLimit(), s.engine.TotalLLMCalls(t.ID))
		log.Printf("[phase] task %s: ladder complete; LLM budget exhausted, planner handoff queued for a later resume", t.ID)
		return false
	}
	return true
}

// enqueueTypedHandoff admits the single planner handoff intent for a typed
// ladder. Recon, enumerate and the ladder tail share it, so a mid-ladder
// needs_llm step never produces a second handoff.
func (s *Server) enqueueTypedHandoff(t *Task, recipeID, phaseName, reason string, noise int, anchors []int64) (int64, bool, error) {
	if t == nil || s.engine == nil {
		return 0, false, fmt.Errorf("typed handoff: no engine")
	}
	if id := typedHandoffIntentID(t); id > 0 {
		return id, false, nil
	}
	extra := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       recipeID,
		"recipe_status":   "handoff",
		"handoff":         true,
		"handoff_reason":  reason,
		"llm_calls":       0,
		"phase":           phaseName,
	}
	summary := boundRecipeText(fmt.Sprintf("Deterministic %s (%s) handed off: %s", recipeID, phaseName, reason), 400)
	id, err := s.engine.enqueueHandoffIntent(t, summary, anchors, extra, "recipe", noise)
	if err != nil {
		return 0, false, err
	}
	log.Printf("[phase] task %s %s handoff -> intent #%d (LLM allowed from here)", t.ID, recipeID, id)
	return id, true, nil
}

func typedHandoffIntentID(t *Task) int64 {
	if t == nil || t.Store == nil {
		return 0
	}
	intents, err := t.Store.ListByKind(db.KindIntent, 1000)
	if err != nil {
		return 0
	}
	for _, n := range intents {
		if n == nil {
			continue
		}
		var payload struct {
			Handoff        bool   `json:"handoff"`
			DecisionSource string `json:"decision_source"`
		}
		if json.Unmarshal(n.Payload, &payload) == nil && payload.Handoff && payload.DecisionSource == "recipe" {
			return n.ID
		}
	}
	return 0
}

func (s *Server) recordTypedHandoffDecision(t *Task, recipeID, phaseName, reason string, intentID int64) {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       recipeID,
		"phase":           phaseName,
		"recipe_status":   "handoff",
		"handoff":         true,
		"handoff_reason":  reason,
		"llm_calls":       0,
	}
	raw, _ := json.Marshal(meta)
	act := db.Activity{
		Worker: "planner", Kind: "decision",
		Summary:  fmt.Sprintf("Deterministic %s (%s): handoff, llm_calls=0", recipeID, phaseName),
		Metadata: raw,
	}
	if intentID > 0 {
		act.NodeID = &intentID
	}
	s.engine.emitActivity(t, act)
}
