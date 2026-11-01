package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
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
// todo 25 must call this from intake so an intake target's goal becomes the typed
// literal; until then only tasks created with a literal goal take this path.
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

// typedPhaseRunner is the fallback deterministic, LLM-free ladder step. Recon
// uses typedReconRunner; the remaining phases only record that they were reached
// until their recipe work lands.
//
// shortcut: evidence-only phase runner outside recon; it never calls an LLM.
type typedPhaseRunner struct{ kind string }

func (r typedPhaseRunner) RunPhase(ctx context.Context, _ int64, p phase.Phase) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("%s phase reached (%s goal)", p, r.kind)}, nil
}

func (s *Server) typedGoalRunner(t *Task, kind string) autopilot.Runner {
	if s.phaseRunnerFn != nil {
		return s.phaseRunnerFn(t, kind)
	}
	if t != nil && s.engine != nil {
		return typedLadderRunner{s: s, t: t, kind: kind}
	}
	return typedPhaseRunner{kind: kind}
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
	switch p {
	case phase.PhaseScope:
		return scopeRunner{s: r.s, t: r.t, kind: r.kind}.RunPhase(ctx, taskID, p)
	case phase.PhaseRecon:
		if r.kind == "ip" || r.kind == "domain" {
			return r.s.runTypedRecon(ctx, r.t, r.kind)
		}
		if r.kind == "url" {
			return r.s.runTypedURLRecon(ctx, r.t)
		}
	case phase.PhaseEnumerate:
		if r.kind == "ip" || r.kind == "domain" {
			return r.s.runTypedEnumerate(ctx, r.t, r.kind)
		}
		if r.kind == "url" {
			return r.s.runTypedURLEnumerate(ctx, r.t)
		}
	case phase.PhaseVuln:
		if r.kind == "ip" || r.kind == "domain" {
			return r.s.runTypedVuln(ctx, r.t, r.kind)
		}
		if r.kind == "url" {
			return r.s.runTypedURLVuln(ctx, r.t)
		}
	case phase.PhaseExploit:
		return r.s.runTypedExploit(ctx, r.t, r.kind)
	case phase.PhasePost:
		return r.s.runTypedPost(ctx, r.t, r.kind)
	case phase.PhaseReport:
		return r.s.runTypedReport(ctx, r.t, r.kind)
	}
	return typedPhaseRunner{kind: r.kind}.RunPhase(ctx, taskID, p)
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
	records, err := store.Load(taskID)
	if err != nil {
		log.Printf("[phase] task %s: load phase rows: %v; using the planner path", t.ID, err)
		return false
	}
	if len(records) == 0 {
		first := &phase.Record{
			TaskID: taskID, Phase: phase.PhaseScope, Status: phase.Pending,
			UpdatedAt: time.Now().UTC(),
		}
		if err := store.Upsert(first); err != nil {
			log.Printf("[phase] task %s: create phase row: %v; using the planner path", t.ID, err)
			return false
		}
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
	if err := loop.Run(ctx, taskID); err != nil {
		if ctx.Err() == nil {
			log.Printf("[phase] task %s: autopilot stopped: %v", t.ID, err)
		}
		return true
	}
	if !typedLadderComplete(store, taskID) {
		log.Printf("[phase] task %s: ladder stopped before the report phase; no planner handoff", t.ID)
		return true
	}
	if s.handOffTypedLadder(t, kind) {
		runCtx := s.ctx
		if runCtx == nil {
			runCtx = context.Background()
		}
		s.engine.Run(runCtx, t)
	}
	return true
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
