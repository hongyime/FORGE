package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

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
	if t != nil && s.engine != nil && (kind == "ip" || kind == "domain") {
		return typedReconRunner{s: s, t: t, kind: kind}
	}
	return typedPhaseRunner{kind: kind}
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
	loop := autopilot.New(
		phase.NewEngine(store),
		s.typedGoalRunner(t, kind),
		store,
		loopOpts,
	)
	if err := loop.Run(ctx, taskID); err != nil {
		if ctx.Err() == nil {
			log.Printf("[phase] task %s: autopilot stopped: %v", t.ID, err)
		}
		return true
	}
	if _, err := s.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
		log.Printf("[phase] task %s: mark done after ladder: %v", t.ID, err)
	}
	return true
}
