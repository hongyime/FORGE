package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"strings"

	"forge/db"
	"forge/server/autopilot"
	"forge/server/phase"
)

const (
	// typedLadderIterationBudget bounds how many typed-ladder passes one task
	// may run. shortcut: 4 passes, raise only with an operator budget control.
	typedLadderIterationBudget = 4
	// typedLadderMaxReentries bounds enumerate re-entry from exploit or pivot.
	typedLadderMaxReentries = 2
	// tacticalRecipeBound is above the GTFOBins and LOLBins catalogs so OS
	// selection is not a file-order cut. shortcut: 64, raise if a catalog exceeds it.
	tacticalRecipeBound = 64
	// ladderCampaignExhaustedReason is the terminal reason when the queue or
	// the budget is finished. The legacy planner is not the loop closure.
	ladderCampaignExhaustedReason = "campaign exhausted"
)

// ladderCandidate is an in-memory next target before it is persisted.
type ladderCandidate struct {
	Target string
	Kind   string
	Source string
}

func ladderDedupeKey(kind, target string) string {
	return strings.ToLower(strings.TrimSpace(kind)) + ":" + normalizeLadderHost(target)
}

func normalizeLadderHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		if u, err := url.Parse(value); err == nil && u.Hostname() != "" {
			value = u.Hostname()
		}
	}
	return strings.TrimSuffix(strings.ToLower(value), ".")
}

// ladderGoal is the target the active iteration is working. It falls back to
// the task goal when no iteration row exists.
func (s *Server) ladderGoal(t *Task) string {
	if t == nil {
		return ""
	}
	goal := strings.TrimSpace(t.Goal)
	it := s.activeIteration(t)
	if it == nil || strings.TrimSpace(it.Target) == "" {
		return goal
	}
	return strings.TrimSpace(it.Target)
}

func (s *Server) ladderKind(t *Task, fallback string) string {
	if it := s.activeIteration(t); it != nil && it.Kind != "" {
		return it.Kind
	}
	return fallback
}

func (s *Server) activeIteration(t *Task) *db.LadderIteration {
	if s == nil || s.m == nil || s.m.PG() == nil || t == nil {
		return nil
	}
	it, err := s.m.PG().ActiveLadderIteration(typedReconTaskID(t))
	if err != nil || it == nil {
		return nil
	}
	return it
}

// candidateInScope reports whether candidate may be queued from goal.
// Domain goals accept the goal's subdomains and IPs already produced by this
// task. IP goals accept hostnames discovered from that IP, not other public IPs,
// unless the source is an authorized pivot.
func candidateInScope(goal, candidate, source string) bool {
	goalHost := normalizeLadderHost(goal)
	candHost := normalizeLadderHost(candidate)
	if goalHost == "" || candHost == "" || goalHost == candHost {
		return false
	}
	if strings.ContainsAny(candHost, " \t/\\") {
		return false
	}
	goalIP := net.ParseIP(goalHost) != nil
	candIP := net.ParseIP(candHost) != nil
	if goalIP && candIP {
		return source == "pivot"
	}
	if goalIP {
		return !candIP
	}
	if candIP {
		return source == "recon" || source == "enumerate" || source == "pivot" || source == "osint"
	}
	return candHost == goalHost || strings.HasSuffix(candHost, "."+goalHost)
}

func classifyCandidate(target string) (kind string, host string, ok bool) {
	host = normalizeLadderHost(target)
	if host == "" {
		return "", "", false
	}
	kind, ok = classifyTypedGoal(host)
	if !ok {
		return "", "", false
	}
	if kind == "url" {
		kind = "domain"
	}
	return kind, host, true
}

func dedupeCandidates(goal string, in []ladderCandidate) []ladderCandidate {
	seen := map[string]bool{}
	var out []ladderCandidate
	for _, c := range in {
		kind, host, ok := classifyCandidate(c.Target)
		if !ok || !candidateInScope(goal, host, c.Source) {
			continue
		}
		key := ladderDedupeKey(kind, host)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ladderCandidate{Target: host, Kind: kind, Source: c.Source})
	}
	return out
}

func (s *Server) bootstrapLadderIteration(store *db.DB, t *Task, taskID int64, kind string) error {
	if store == nil || t == nil {
		return fmt.Errorf("ladder bootstrap: missing store")
	}
	active, err := store.ActiveLadderIteration(taskID)
	if err != nil {
		return err
	}
	if active == nil {
		goal := strings.TrimSpace(t.Goal)
		active, err = store.InsertLadderIteration(db.LadderIteration{
			TaskID: taskID, Iteration: 1, Budget: typedLadderIterationBudget,
			DedupeKey: ladderDedupeKey(kind, goal), Target: goal, Kind: kind, Outcome: "active",
		})
		if err != nil {
			return err
		}
	}
	if active.PhasesReady {
		return nil
	}
	if err := store.ClearTaskPhases(taskID); err != nil {
		return err
	}
	return store.MarkLadderPhasesReady(active.ID, true)
}

// advanceLadderCampaign either prepares the next in-scope iteration or reports
// that the campaign is exhausted. It never starts the legacy planner.
func (s *Server) advanceLadderCampaign(ctx context.Context, t *Task, taskID int64) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	store := s.m.PG()
	active, err := store.ActiveLadderIteration(taskID)
	if err != nil {
		return false, err
	}
	if active == nil {
		return false, fmt.Errorf("ladder advance: no active iteration")
	}
	if err := s.enqueueHarvestedCandidates(t, taskID, active.Target); err != nil {
		return false, err
	}
	if active.Iteration >= active.Budget {
		return false, nil
	}
	var created *db.LadderIteration
	for {
		next, err := store.NextLadderCandidate(taskID)
		if err != nil {
			return false, err
		}
		if next == nil {
			return false, nil
		}
		if err := store.ClaimLadderCandidate(next.ID); err != nil {
			return false, err
		}
		created, err = store.InsertLadderIteration(db.LadderIteration{
			TaskID: taskID, Iteration: active.Iteration + 1, Budget: active.Budget,
			DedupeKey: next.DedupeKey, Target: next.Target, Kind: next.Kind, Outcome: "active",
		})
		if err == nil {
			break
		}
		// A harvested key can already belong to a completed iteration. Reject
		// only that candidate and keep looking; a completed ladder is not a task failure.
		if strings.Contains(err.Error(), "uq_task_ladder_iterations_key") {
			if setErr := store.SetLadderCandidateStatus(next.ID, "rejected", "duplicate_iteration"); setErr != nil {
				return false, setErr
			}
			continue
		}
		return false, err
	}
	if err := store.SetLadderOutcome(active.ID, "reported"); err != nil {
		return false, err
	}
	if err := store.ClearTaskPhases(taskID); err != nil {
		return false, err
	}
	if err := store.MarkLadderPhasesReady(created.ID, true); err != nil {
		return false, err
	}
	log.Printf("[phase] task %s: iteration %d -> %s (%s)", t.ID, created.Iteration, created.Kind, created.DedupeKey)
	return true, nil
}

func (s *Server) enqueueHarvestedCandidates(t *Task, taskID int64, goal string) error {
	found := s.harvestTaskCandidates(t, taskID, goal)
	for _, c := range found {
		if _, err := s.m.PG().EnqueueLadderCandidate(db.LadderCandidate{
			TaskID: taskID, DedupeKey: ladderDedupeKey(c.Kind, c.Target),
			Target: c.Target, Kind: c.Kind, Source: c.Source,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) harvestTaskCandidates(t *Task, taskID int64, goal string) []ladderCandidate {
	var raw []ladderCandidate
	if s.engine != nil {
		if assets, err := s.engine.taskAssets(taskID); err == nil {
			for _, a := range assets {
				if a == nil {
					continue
				}
				source := "enumerate"
				if a.Domain != "" {
					raw = append(raw, ladderCandidate{Target: a.Domain, Kind: "domain", Source: source})
				}
				if a.IP != "" {
					raw = append(raw, ladderCandidate{Target: a.IP, Kind: "ip", Source: "recon"})
				}
				if a.URL != "" {
					raw = append(raw, ladderCandidate{Target: a.URL, Kind: "url", Source: source})
				}
			}
		}
	}
	if t != nil && t.Store != nil {
		if facts, err := t.Store.ListByKind(db.KindFact, 500); err == nil {
			raw = append(raw, candidatesFromFacts(facts)...)
		}
	}
	return dedupeCandidates(goal, raw)
}

func candidatesFromFacts(facts []*db.Node) []ladderCandidate {
	var out []ladderCandidate
	for _, n := range facts {
		if n == nil || len(n.Payload) == 0 {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		kind, _ := payload["kind"].(string)
		switch kind {
		case "recon-contract":
			out = append(out, candidatesFromContractPayload(payload)...)
		case "pivot-host", "internal-route":
			out = append(out, candidatesFromHostPayload(payload, "pivot")...)
		default:
			if src, _ := payload["source"].(string); strings.EqualFold(src, "bloodhound") {
				out = append(out, candidatesFromHostPayload(payload, "pivot")...)
			}
		}
	}
	return out
}

func candidatesFromContractPayload(payload map[string]any) []ladderCandidate {
	var out []ladderCandidate
	if dns, ok := payload["dns"].(map[string]any); ok {
		for typ, raw := range dns {
			source := "recon"
			if strings.EqualFold(typ, "PTR") {
				source = "recon"
			}
			out = append(out, hostListCandidates(raw, source)...)
		}
	}
	out = append(out, hostListCandidates(payload["tls_san"], "recon")...)
	out = append(out, hostListCandidates(payload["osint"], "osint")...)
	if rows, ok := payload["ip_asn"].([]any); ok {
		for _, row := range rows {
			m, _ := row.(map[string]any)
			if m == nil {
				continue
			}
			if ip, _ := m["ip"].(string); ip != "" {
				out = append(out, ladderCandidate{Target: ip, Kind: "ip", Source: "recon"})
			}
		}
	}
	return out
}

func candidatesFromHostPayload(payload map[string]any, source string) []ladderCandidate {
	var out []ladderCandidate
	out = append(out, hostListCandidates(payload["hosts"], source)...)
	if host, _ := payload["host"].(string); host != "" {
		out = append(out, ladderCandidate{Target: host, Source: source})
	}
	return out
}

func hostListCandidates(raw any, source string) []ladderCandidate {
	var out []ladderCandidate
	switch v := raw.(type) {
	case string:
		if v != "" {
			out = append(out, ladderCandidate{Target: v, Source: source})
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, ladderCandidate{Target: s, Source: source})
			}
		}
	case []string:
		for _, s := range v {
			if s != "" {
				out = append(out, ladderCandidate{Target: s, Source: source})
			}
		}
	}
	return out
}

func (s *Server) finishLadderCampaign(t *Task, taskID int64) {
	if s == nil || t == nil {
		return
	}
	iteration := s.iterationNumber(t)
	if s.m != nil && s.m.PG() != nil {
		_, _ = s.sealTaskEvidence(t, taskID)
		if active, err := s.m.PG().ActiveLadderIteration(taskID); err == nil && active != nil {
			_ = s.m.PG().SetLadderOutcome(active.ID, "exhausted")
		}
	}
	if s.engine != nil && s.engine.llmBudgetExhausted(t.ID) {
		s.engine.recordBudgetDecision(t, s.engine.llmBudgetLimit(), s.engine.TotalLLMCalls(t.ID))
	}
	if s.engine != nil {
		// Queue closure is the candidate table. Do not hand the next target to the planner.
		s.engine.markTypedLadderTerminal(t, ladderCampaignExhaustedReason, false)
	} else if s.m != nil {
		_, _ = s.m.SetTaskStatusGuarded(t.ID, "done")
	}
	s.queueSealedArchive(t, taskID, iteration)
}

func (s *Server) tryEnumerateReentry(taskID int64, detail string) bool {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return false
	}
	it, err := s.m.PG().ActiveLadderIteration(taskID)
	if err != nil {
		return false
	}
	iteration := 1
	if it != nil {
		iteration = it.Iteration
		if it.Reentries >= typedLadderMaxReentries {
			return false
		}
	}
	if err := s.m.PG().ReopenPhase(taskID, phase.PhaseEnumerate); err != nil {
		return false
	}
	if err := s.m.PG().ReopenPhase(taskID, phase.PhaseVuln); err != nil {
		return false
	}
	if it != nil {
		if err := s.m.PG().IncrementLadderReentries(it.ID); err != nil {
			return false
		}
	}
	_ = s.m.PG().InsertAttemptOutcome(db.AttemptOutcome{
		TaskID: taskID, Iteration: iteration, Phase: "ladder", RecipeID: "reenter",
		Outcome: "reenter", Detail: detail,
	})
	return true
}

func (s *Server) recordAttempt(taskID int64, phaseName, recipeID, outcome, detail string) {
	if s == nil || s.m == nil || s.m.PG() == nil || taskID <= 0 {
		return
	}
	iteration := 1
	if it, err := s.m.PG().ActiveLadderIteration(taskID); err == nil && it != nil {
		iteration = it.Iteration
	}
	_ = s.m.PG().InsertAttemptOutcome(db.AttemptOutcome{
		TaskID: taskID, Iteration: iteration, Phase: phaseName, RecipeID: recipeID,
		Outcome: outcome, Detail: boundRecipeText(detail, 180),
	})
}

// reenterResult is the error autopilot treats as a bounded loop-back.
func reenterResult(detail string) error {
	return &autopilot.ReenterError{Detail: detail}
}
