package server

import (
	"strings"

	"forge/config"
	"forge/db"
	"forge/server/phase"
)

// phaseGate is the shared prior-phase gate for the deterministic ladder. It
// reads the recorded evidence, approval and graph facts and reports whether the
// phase may proceed. An unmet gate returns a reason the runner renders with
// phaseSkipEvidence and a nil error, so the autopilot advances instead of
// blocking.
func (s *Server) phaseGate(t *Task, kind string, p phase.Phase) (bool, string) {
	switch p {
	case phase.PhaseVuln:
		return s.gateVuln(t, kind)
	case phase.PhaseExploit:
		return s.gateExploit(t, kind)
	case phase.PhasePost:
		return s.gatePost(t)
	case phase.PhaseReport:
		// The report is generated even with zero findings; it is never gated.
		return true, ""
	}
	return true, ""
}

// gateVuln requires enumerated service evidence for host/IP targets. A missing
// task scope is reported distinctly so the caller can repair initialization.
func (s *Server) gateVuln(t *Task, kind string) (bool, string) {
	if t == nil {
		return false, GateReasonNoEnumeration
	}
	if kind == "url" {
		if _, ok := typedURLTargetFor(s.ladderGoal(t)); ok {
			return true, ""
		}
		return false, GateReasonNoWebTarget
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err == nil && len(typedReconOpenPorts(facts, s.gateAssets(typedReconTaskID(t)))) > 0 {
		return true, ""
	}
	if s == nil || s.m == nil || s.m.Assets() == nil {
		return false, GateReasonNoScope
	}
	if scopes, err := s.m.Assets().ListTaskScope(typedReconTaskID(t)); err != nil || len(scopes) == 0 {
		return false, GateReasonNoScope
	}
	return false, GateReasonNoEnumeration
}

// gateExploit is task-scoped: task creation supplies authorization, and an
// enumerated in-scope asset is enough to dispatch speculative exploit work.
func (s *Server) gateExploit(t *Task, kind string) (bool, string) {
	if t == nil {
		return false, GateReasonNoEnumeration
	}
	taskID := typedReconTaskID(t)
	if taskID <= 0 || s == nil || s.m == nil || s.m.PG() == nil || s.m.Assets() == nil {
		return false, GateReasonNoScope
	}
	scopes, err := s.m.Assets().ListTaskScope(taskID)
	if err != nil || len(scopes) == 0 {
		return false, GateReasonNoScope
	}
	if config.AllowApprovals() {
		return true, ""
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err == nil && len(typedReconOpenPorts(facts, s.gateAssets(taskID))) > 0 {
		return true, ""
	}
	return false, GateReasonNoEnumeration
}

// gatePost is task-scoped: task creation authorizes post-exploitation work, so
// Phase 5 remains eligible even when Phase 4 did not prove a foothold.
func (s *Server) gatePost(t *Task) (bool, string) {
	if t == nil || s == nil || s.m == nil || s.m.Assets() == nil {
		return false, GateReasonNoScope
	}
	taskID := typedReconTaskID(t)
	if taskID <= 0 {
		return false, GateReasonNoScope
	}
	scopes, err := s.m.Assets().ListTaskScope(taskID)
	if err != nil || len(scopes) == 0 {
		return false, GateReasonNoScope
	}
	// Post-exploitation runs only after a foothold: a credential or a session,
	// never a bare banner-cve finding.
	var facts []*db.Node
	if t.Store != nil {
		facts, _ = t.Store.ListByKind(db.KindFact, 500)
	}
	if ok, _ := s.typedPostFoothold(taskID, t, facts); !ok {
		return false, GateReasonNoFoothold
	}
	return true, ""
}

// phaseAuthorizationConfirmed accepts the operator approval or the scope
// phase's recorded authorization evidence, so a migrated task still passes.
func (s *Server) phaseAuthorizationConfirmed(taskID int64) bool {
	if config.AllowApprovals() {
		return true
	}
	if s == nil || s.m == nil || s.m.PG() == nil || taskID <= 0 {
		return false
	}
	if ok, err := s.m.PG().HasApproval(taskID, db.ApprovalTargetAuthorization); err == nil && ok {
		return true
	}
	rows, err := s.m.PG().Load(taskID)
	if err != nil {
		return false
	}
	for _, row := range rows {
		if row == nil || row.Phase != phase.PhaseScope {
			continue
		}
		for _, ev := range row.Evidence {
			if strings.Contains(ev, EvidenceTargetAuthorizationConfirmed) {
				return true
			}
		}
	}
	return false
}

func (s *Server) gateAssets(taskID int64) []*db.Asset {
	if s == nil || s.engine == nil || taskID <= 0 {
		return nil
	}
	assets, err := s.engine.taskAssets(taskID)
	if err != nil {
		return nil
	}
	return assets
}
