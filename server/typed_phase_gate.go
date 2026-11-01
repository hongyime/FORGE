package server

import (
	"strings"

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

// gateVuln requires enumerated service evidence (ip/domain) or a usable web
// target (url).
func (s *Server) gateVuln(t *Task, kind string) (bool, string) {
	if t == nil {
		return false, GateReasonNoEnumeration
	}
	if kind == "url" {
		if _, ok := typedURLTargetFor(t.Goal); ok {
			return true, ""
		}
		return false, GateReasonNoWebTarget
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return false, GateReasonNoEnumeration
	}
	assets := s.gateAssets(typedReconTaskID(t))
	if len(typedReconOpenPorts(facts, assets)) > 0 {
		return true, ""
	}
	return false, GateReasonNoEnumeration
}

// gateExploit requires a confirmed authorization plus at least one vuln
// candidate or web endpoint. A bare service/open port is not enough.
func (s *Server) gateExploit(t *Task, kind string) (bool, string) {
	if t == nil {
		return false, GateReasonNoAuth
	}
	taskID := typedReconTaskID(t)
	if !s.phaseAuthorizationConfirmed(taskID) {
		return false, GateReasonNoAuth
	}
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return false, GateReasonNoExploitCandidates
	}
	findings, err := t.Store.ListByKind(db.KindFinding, 1)
	if err != nil {
		return false, GateReasonNoExploitCandidates
	}
	assets := s.gateAssets(taskID)
	if typedExploitHasVuln(facts, findings) {
		return true, ""
	}
	if _, ok := typedExploitWebURL(t, kind, facts, assets); ok {
		return true, ""
	}
	return false, GateReasonNoExploitCandidates
}

// gatePost requires a foothold: exploit evidence saying exploitation succeeded
// or a fact/finding whose metadata produces: foothold.
func (s *Server) gatePost(t *Task) (bool, string) {
	if t == nil {
		return false, GateReasonNoFoothold
	}
	taskID := typedReconTaskID(t)
	facts, err := t.Store.ListByKind(db.KindFact, 500)
	if err != nil {
		return false, GateReasonNoFoothold
	}
	if ok, _ := s.typedPostFoothold(taskID, t, facts); ok {
		return true, ""
	}
	return false, GateReasonNoFoothold
}

// phaseAuthorizationConfirmed accepts the operator approval or the scope
// phase's recorded authorization evidence, so a migrated task still passes.
func (s *Server) phaseAuthorizationConfirmed(taskID int64) bool {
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
