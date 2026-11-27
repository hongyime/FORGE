package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"forge/db"
	"forge/server/phase"
)

// scopeAuthorizationNote is the recorded ROE note for the task's pre-authorized
// target. Pentest operations run against the operator's target list, so scope
// records the authorization deterministically instead of asking per engagement.
const scopeAuthorizationNote = "ROE * (pre-authorized)"

// scopeRunner records the ROE and target authorization for a typed goal. It
// never calls an LLM, and later phases gate on the approval it grants.
type scopeRunner struct {
	s    *Server
	t    *Task
	kind string
}

func (r scopeRunner) RunPhase(ctx context.Context, _ int64, _ phase.Phase) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r.s.recordTargetAuthorization(r.t)
}

// recordTargetAuthorization grants the task's target authorization when the
// operator has not already granted it, records the decision, and returns the
// evidence the phase machine stores. An existing approval is left untouched so
// the operator's grant and note stay authoritative.
func (s *Server) recordTargetAuthorization(t *Task) ([]string, error) {
	taskID := typedReconTaskID(t)
	if taskID <= 0 {
		return nil, fmt.Errorf("typed scope: invalid task id")
	}
	if s == nil || s.m == nil || s.m.PG() == nil {
		return nil, fmt.Errorf("typed scope: no database")
	}
	pg := s.m.PG()
	granted, err := pg.HasApproval(taskID, db.ApprovalTargetAuthorization)
	if err != nil {
		return nil, fmt.Errorf("typed scope: target authorization lookup: %w", err)
	}
	if !granted {
		if err := pg.GrantApproval(taskID, db.ApprovalTargetAuthorization, "recipe", scopeAuthorizationNote); err != nil {
			return nil, fmt.Errorf("typed scope: grant target authorization: %w", err)
		}
		s.recordTargetAuthorizationDecision(t, taskID)
	}
	if err := pg.SeedCoverageLedger(taskID); err != nil {
		return nil, fmt.Errorf("typed scope: seed coverage ledger: %w", err)
	}
	if err := s.ensureTypedTaskScope(t, taskID); err != nil {
		return nil, fmt.Errorf("typed scope: ensure task scope: %w", err)
	}
	return []string{"roe recorded", EvidenceTargetAuthorizationConfirmed}, nil
}

func (s *Server) ensureTypedTaskScope(t *Task, taskID int64) error {
	if s == nil || s.m == nil || taskID <= 0 || t == nil {
		return nil
	}
	as := s.m.Assets()
	if as == nil {
		return nil
	}
	scopes, err := as.ListTaskScope(taskID)
	if err != nil {
		return err
	}
	if len(scopes) > 0 {
		return nil
	}
	target := strings.TrimSpace(s.ladderGoal(t))
	kind, ok := classifyTypedGoal(target)
	if !ok {
		return nil
	}
	return seedTypedTargetAutoScope(as, taskID, kind, target)
}

func seedTypedTargetAutoScope(as *db.AssetStore, taskID int64, kind, target string) error {
	if as == nil || taskID <= 0 {
		return nil
	}
	target = strings.TrimSpace(target)
	switch kind {
	case "ip":
		return as.AddAutoScope(taskID, "ip", "", "", target)
	case "url":
		rawURL := target
		if !strings.Contains(rawURL, "://") {
			rawURL = "http://" + rawURL
		}
		scopeIP := ""
		if u, err := url.Parse(rawURL); err == nil && net.ParseIP(u.Hostname()) != nil {
			scopeIP = u.Hostname()
		}
		return as.AddAutoScope(taskID, "service", "", rawURL, scopeIP)
	case "domain":
		d := db.DomainKey(target)
		if d == "" {
			return nil
		}
		_, isApex := db.RootDomain(d)
		scopeKind := "subdomain"
		if isApex {
			scopeKind = "root_domain"
		}
		return as.AddAutoScope(taskID, scopeKind, d, "", "")
	}
	return nil
}

func (s *Server) recordTargetAuthorizationDecision(t *Task, taskID int64) {
	meta := map[string]any{
		"decision_source": "recipe",
		"recipe_id":       "typed-scope",
		"phase":           "scope",
		"kind":            db.ApprovalTargetAuthorization,
		"note":            scopeAuthorizationNote,
		"llm_calls":       0,
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, db.Activity{
		Worker: "recipe", Kind: db.ApprovalTargetAuthorization,
		Summary:  fmt.Sprintf("Scope recorded ROE for task %d: %s", taskID, scopeAuthorizationNote),
		Metadata: raw,
	})
}
