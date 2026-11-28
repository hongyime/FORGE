package db

// Hunt-loop feedback (Wave 8 / T24): the paths that carry fresh hunt output
// back into the graph the next planner round reads.
//
//   - findDuplicateFindingTx makes report_finding idempotent: a finding already
//     recorded under the same task/exploration with the same identity fields is
//     returned instead of inserted twice (so findings_total and the planner's
//     finding_list never show the same finding twice).
//   - RecordCredentialProfileSignal writes a MASKED "an AI-capable profile became
//     available" fact + activity into a task's exploration graph. Callers pass
//     only the already-masked hint and the non-secret profile metadata; the raw
//     credential never enters this file's inputs, the payload, or the activity.
//   - MaskedLLMProfileSignals exposes the currently usable profiles (name, format,
//     model, last-4 hint, active flag) for graph_overview. It never selects the
//     api_key column.

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// The dedupe key for a reported finding is: within one exploration, two reports
// of the same vulnerability class + display name + severity + summary are the
// same finding. TaskID is cross-checked too when the caller supplies one (the
// standalone findings table outlives task deletion).
func findDuplicateFindingTx(tx *sql.Tx, in RecordFindingInput) (findingID, nodeID int64, err error) {
	var taskID *int64
	err = tx.QueryRow(`
		SELECT f.id, f.node_id, f.task_id
		FROM findings f
		JOIN exploration_nodes n ON n.id = f.node_id
		WHERE n.exploration_id = $1
		  AND f.vulnclass = $2
		  AND COALESCE(f.name, '') = $3
		  AND f.severity = $4
		  AND f.summary = $5
		ORDER BY f.id
		LIMIT 1`,
		in.ExplorationID, in.VulnClass, in.Name, in.Severity, in.Summary,
	).Scan(&findingID, &nodeID, &taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	if in.TaskID > 0 && (taskID == nil || *taskID != in.TaskID) {
		return 0, 0, nil
	}
	return findingID, nodeID, nil
}

// maskedHintValue confines a credential hint to the persisted "...last4" shape.
// SaveProfile already stores that form; re-masking at the sink is defense in
// depth so a legacy row or a mistaken caller can never put a raw key into the
// graph, prompt, or activity.
func maskedHintValue(hint string) string {
	r := []rune(strings.TrimSpace(hint))
	if len(r) <= 8 {
		return string(r)
	}
	return "..." + string(r[len(r)-4:])
}

// MaskedProfileSignal is the safe, prompt-visible shape of an LLM profile: no
// api_key, only the last-4 hint already persisted for the UI.
type MaskedProfileSignal struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
	KeyHint  string `json:"key_hint,omitempty"`
	Active   bool   `json:"active,omitempty"`
}

// MaskedLLMProfileSignals lists the profiles a hunt could actually use: HTTP
// profiles that hold a credential, plus CLI profiles whose credential lives in
// the local CLI account. The query deliberately never selects api_key.
func (s *ExplorationStore) MaskedLLMProfileSignals() ([]MaskedProfileSignal, error) {
	rows, err := s.db.Query(`
		SELECT name, format, model, COALESCE(api_key_hint, ''), COALESCE(is_default, false)
		FROM llm_profiles
		WHERE COALESCE(kind, 'http') = 'cli' OR COALESCE(api_key, '') <> ''
		ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MaskedProfileSignal, 0, 8)
	for rows.Next() {
		var p MaskedProfileSignal
		if err := rows.Scan(&p.Name, &p.Provider, &p.Model, &p.KeyHint, &p.Active); err != nil {
			return nil, err
		}
		p.KeyHint = maskedHintValue(p.KeyHint)
		out = append(out, p)
	}
	return out, rows.Err()
}

// RecordCredentialProfileSignal writes the masked "new AI-capable profile"
// signal into this exploration: a fact (so it appears in graph_overview's
// recent_facts every round) plus an activity (so the hunt trace shows when the
// credential became usable). hint MUST already be masked by the caller; the raw
// credential must never be passed here.
func (s *ExplorationStore) RecordCredentialProfileSignal(profileName, provider, hint string) (int64, error) {
	profileName = strings.TrimSpace(profileName)
	provider = strings.TrimSpace(provider)
	hint = maskedHintValue(hint)
	if profileName == "" {
		return 0, errors.New("credential profile signal requires a profile name")
	}
	summary := "new AI-capable LLM profile available: " + profileName
	if provider != "" || hint != "" {
		var extra []string
		if provider != "" {
			extra = append(extra, "provider="+provider)
		}
		if hint != "" {
			extra = append(extra, "key hint="+hint)
		}
		summary += " (" + strings.Join(extra, ", ") + ")"
	}
	payload := map[string]any{
		"summary":      summary,
		"confidence":   "observed",
		"signal":       "ai_credential",
		"profile_name": profileName,
		"provider":     provider,
	}
	if hint != "" {
		payload["key_hint"] = hint
	}
	id, err := s.AddNode(KindFact, payload, 6, "confirmed", "creds", nil)
	if err != nil {
		return 0, err
	}
	detail := fmt.Sprintf("masked credential-profile signal for %q; the raw key is stored only in llm_profiles", profileName)
	if _, err := s.AppendActivity(Activity{
		NodeID:  &id,
		Worker:  "creds",
		Kind:    "text",
		Summary: summary,
		Detail:  detail,
	}); err != nil {
		return id, err
	}
	return id, nil
}
