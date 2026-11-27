package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"forge/db"
	"forge/internal/norma/llm"
)

// VerifierMaxTokens matches the deterministic T6 verifier-role budget.
const VerifierMaxTokens = 4096

// VerifierToolAllowlist documents the only evidence surfaces a verifier may
// inspect. The verifier itself receives snapshots, facts, and the finding in
// its prompt and never receives executable tools.
var VerifierToolAllowlist = []string{"stored_finding", "task_facts", "traffic_snapshots"}

type VerificationDecision struct {
	Verdict   string `json:"verdict"`
	Rationale string `json:"rationale"`
}

// VerifyFinding is intentionally prose-only: it makes one bounded completion
// request with no tools, so it cannot reach a target, shell, or network tool.
func VerifyFinding(ctx context.Context, provider llm.Provider, finding *db.DBFinding, facts []string, traffic *db.FindingTraffic) (VerificationDecision, error) {
	if provider == nil || finding == nil {
		return VerificationDecision{}, fmt.Errorf("verifier is unavailable")
	}
	payload, _ := json.Marshal(struct {
		Finding *db.DBFinding      `json:"finding"`
		Facts   []string           `json:"task_facts"`
		Traffic *db.FindingTraffic `json:"traffic_snapshots"`
	}{finding, facts, traffic})
	msg, _, _, err := provider.Complete(ctx, llm.CompletionRequest{
		System:    []string{"You are a read-only finding verifier. Inspect only the supplied stored evidence. Reply with JSON: {\"verdict\":\"confirmed\"|\"rejected\",\"rationale\":\"...\"}. Do not call tools or suggest network actions."},
		Messages:  []llm.Message{llm.UserText(string(payload))},
		MaxTokens: VerifierMaxTokens,
	})
	if err != nil {
		return VerificationDecision{}, err
	}
	var decision VerificationDecision
	if err := json.Unmarshal([]byte(msg.Text()), &decision); err != nil {
		return VerificationDecision{}, fmt.Errorf("invalid verifier response: %w", err)
	}
	decision.Verdict = strings.TrimSpace(decision.Verdict)
	decision.Rationale = strings.TrimSpace(decision.Rationale)
	if decision.Verdict != db.VerdictConfirmed && decision.Verdict != db.VerdictRejected || decision.Rationale == "" {
		return VerificationDecision{}, fmt.Errorf("invalid verifier decision")
	}
	return decision, nil
}

// RunVerifier preserves a queued finding on every provider or parsing failure.
// The caller may retry later; scans never wait for or depend on this result.
func RunVerifier(ctx context.Context, store *db.DB, provider llm.Provider, findingID int64, facts []string) error {
	if store == nil {
		return fmt.Errorf("verifier store is unavailable")
	}
	finding, err := store.GetFinding(findingID)
	if err != nil || finding == nil {
		if err != nil {
			return err
		}
		return fmt.Errorf("finding not found")
	}
	traffic, err := store.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return err
	}
	decision, err := VerifyFinding(ctx, provider, finding, facts, traffic)
	if err != nil {
		return err
	}
	return store.SetFindingVerification(findingID, decision.Verdict, decision.Rationale, "completed")
}
