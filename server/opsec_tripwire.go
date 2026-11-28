package server

import (
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"

	"forge/agent/recipes"
	"forge/config"
	"forge/db"
)

// OPSEC signal containment (H10): every positive signal -- honeytoken name,
// honeypot fingerprint, sandbox marker, too-clean environment -- becomes a
// tripwire hit through the same RecordTripwireSuspect flow. The finding and the
// fact node both carry the redacted evidence that fired it.

const maxOpsecSignals = 32

// OpsecSignal is one positive signal with safe, persistable evidence.
type OpsecSignal struct {
	Kind     string `json:"kind"`
	Evidence string `json:"evidence"`
}

// OpsecAssessment is the aggregate verdict of one opsec check. Each positive
// verdict becomes an independent tripwire hit, so a run that sees both a
// honeytoken and a honeypot fingerprint halts and then excludes the asset.
type OpsecAssessment struct {
	Host        string
	Honeytoken  HoneytokenVerdict
	Service     HoneypotVerdict
	Environment HoneypotVerdict
}

func (a OpsecAssessment) signals() []OpsecSignal {
	var out []OpsecSignal
	if a.Honeytoken.Suspect && !a.Honeytoken.AllowRead {
		if ev := redactOpsecEvidence(a.Honeytoken.Evidence()); ev != "" {
			out = append(out, OpsecSignal{Kind: "honeytoken", Evidence: ev})
		}
	}
	if a.Service.Suspect {
		if ev := redactOpsecEvidence(a.Service.Evidence()); ev != "" {
			out = append(out, OpsecSignal{Kind: "honeypot", Evidence: ev})
		}
	}
	if a.Environment.Suspect {
		if ev := redactOpsecEvidence(a.Environment.Evidence()); ev != "" {
			out = append(out, OpsecSignal{Kind: "too_clean", Evidence: ev})
		}
	}
	return out
}

// redactOpsecEvidence removes raw credentials before evidence reaches a fact or
// a finding. It keeps the surrounding observation text.
func redactOpsecEvidence(in string) string {
	out := opsecPrivateKey.ReplaceAllString(in, "<redacted-private-key>")
	out = opsecAWSKey.ReplaceAllString(out, "<redacted-aws-key>")
	return opsecSecretAssignment.ReplaceAllString(out, "$1=<redacted>")
}

var (
	opsecPrivateKey       = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	opsecAWSKey           = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	opsecSecretAssignment = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
)

// RecordOpsecAssessment records one tripwire hit per positive signal and
// returns each result. Evidence is accumulated before the first call so the
// single finding lists every signal that triggered it.
func (e *Engine) RecordOpsecAssessment(t *Task, assetID int64, a OpsecAssessment) ([]db.TripwireResult, error) {
	return e.recordOpsecSignals(t, assetID, a.Host, "opsec", a.signals())
}

func (e *Engine) recordOpsecSignals(t *Task, assetID int64, source, worker string, signals []OpsecSignal) ([]db.TripwireResult, error) {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil || t.Store == nil {
		return nil, fmt.Errorf("opsec tripwire: task persistence unavailable")
	}
	if assetID <= 0 {
		return nil, fmt.Errorf("opsec tripwire: asset id is required")
	}
	taskID, ok := taskIDInt(t)
	if !ok {
		return nil, fmt.Errorf("opsec tripwire: task id %q is not numeric", t.ID)
	}
	signals = uniqueOpsecSignals(signals)
	if len(signals) == 0 {
		return nil, nil
	}
	evidence := make([]string, 0, len(signals))
	kinds := make([]string, 0, len(signals))
	for _, sig := range signals {
		evidence = append(evidence, sig.Evidence)
		kinds = append(kinds, sig.Kind)
	}
	reason := redactOpsecEvidence("OPSEC tripwire: " + strings.Join(evidence, "; "))
	source = orUnknown(source)

	results := make([]db.TripwireResult, 0, len(signals))
	for _, sig := range signals {
		payload := map[string]any{
			"summary":          reason,
			"kind":             "observation",
			"tripwire_suspect": true,
			"signal":           sig.Kind,
			"evidence":         evidence,
			"source":           source,
		}
		nodeID, err := t.Store.AddNode(db.KindFact, payload, 5, "confirmed", "opsec", []int64{assetID})
		if err != nil {
			log.Printf("[opsec] task %s: record tripwire fact: %v", t.ID, err)
		}
		result, err := e.m.pg.RecordTripwireSuspect(db.TripwireSuspectRequest{
			TaskID: taskID, AssetID: assetID, NodeID: nodeID, Reason: reason,
			Config: db.TripwireConfig{SuspectThreshold: config.TripwireSuspectThreshold()},
		})
		if err != nil {
			return results, fmt.Errorf("opsec tripwire: asset %d: %w", assetID, err)
		}
		results = append(results, result)
		e.emitOpsecTripwire(t, source, worker, assetID, sig, kinds, evidence, result)
	}
	return results, nil
}

func (e *Engine) emitOpsecTripwire(t *Task, source, worker string, assetID int64, sig OpsecSignal, kinds, evidence []string, result db.TripwireResult) {
	meta, _ := json.Marshal(map[string]any{
		"decision_source": "guard",
		"kind":            "tripwire",
		"source":          source,
		"asset_id":        assetID,
		"asset_state":     result.State,
		"hits":            result.Hits,
		"changed":         result.Changed,
		"finding_id":      result.FindingID,
		"signal":          sig.Kind,
		"signals":         kinds,
		"evidence":        evidence,
	})
	summary := fmt.Sprintf("Opsec signal in %s: asset %d now %s", source, assetID, result.State)
	if sig.Kind == "sandbox" || containsKind(kinds, "sandbox") {
		summary = fmt.Sprintf("Sandbox signal in %s: asset %d now %s", source, assetID, result.State)
	}
	e.emitActivity(t, db.Activity{
		Worker:   worker,
		Kind:     "tripwire",
		Summary:  summary,
		Metadata: meta,
	})
}

func containsKind(kinds []string, want string) bool {
	for _, kind := range kinds {
		if kind == want {
			return true
		}
	}
	return false
}

// containOpsecSignals is the recipe path: it records the run's signals and
// reports the first result.
func (e *Engine) containOpsecSignals(t *Task, asset *db.Asset, source string, signals []OpsecSignal) (db.TripwireResult, bool) {
	if asset == nil {
		return db.TripwireResult{}, false
	}
	results, err := e.recordOpsecSignals(t, asset.ID, source, "recipe", signals)
	if err != nil || len(results) == 0 {
		return db.TripwireResult{}, false
	}
	return results[0], true
}

// recipeOpsecSignals reads the deterministic markers recipe steps emit and the
// known honeypot banners a step may print. Only fixed markers and known banner
// strings are persisted, so arbitrary output (and any credential in it) never
// reaches a finding.
func recipeOpsecSignals(res recipes.Result) []OpsecSignal {
	markers := []struct {
		marker string
		kind   string
	}{
		{"sandbox_detected=yes", "sandbox"},
		{"honeypot_detected=yes", "honeypot"},
		{"honeytoken_detected=yes", "honeytoken"},
		{"too_clean=yes", "too_clean"},
		{"reputation_listed=yes", "reputation"},
	}
	var out []OpsecSignal
	for _, step := range res.Steps {
		lower := strings.ToLower(step.Output)
		for _, m := range markers {
			if strings.Contains(lower, m.marker) {
				out = append(out, OpsecSignal{Kind: m.kind, Evidence: m.marker})
			}
		}
		for _, banner := range cowrieSSHFingerprints {
			if strings.Contains(lower, banner) {
				out = append(out, OpsecSignal{Kind: "honeypot", Evidence: "Cowrie/Kippo SSH fingerprint " + banner})
			}
		}
	}
	return out
}

func uniqueOpsecSignals(in []OpsecSignal) []OpsecSignal {
	seen := map[string]bool{}
	out := make([]OpsecSignal, 0, len(in))
	for _, sig := range in {
		kind := strings.TrimSpace(sig.Kind)
		evidence := strings.TrimSpace(redactOpsecEvidence(sig.Evidence))
		if kind == "" || evidence == "" {
			continue
		}
		key := kind + "\x00" + evidence
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, OpsecSignal{Kind: kind, Evidence: evidence})
		if len(out) >= maxOpsecSignals {
			break
		}
	}
	return out
}
