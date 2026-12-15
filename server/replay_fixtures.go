package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
)

// ReplayFixture is one synthetic, redacted deterministic-replay record (P3).
// Fixtures carry only labels and content hashes -- never real targets, URLs,
// credentials, commands, bodies, local paths, or provider output.
type ReplayFixture struct {
	FixtureID        string   `json:"fixture_id"`
	RedactionVersion int      `json:"redaction_version"`
	Provenance       string   `json:"provenance"`
	RecipeSHA256     string   `json:"recipe_sha256,omitempty"`
	RulesetSHA256    string   `json:"ruleset_sha256"`
	InputSHA256      string   `json:"input_sha256"`
	ExpectedOutcome  string   `json:"expected_outcome"`
	ExpectedEvents   []string `json:"expected_events"`
}

var replayOutcomes = map[string]bool{
	"promoted": true, "no_op": true, "quarantined": true, "failed": true,
	"succeeded": true, "cancelled": true, "planner_disabled": true,
	"completed": true, "skipped": true, "blocked": true,
	"matched": true, "denied": true, "miss": true, "expired": true,
}

var replayEventTypes = map[string]bool{
	"run_started": true, "sync_claimed": true, "source_fetched": true,
	"bundle_validated": true, "bundle_promoted": true, "bundle_quarantined": true,
	"rule_decided": true, "intent_validated": true, "planner_reserved": true,
	"planner_settled": true, "phase_entered": true, "phase_terminal": true,
	"worker_dispatched": true, "tool_terminal": true, "finding_recorded": true,
	"report_terminal": true, "run_terminal": true, "telemetry_degraded": true,
}

// Forbidden-pattern denylist for replay fixtures (P3): any hit fails closed.
var replayForbidden = []*regexp.Regexp{
	regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`), // any IPv4 literal
	regexp.MustCompile(`(?i)https?://`),
	regexp.MustCompile(`(?i)(/home/|/users/|/root/|/private/|/var/folders/)`),
	regexp.MustCompile(`(?i)(bearer\s|password|passwd|secret|cookie|api[_-]?key|access[_-]?token|BEGIN .*PRIVATE KEY)`),
	regexp.MustCompile(`\b(sk-[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}|ghp_[A-Za-z0-9]{8,})`),
	regexp.MustCompile(`(?i)["']command["']\s*:`),
}

// LoadReplayFixtures strictly decodes a fixture array file.
func LoadReplayFixtures(path string) ([]ReplayFixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var fixtures []ReplayFixture
	if err := dec.Decode(&fixtures); err != nil {
		return nil, fmt.Errorf("replay fixtures: %w", err)
	}
	return fixtures, nil
}

// ValidateReplayFixture fails closed on schema violations or any forbidden
// (non-synthetic) content pattern.
func ValidateReplayFixture(fx ReplayFixture) error {
	if fx.RedactionVersion != 1 {
		return fmt.Errorf("fixture %s: redaction_version must be 1", fx.FixtureID)
	}
	if fx.Provenance != "synthetic" {
		return fmt.Errorf("fixture %s: provenance must be synthetic", fx.FixtureID)
	}
	if !kebabFixtureRe.MatchString(fx.FixtureID) {
		return fmt.Errorf("fixture %q: id must be kebab-case", fx.FixtureID)
	}
	if fx.RecipeSHA256 != "" && !hex64Re.MatchString(fx.RecipeSHA256) {
		return fmt.Errorf("fixture %s: recipe_sha256 must be 64-hex", fx.FixtureID)
	}
	if !hex64Re.MatchString(fx.RulesetSHA256) || !hex64Re.MatchString(fx.InputSHA256) {
		return fmt.Errorf("fixture %s: ruleset/input sha256 must be 64-hex", fx.FixtureID)
	}
	if !replayOutcomes[fx.ExpectedOutcome] {
		return fmt.Errorf("fixture %s: unknown expected_outcome %q", fx.FixtureID, fx.ExpectedOutcome)
	}
	if len(fx.ExpectedEvents) == 0 {
		return fmt.Errorf("fixture %s: expected_events empty", fx.FixtureID)
	}
	for _, e := range fx.ExpectedEvents {
		if !replayEventTypes[e] {
			return fmt.Errorf("fixture %s: unknown expected event %q", fx.FixtureID, e)
		}
	}
	raw, err := json.Marshal(fx)
	if err != nil {
		return err
	}
	for _, re := range replayForbidden {
		if re.Match(raw) {
			return fmt.Errorf("fixture %s: forbidden non-synthetic content pattern %q", fx.FixtureID, re.String())
		}
	}
	return nil
}

var kebabFixtureRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// ReplayFixtureDigests runs the deterministic replay spike (R1) for one
// fixture: pure canonicalization of the expected outcome, event sequence,
// and pinned hashes. It performs no network, subprocess, database, or model
// calls by construction -- the function takes no I/O handles.
func ReplayFixtureDigest(fx ReplayFixture) (string, []string, error) {
	if err := ValidateReplayFixture(fx); err != nil {
		return "", nil, err
	}
	canonical := struct {
		Outcome string   `json:"expected_outcome"`
		Events  []string `json:"expected_events"`
		Ruleset string   `json:"ruleset_sha256"`
		Input   string   `json:"input_sha256"`
		Recipe  string   `json:"recipe_sha256,omitempty"`
	}{
		Outcome: fx.ExpectedOutcome, Events: fx.ExpectedEvents,
		Ruleset: fx.RulesetSHA256, Input: fx.InputSHA256, Recipe: fx.RecipeSHA256,
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), append([]string(nil), fx.ExpectedEvents...), nil
}
