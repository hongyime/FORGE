package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"forge/agent/rules"
)

// IntentEnvelope is the strict, versioned worker-dispatch contract (H1).
// Model output is input, never authority: an envelope is revalidated
// deterministically against policy immediately before dispatch, and a deny
// creates zero tool invocations. Only safe references and hashes are carried;
// raw targets, commands, and provider output never enter the envelope.
type IntentEnvelope struct {
	Version         int               `json:"version"`
	RunID           string            `json:"run_id,omitempty"`
	TaskRef         string            `json:"task_ref"`
	IntentRef       string            `json:"intent_ref"`
	Source          string            `json:"source"` // rule|planner
	RuleID          string            `json:"rule_id,omitempty"`
	PromptVersion   string            `json:"prompt_version,omitempty"`
	TargetRefSHA256 string            `json:"target_ref_sha256"`
	TargetURL       string            `json:"target_url,omitempty"`
	Capability      string            `json:"capability"` // tool:<name>|skill:<name>
	Args            map[string]string `json:"args,omitempty"`
	EvidenceRefs    []string          `json:"evidence_refs,omitempty"`
	ReservationRef  string            `json:"reservation_ref,omitempty"`
	IdempotencyKey  string            `json:"idempotency_key"`
}

// EnvelopePolicy is the deterministic revalidation authority for an envelope.
// A nil Capabilities map applies the generic gate (read-only tools and
// kebab-case skills); a nil ArgKeys map applies structural bounds only.
type EnvelopePolicy struct {
	Capabilities    map[string]bool
	ArgKeys         map[string]bool
	TaskRef         string
	TargetRefSHA256 string
}

var (
	kebabEnvelopeRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	hex64Re         = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// DecodeIntentEnvelopeJSON strictly decodes one envelope: unknown fields and
// trailing data are rejected before any validation runs.
func DecodeIntentEnvelopeJSON(raw []byte) (*IntentEnvelope, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var env IntentEnvelope
	if err := dec.Decode(&env); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("intent envelope: trailing data")
	}
	return &env, nil
}

// CanonicalIntentEnvelope returns the stable serialized form and its SHA-256.
// Evidence refs are sorted; JSON map encoding sorts arg keys, so equal
// envelopes always hash identically regardless of construction order.
func CanonicalIntentEnvelope(env *IntentEnvelope) ([]byte, string, error) {
	cp := *env
	cp.EvidenceRefs = append([]string(nil), env.EvidenceRefs...)
	sort.Strings(cp.EvidenceRefs)
	raw, err := json.Marshal(&cp)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

// ValidateIntentEnvelope applies deterministic policy and returns
// ("allow"|"deny", stable reason, canonical hash, canonical JSON). A deny
// must stop dispatch before any tool invocation.
func ValidateIntentEnvelope(env *IntentEnvelope, policy EnvelopePolicy) (string, string, string, []byte) {
	deny := func(reason string) (string, string, string, []byte) {
		raw, hash, _ := CanonicalIntentEnvelope(env)
		return "deny", reason, hash, raw
	}
	if env == nil || env.Version != 1 {
		return deny("bad_version")
	}
	if env.Source != "rule" && env.Source != "planner" {
		return deny("bad_source")
	}
	if strings.TrimSpace(env.TaskRef) == "" || strings.TrimSpace(env.IntentRef) == "" || strings.TrimSpace(env.IdempotencyKey) == "" {
		return deny("missing_binding")
	}
	if policy.TaskRef != "" && env.TaskRef != policy.TaskRef {
		return deny("task_binding")
	}
	if !hex64Re.MatchString(env.TargetRefSHA256) {
		return deny("bad_target_ref")
	}
	if policy.TargetRefSHA256 != "" && env.TargetRefSHA256 != policy.TargetRefSHA256 {
		return deny("out_of_scope")
	}
	if env.TargetURL != "" {
		u, err := url.Parse(env.TargetURL)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return deny("bad_url")
		}
	}
	if !capabilityAllowed(env.Capability, policy.Capabilities) {
		return deny("capability_not_allowed")
	}
	if len(env.Args) > 32 {
		return deny("args_not_allowed")
	}
	for k, v := range env.Args {
		if policy.ArgKeys != nil && !policy.ArgKeys[k] {
			return deny("args_not_allowed")
		}
		if len(k) > 64 || len(v) > 500 || strings.ContainsAny(v, "\r\n") {
			return deny("args_not_allowed")
		}
	}
	if len(env.EvidenceRefs) == 0 {
		return deny("missing_evidence")
	}
	for _, ref := range env.EvidenceRefs {
		if strings.TrimSpace(ref) == "" || len(ref) > 160 {
			return deny("missing_evidence")
		}
	}
	if env.RunID != "" && (len(env.RunID) < 8 || len(env.RunID) > 96) {
		return deny("bad_run_binding")
	}
	raw, hash, err := CanonicalIntentEnvelope(env)
	if err != nil {
		return "deny", "bad_version", "", nil
	}
	return "allow", "ok", hash, raw
}

func capabilityAllowed(capability string, allowlist map[string]bool) bool {
	if allowlist != nil {
		return allowlist[capability]
	}
	kind, name, ok := strings.Cut(capability, ":")
	if !ok || name == "" {
		return false
	}
	switch kind {
	case "tool":
		return rules.ReadOnlyToolName(name)
	case "skill":
		return kebabEnvelopeRe.MatchString(name)
	}
	return false
}

// TargetRefHash binds an envelope to its task + sorted anchor asset IDs
// without carrying raw targets.
func TargetRefHash(taskID int64, assetIDs []int64) string {
	ids := append([]int64(nil), assetIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("%d", id)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("task:%d|assets:%s", taskID, strings.Join(parts, ","))))
	return hex.EncodeToString(sum[:])
}

func stringifyEnvelopeParams(params map[string]any) map[string]string {
	if len(params) == 0 {
		return nil
	}
	out := make(map[string]string, len(params))
	for k, v := range params {
		s := fmt.Sprintf("%v", v)
		if len(s) > 500 {
			s = s[:500]
		}
		out[k] = s
	}
	return out
}
