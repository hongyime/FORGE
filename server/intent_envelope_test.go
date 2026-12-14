package server

import (
	"strings"
	"testing"
)

func validTestEnvelope() *IntentEnvelope {
	return &IntentEnvelope{
		Version:         1,
		TaskRef:         "task:7",
		IntentRef:       "intent:11",
		Source:          "rule",
		RuleID:          "web-service-enumeration",
		TargetRefSHA256: TargetRefHash(7, []int64{3, 1, 2}),
		Capability:      "tool:WebFetch",
		Args:            map[string]string{"read_only": "true"},
		EvidenceRefs:    []string{"rule:web-service-enumeration"},
		IdempotencyKey:  "rule-intent:7:web-service-enumeration",
	}
}

func TestIntentEnvelopeAllowStableHash(t *testing.T) {
	env := validTestEnvelope()
	decision, reason, hash, raw := ValidateIntentEnvelope(env, EnvelopePolicy{TaskRef: "task:7"})
	if decision != "allow" || reason != "ok" {
		t.Fatalf("decision=%s reason=%s, want allow/ok", decision, reason)
	}
	if len(hash) != 64 || len(raw) == 0 {
		t.Fatalf("hash/raw = %q/%d", hash, len(raw))
	}
	// Construction order must not affect the canonical hash.
	env2 := validTestEnvelope()
	env2.TargetRefSHA256 = TargetRefHash(7, []int64{1, 2, 3})
	_, _, hash2, _ := ValidateIntentEnvelope(env2, EnvelopePolicy{TaskRef: "task:7"})
	if hash != hash2 {
		t.Fatalf("canonical hash unstable: %s vs %s", hash, hash2)
	}
	// Target order in the anchor list is canonicalized too.
	if TargetRefHash(7, []int64{3, 1, 2}) != TargetRefHash(7, []int64{1, 2, 3}) {
		t.Fatal("TargetRefHash not order-stable")
	}
}

func TestIntentEnvelopeDenials(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(e *IntentEnvelope)
		policy EnvelopePolicy
		reason string
	}{
		{"capability", func(e *IntentEnvelope) { e.Capability = "tool:BashRm" }, EnvelopePolicy{}, "capability_not_allowed"},
		{"arg", func(e *IntentEnvelope) { e.Args["command"] = "rm -rf /" }, EnvelopePolicy{ArgKeys: map[string]bool{"read_only": true}}, "args_not_allowed"},
		{"evidence", func(e *IntentEnvelope) { e.EvidenceRefs = nil }, EnvelopePolicy{}, "missing_evidence"},
		{"target-ref", func(e *IntentEnvelope) { e.TargetRefSHA256 = "not-a-hash" }, EnvelopePolicy{}, "bad_target_ref"},
		{"scope", func(e *IntentEnvelope) {}, EnvelopePolicy{TargetRefSHA256: TargetRefHash(7, []int64{99})}, "out_of_scope"},
		{"task-binding", func(e *IntentEnvelope) {}, EnvelopePolicy{TaskRef: "task:8"}, "task_binding"},
		{"url", func(e *IntentEnvelope) { e.TargetURL = "ftp://synthetic.example/x" }, EnvelopePolicy{}, "bad_url"},
		{"version", func(e *IntentEnvelope) { e.Version = 2 }, EnvelopePolicy{}, "bad_version"},
		{"source", func(e *IntentEnvelope) { e.Source = "model" }, EnvelopePolicy{}, "bad_source"},
		{"injection-capability", func(e *IntentEnvelope) { e.Capability = "tool:WebFetch; rm" }, EnvelopePolicy{}, "capability_not_allowed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validTestEnvelope()
			tc.mutate(env)
			decision, reason, _, _ := ValidateIntentEnvelope(env, tc.policy)
			if decision != "deny" || reason != tc.reason {
				t.Fatalf("decision=%s reason=%s, want deny/%s", decision, reason, tc.reason)
			}
		})
	}
}

func TestIntentEnvelopeStrictDecode(t *testing.T) {
	if _, err := DecodeIntentEnvelopeJSON([]byte(`{"version":1,"unknown_field":true}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := DecodeIntentEnvelopeJSON([]byte(`{"version":1} {"version":1}`)); err == nil {
		t.Fatal("trailing data accepted")
	}
	env := validTestEnvelope()
	_, _, _, raw := ValidateIntentEnvelope(env, EnvelopePolicy{})
	got, err := DecodeIntentEnvelopeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Capability != env.Capability || !strings.Contains(string(raw), "web-service-enumeration") {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}
