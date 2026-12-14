package server

import (
	"testing"

	"forge/agent/rules"
)

// Fuzz targets are pure: no network, subprocess, wall-clock, or shared
// scheduler state. Bounded maintenance runs use -fuzztime=60s -parallel=2.

func FuzzIntentEnvelopeDecode(f *testing.F) {
	f.Add([]byte(`{"version":1,"task_ref":"task:1","intent_ref":"intent:1","source":"rule","target_ref_sha256":"` +
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
		`","capability":"tool:WebFetch","evidence_refs":["rule:x"],"idempotency_key":"k"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		env, err := DecodeIntentEnvelopeJSON(raw)
		if err != nil {
			return
		}
		decision, _, _, _ := ValidateIntentEnvelope(env, EnvelopePolicy{})
		if decision != "allow" && decision != "deny" {
			t.Fatalf("decision = %q", decision)
		}
		_, _, _ = CanonicalIntentEnvelope(env)
	})
}

func FuzzRuleDispositionInput(f *testing.F) {
	f.Add("scan the host")
	f.Add("")
	f.Add("  Mixed\u00a0Case\tInput  ")
	f.Fuzz(func(t *testing.T, input string) {
		disp := DecideRules(nil, rules.State{}, input)
		if disp.Disposition != "miss" {
			t.Fatalf("nil ruleset disposition = %q, want miss", disp.Disposition)
		}
		if len(disp.InputSHA256) != 64 || len(disp.RulesetSHA256) != 64 {
			t.Fatalf("hashes malformed: %+v", disp)
		}
		again := DecideRules(nil, rules.State{}, input)
		if again.InputSHA256 != disp.InputSHA256 {
			t.Fatal("input hash unstable")
		}
	})
}

func FuzzNormalizeGoalInput(f *testing.F) {
	f.Add("  Hello   WORLD ")
	f.Fuzz(func(t *testing.T, s string) {
		out := NormalizeGoalInput(s)
		if NormalizeGoalInput(out) != out {
			t.Fatalf("normalize not idempotent: %q -> %q", s, out)
		}
	})
}
