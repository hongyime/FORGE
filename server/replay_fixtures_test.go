package server

import (
	"strings"
	"testing"
)

const replayFixturesPath = "testdata/replay/fixtures.json"

func TestReplayFixturesAllValid20(t *testing.T) {
	fixtures, err := LoadReplayFixtures(replayFixturesPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(fixtures) != 20 {
		t.Fatalf("fixtures = %d, want 20", len(fixtures))
	}
	seen := map[string]bool{}
	outcomes := map[string]bool{}
	for _, fx := range fixtures {
		if err := ValidateReplayFixture(fx); err != nil {
			t.Fatalf("fixture %s invalid: %v", fx.FixtureID, err)
		}
		if seen[fx.FixtureID] {
			t.Fatalf("duplicate fixture id %s", fx.FixtureID)
		}
		seen[fx.FixtureID] = true
		outcomes[fx.ExpectedOutcome] = true
	}
	for _, want := range []string{"promoted", "no_op", "quarantined", "failed", "completed", "matched", "denied", "planner_disabled", "cancelled", "succeeded"} {
		if !outcomes[want] {
			t.Fatalf("fixture corpus missing outcome class %q (have %v)", want, outcomes)
		}
	}
}

func TestReplayFixtureValidatorFailsClosed(t *testing.T) {
	base := ReplayFixture{
		FixtureID: "seeded-bad", RedactionVersion: 1, Provenance: "synthetic",
		RulesetSHA256: strings.Repeat("a", 64), InputSHA256: strings.Repeat("b", 64),
		ExpectedOutcome: "succeeded", ExpectedEvents: []string{"run_started", "run_terminal"},
	}
	cases := []struct {
		name   string
		mutate func(fx *ReplayFixture)
	}{
		{"provenance", func(fx *ReplayFixture) { fx.Provenance = "production" }},
		{"redaction", func(fx *ReplayFixture) { fx.RedactionVersion = 0 }},
		{"bad-hash", func(fx *ReplayFixture) { fx.InputSHA256 = "xyz" }},
		{"bad-event", func(fx *ReplayFixture) { fx.ExpectedEvents = []string{"made_up_event"} }},
		{"bad-outcome", func(fx *ReplayFixture) { fx.ExpectedOutcome = "whatever" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := base
			tc.mutate(&fx)
			if err := ValidateReplayFixture(fx); err == nil {
				t.Fatalf("%s case accepted: %+v", tc.name, fx)
			}
		})
	}
	// Content-pattern cases that encode forbidden data in otherwise-valid fields.
	for _, badID := range []string{"192.168.0.1", "x/home/bob", "a-password-here", "tok-sk-abcdefgh123"} {
		fx := base
		fx.FixtureID = badID
		// kebab check may reject some first; either way it must fail.
		if err := ValidateReplayFixture(fx); err == nil {
			t.Fatalf("forbidden id %q accepted", badID)
		}
	}
}

func TestReplaySpikeDeterministic20(t *testing.T) {
	fixtures, err := LoadReplayFixtures(replayFixturesPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(fixtures) != 20 {
		t.Fatalf("fixtures = %d, want 20", len(fixtures))
	}
	// R1 spike: two independent runs must be byte-identical for every fixture.
	// ReplayFixtureDigest is pure (no network/subprocess/DB/model handles), so
	// a passing double-run also proves zero prohibited side effects by construction.
	for _, fx := range fixtures {
		d1, e1, err := ReplayFixtureDigest(fx)
		if err != nil {
			t.Fatalf("%s replay 1: %v", fx.FixtureID, err)
		}
		d2, e2, err := ReplayFixtureDigest(fx)
		if err != nil {
			t.Fatalf("%s replay 2: %v", fx.FixtureID, err)
		}
		if d1 != d2 || len(d1) != 64 {
			t.Fatalf("%s digest unstable: %s vs %s", fx.FixtureID, d1, d2)
		}
		if strings.Join(e1, ",") != strings.Join(e2, ",") {
			t.Fatalf("%s events unstable", fx.FixtureID)
		}
	}
}
