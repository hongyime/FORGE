package rules

import (
	"strings"
	"testing"
)

// TestSeededRulesLoadWithValidMeta proves every shipped rule loads and its
// scheduling metadata is within the documented ranges. Later capability tickets
// set explicit metadata (e.g. shell-mode-select), so this no longer asserts that
// every seeded rule uses the defaults; defaults-on-omission is covered below.
func TestSeededRulesLoadWithValidMeta(t *testing.T) {
	set, err := LoadDir(".")
	if err != nil {
		t.Fatalf("load seeded rules: %v", err)
	}
	rules := set.Rules()
	if len(rules) == 0 {
		t.Fatal("no seeded rules loaded")
	}
	for _, r := range rules {
		if err := r.Meta.Validate(); err != nil {
			t.Errorf("rule %s metadata invalid: %v", r.ID, err)
		}
		if r.Noise < 0 || r.Noise > 5 {
			t.Errorf("rule %s noise = %d, want 0..5", r.ID, r.Noise)
		}
		if r.Entry == "" {
			t.Errorf("rule %s entry is empty, want a validated value", r.ID)
		}
	}
}

// TestSeededRulesDefaultMetaWhenOmitted preserves the ticket-2 contract: a rule
// that omits the metadata keys gets the documented defaults.
func TestSeededRulesDefaultMetaWhenOmitted(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "plain.yaml", `id: plain-rule
action: {tool: Read, params: {read_only: true}}
priority: 5
`)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	r := set.Rules()[0]
	if r.Noise != 3 {
		t.Errorf("noise = %d, want default 3", r.Noise)
	}
	if r.Entry != "none" {
		t.Errorf("entry = %q, want default none", r.Entry)
	}
	if !r.Reversible {
		t.Error("reversible = false, want default true")
	}
	if len(r.Produces) != 0 || len(r.Preconditions) != 0 {
		t.Errorf("produces/preconditions = %v/%v, want empty", r.Produces, r.Preconditions)
	}
}

func TestRuleMetadataOverrideRoundTrip(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "meta.yaml", `id: meta-rule
action: {tool: Read, params: {read_only: true}}
priority: 5
noise: 0
entry: admin
produces: [creds, foothold]
reversible: false
preconditions: [valid-credential]
`)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	r := set.Rules()[0]
	if r.Noise != 0 {
		t.Errorf("noise = %d, want explicit 0", r.Noise)
	}
	if r.Entry != "admin" {
		t.Errorf("entry = %q, want admin", r.Entry)
	}
	if len(r.Produces) != 2 || r.Produces[0] != "creds" || r.Produces[1] != "foothold" {
		t.Errorf("produces = %v, want [creds foothold]", r.Produces)
	}
	if r.Reversible {
		t.Error("reversible = true, want explicit false")
	}
	if len(r.Preconditions) != 1 || r.Preconditions[0] != "valid-credential" {
		t.Errorf("preconditions = %v, want [valid-credential]", r.Preconditions)
	}
}

func TestRuleMetadataValidation(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		want   string
		wantID bool
	}{
		{
			name:   "noise too high",
			body:   "id: meta-rule\naction: {tool: Read, params: {read_only: true}}\nnoise: 6\n",
			want:   "noise 6 out of range 0..5",
			wantID: true,
		},
		{
			name:   "noise negative",
			body:   "id: meta-rule\naction: {tool: Read, params: {read_only: true}}\nnoise: -1\n",
			want:   "noise -1 out of range 0..5",
			wantID: true,
		},
		{
			name:   "unknown entry",
			body:   "id: meta-rule\naction: {tool: Read, params: {read_only: true}}\nentry: bogus\n",
			want:   `unknown entry "bogus"`,
			wantID: true,
		},
		{
			name:   "unknown produces",
			body:   "id: meta-rule\naction: {tool: Read, params: {read_only: true}}\nproduces: [creds, bogus]\n",
			want:   `unknown produces value "bogus"`,
			wantID: true,
		},
		{
			name: "unknown metadata key stays strict",
			body: "id: meta-rule\naction: {tool: Read, params: {read_only: true}}\nnoize: 1\n",
			want: "field noize not found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRule(t, dir, "r.yaml", tc.body)
			_, err := LoadDir(dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadDir err=%v, want substring %q", err, tc.want)
			}
			if tc.wantID && !strings.Contains(err.Error(), `"meta-rule"`) {
				t.Fatalf("LoadDir err=%v, want the rule id", err)
			}
		})
	}
}
