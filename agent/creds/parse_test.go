package creds

import "testing"

func TestParseOpenCodeAuthAttributesNestedProvider(t *testing.T) {
	c := &collector{home: t.TempDir()}
	c.parseContent(".local/share/opencode/auth.json", "auth.json", kindCLIConfig, "opencode",
		[]byte(`{"deepseek":{"type":"api","key":"sk-abc123"},"unknown":{"key":"not-a-provider-key"}}`))

	if len(c.cands) != 1 {
		t.Fatalf("candidates = %+v, want exactly the deepseek key", c.cands)
	}
	if c.cands[0].provider != "deepseek" || c.cands[0].value != "sk-abc123" {
		t.Fatalf("candidate = %+v, want deepseek/sk-abc123", c.cands[0])
	}
}

func TestHarnessTreesCoverKnownHarnesses(t *testing.T) {
	want := []string{
		"hermes", "kiro-cli", "arkcli", "cursor", "cline", "windsurf",
		"continue", "zed", "goose", "openhands", "amp", "crush", "qwen", "droid",
	}
	got := make(map[string]bool, len(harnessTrees))
	seen := make(map[string]bool, len(harnessTrees))
	for _, tree := range harnessTrees {
		got[tree.provider] = true
		if seen[tree.rel] {
			t.Errorf("duplicate harness path %q", tree.rel)
		}
		seen[tree.rel] = true
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("harness %q has no credential path in the discovery catalog", name)
		}
	}
}
