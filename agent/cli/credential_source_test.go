package cli

import "testing"

func TestCredentialSourceRejectsWrongAdapterAndUnbound(t *testing.T) {
	m := CredentialManifest{Sources: []CredentialSource{{ID: "codex-main", Adapter: "codex", Path: "/run/forge/codex/auth.json"}}}
	if _, _, err := m.ResolveCredentialSource("unbound", "codex"); err == nil {
		t.Fatal("unbound source was accepted")
	}
	if _, _, err := m.ResolveCredentialSource("codex-main", "claude"); err == nil {
		t.Fatal("cross-adapter source was accepted")
	}
}
