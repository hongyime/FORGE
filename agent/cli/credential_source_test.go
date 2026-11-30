package cli

import (
	"reflect"
	"testing"
)

func TestCredentialSourceRejectsWrongAdapterAndUnbound(t *testing.T) {
	m := CredentialManifest{Sources: []CredentialSource{{ID: "codex-main", Adapter: "codex", Path: "/run/forge/codex/auth.json"}}}
	if _, _, err := m.ResolveCredentialSource("unbound", "codex"); err == nil {
		t.Fatal("unbound source was accepted")
	}
	if _, _, err := m.ResolveCredentialSource("codex-main", "claude"); err == nil {
		t.Fatal("cross-adapter source was accepted")
	}
}

func TestCredentialSourceEnvironmentIsAdapterOwned(t *testing.T) {
	cases := []struct{ adapter, path, want string }{
		{"codex", "/run/codex/auth.json", "CODEX_HOME=/run/codex"},
		{"claude", "/run/claude/.claude.json", "HOME=/run/claude"},
		{"opencode", "/run/open/opencode/auth.json", "XDG_DATA_HOME=/run/open"},
		{"agy", "/run/agy/.gemini/antigravity-cli/settings.json", "HOME=/run/agy"},
		{"gemini", "/run/gemini/.gemini/oauth_creds.json", "HOME=/run/gemini"},
		{"pi", "/run/pi/.pi/agent", "HOME=/run/pi"},
		{"copilot", "/run/copilot/gh/hosts.yml", "XDG_CONFIG_HOME=/run/copilot"},
		{"kiro-cli", "/run/kiro/.local/share/kiro-cli/data.sqlite3", "HOME=/run/kiro"},
	}
	for _, tc := range cases {
		env, ok := credentialEnv(tc.adapter, tc.path)
		if !ok || len(env) != 1 || env[0] != tc.want {
			t.Errorf("credentialEnv(%q) = %v, %v; want %q", tc.adapter, env, ok, tc.want)
		}
	}
}

func TestAgyNativeSessionEnvironmentIsNarrow(t *testing.T) {
	env := appendAgyNativeSessionEnv([]string{"PATH=/bin"}, []string{
		"DISPLAY=:0", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", "XDG_RUNTIME_DIR=/run/user/1000", "OPENAI_API_KEY=secret",
	})
	if got, want := env, []string{"PATH=/bin", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus", "XDG_RUNTIME_DIR=/run/user/1000"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("AgY session env = %v, want %v", got, want)
	}
}
