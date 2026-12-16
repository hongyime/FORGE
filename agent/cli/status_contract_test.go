package cli

import (
	"strings"
	"testing"
)

func TestKiroAuthFromWhoami(t *testing.T) {
	cases := []struct {
		name       string
		out        string
		ok         bool
		apiKeyEnv  bool
		wantStatus string
		wantType   string
	}{
		{"signed out", `{"account":null}`, false, false, "unauthenticated", ""},
		{"api key account", `{"accountType":"ApiKey"}`, true, false, "authenticated", "api_key"},
		{"api key env", `{"accountType":"BuilderId"}`, true, true, "authenticated", "api_key"},
		{"account with email", `{"accountType":"BuilderId","email":"dev@example.com"}`, true, false, "authenticated", "oauth"},
		{"identity center block", "{\"accountType\":\"Enterprise\"}\nProfile: prod\nRegion: us-east-1", true, false, "authenticated", "oauth"},
		{"no account fields", `{"account":null}`, true, false, "unknown", ""},
		{"garbage", `nonsense`, true, false, "unknown", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth := authStateFromOutcome(kiroAuthFromWhoami(tc.out, tc.ok, tc.apiKeyEnv))
			if auth.Status != tc.wantStatus || auth.Type != tc.wantType {
				t.Fatalf("auth = %+v, want status %q type %q", auth, tc.wantStatus, tc.wantType)
			}
			if strings.Contains(auth.Label, "dev@example.com") {
				t.Fatalf("account label leaks the raw email: %q", auth.Label)
			}
		})
	}
}

func TestDiscoveryCacheKeyIsolatesProfiles(t *testing.T) {
	first := discoveryCacheKey{name: "claude", profileID: 91001, sourceID: "claude-main"}
	discoveryCachePut(first, Discovery{Name: "claude", Verified: true})
	if _, ok := discoveryCacheGet(discoveryCacheKey{name: "claude", profileID: 91002, sourceID: "claude-main"}); ok {
		t.Fatal("readiness cache leaked across profile ids")
	}
	if _, ok := discoveryCacheGet(discoveryCacheKey{name: "claude", profileID: 91001, sourceID: "other-source"}); ok {
		t.Fatal("readiness cache leaked across credential sources")
	}
	row, ok := discoveryCacheGet(first)
	if !ok || !row.Verified {
		t.Fatal("same-instance cache row missing")
	}
}
