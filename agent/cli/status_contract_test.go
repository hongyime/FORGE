package cli

import (
	"os"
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

func TestDiscoveryCacheKeyIsolatesCredentialStamp(t *testing.T) {
	first := discoveryCacheKey{name: "claude", credStamp: "1:10"}
	discoveryCachePut(first, Discovery{Name: "claude", Verified: true})
	if _, ok := discoveryCacheGet(discoveryCacheKey{name: "claude", credStamp: "2:10"}); ok {
		t.Fatal("cached readiness survived a credential-file change")
	}
	if _, ok := discoveryCacheGet(first); !ok {
		t.Fatal("same-credential cache row missing")
	}
}

func TestFileStampTracksContentChanges(t *testing.T) {
	path := t.TempDir() + "/creds.json"
	if err := os.WriteFile(path, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := fileStamp(path)
	if err := os.WriteFile(path, []byte("bb"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fileStamp(path) == before {
		t.Fatal("file stamp did not change after a credential write")
	}
	if fileStamp("") != "" {
		t.Fatal("empty path must have an empty stamp")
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
