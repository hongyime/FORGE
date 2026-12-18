package cli

import (
	"fmt"
	"os"
	"path/filepath"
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
func TestParseAuthProviders(t *testing.T) {
	names, ok := parseAuthProviders([]byte(`{"openai":{"type":"api"},"anthropic":{"type":"oauth"}}`))
	if !ok || len(names) != 2 || names[0] != "anthropic" || names[1] != "openai" {
		t.Fatalf("names=%v ok=%v", names, ok)
	}
	if _, ok := parseAuthProviders([]byte(`not json`)); ok {
		t.Fatal("invalid JSON accepted")
	}
	if names, ok := parseAuthProviders([]byte(`{}`)); !ok || len(names) != 0 {
		t.Fatalf("empty store = %v %v", names, ok)
	}
}

func TestPiAuthFileStatus(t *testing.T) {
	dir := t.TempDir()
	if got := piAuthFileStatus(dir); got.definitive || got.loggedIn {
		t.Fatalf("missing store = %+v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(`{"anthropic":{"type":"oauth"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := piAuthFileStatus(dir)
	if !got.definitive || !got.loggedIn || !strings.Contains(got.accountHint, "anthropic") {
		t.Fatalf("store = %+v", got)
	}
}

func TestOpenCodeAuthFileStatus(t *testing.T) {
	dir := t.TempDir()
	if _, ok := opencodeAuthFileStatus(dir); ok {
		t.Fatal("a directory must not be read as an auth file")
	}
	path := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(path, []byte(`{"opencode":{"type":"api"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, ok := opencodeAuthFileStatus(path)
	if !ok || !out.loggedIn || !strings.Contains(out.accountHint, "opencode") {
		t.Fatalf("out=%+v ok=%v", out, ok)
	}
}

func TestManifestSourceSelectionByID(t *testing.T) {
	dir := t.TempDir()
	manifest := fmt.Sprintf(`{"sources":[
		{"id":"claude-main","adapter":"claude","path":%q},
		{"id":"claude-work","adapter":"claude","path":%q}]}`, dir+"/main/.claude.json", dir+"/work/.claude.json")
	path := dir + "/manifest.json"
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORGE_CLI_CREDENTIAL_MANIFEST", path)

	if src, ok := manifestSource("claude", ""); !ok || src.ID != "claude-main" {
		t.Fatalf("default source = %+v %v", src, ok)
	}
	if src, ok := manifestSource("claude", "claude-work"); !ok || src.ID != "claude-work" {
		t.Fatalf("selected source = %+v %v", src, ok)
	}
	if _, ok := manifestSource("codex", "claude-work"); ok {
		t.Fatal("a source was accepted for the wrong adapter")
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
