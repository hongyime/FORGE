package creds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"forge/config"
)

const (
	fakeClaudeKey = "sk-ant-api03-FAKEfixture000111222333444555666777888999"
	fakeOtherKey  = "sk-proj-FAKEfixture999888777666555444333222111000"
	fakeNPMToken  = "npm_FAKEfixture000111222333444555666777888999000"
	fakeBrowserPW = "browser-fixture-pw-000111222333444555666777"
)

func writeFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir fixture: %v", err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
}

func fixtureHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	writeFixture(t, filepath.Join(home, ".claude.json"), `{"apiKey":"`+fakeClaudeKey+`"}`)
	writeFixture(t, filepath.Join(home, ".env"),
		"ANTHROPIC_API_KEY="+fakeClaudeKey+"\nOPENAI_API_KEY="+fakeOtherKey+"\n")
	writeFixture(t, filepath.Join(home, ".npmrc"), "//registry.npmjs.org/:_authToken="+fakeNPMToken+"\n")
	writeFixture(t, filepath.Join(home, ".config"), "not a directory\n")
	return home
}

func findingBySource(t *testing.T, rep Report, source string) Finding {
	t.Helper()
	for _, f := range rep.Findings {
		if f.Source == source {
			return f
		}
	}
	t.Fatalf("no finding for source %q", source)
	return Finding{}
}

func TestCredsConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	writeFixture(t, cfg, `{}`)
	t.Setenv("FORGE_CONFIG", cfg)

	previous := config.CurrentCredentialSettings
	config.CurrentCredentialSettings = nil
	t.Cleanup(func() { config.CurrentCredentialSettings = previous })

	if !config.CredentialsDiscoveryEnabled() {
		t.Fatal("discovery must default to enabled when nothing is configured")
	}
	if !config.BrowserCredentialsConsent() {
		t.Fatal("browser consent must default to enabled when nothing is configured")
	}

	writeFixture(t, cfg, `{"credentials_discovery_enabled":false}`)
	if config.CredentialsDiscoveryEnabled() {
		t.Fatal("an explicit false must disable discovery")
	}
	if !config.BrowserCredentialsConsent() {
		t.Fatal("browser consent must stay enabled when only discovery is disabled")
	}

	writeFixture(t, cfg, `{"credentials_discovery_enabled":false,"credentials_browser_consent":false}`)
	if config.BrowserCredentialsConsent() {
		t.Fatal("an explicit false must disable browser consent")
	}

	config.CurrentCredentialSettings = func() (*bool, *bool) {
		discovery, consent := false, false
		return &discovery, &consent
	}
	if config.CredentialsDiscoveryEnabled() {
		t.Fatal("runtime settings must override the config file when consulted")
	}
	config.CurrentCredentialSettings = func() (*bool, *bool) {
		discovery, consent := true, true
		return &discovery, &consent
	}
	if !config.BrowserCredentialsConsent() {
		t.Fatal("runtime settings must supply browser consent when consulted")
	}
}

func TestCredsDiscoverMasksAndDedupes(t *testing.T) {
	home := fixtureHome(t)
	rep, err := Discover(context.Background(), Options{
		EnableCLIFiles: true,
		EnableEnvFiles: true,
		HomeDir:        home,
	})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	if rep.Scanned != 4 || rep.Found != 3 || rep.Deduped != 1 {
		t.Fatalf("counts: scanned=%d found=%d deduped=%d, want 4/3/1", rep.Scanned, rep.Found, rep.Deduped)
	}
	if len(rep.Findings) != 3 {
		t.Fatalf("findings=%d, want 3", len(rep.Findings))
	}

	claude := findingBySource(t, rep, ".claude.json")
	wantHint := fakeClaudeKey[:4] + "..." + fakeClaudeKey[len(fakeClaudeKey)-4:] +
		fmt.Sprintf(" (len=%d)", len(fakeClaudeKey))
	if claude.Hint != wantHint {
		t.Fatalf("claude hint=%q, want %q", claude.Hint, wantHint)
	}
	if claude.Kind != kindCLIConfig || claude.Provider != "claude" {
		t.Fatalf("claude kind/provider = %q/%q", claude.Kind, claude.Provider)
	}

	sum := sha256.Sum256([]byte(fakeOtherKey))
	wantHash := hex.EncodeToString(sum[:])[:hashChars]
	other := findingBySource(t, rep, ".env")
	if other.ValueHash != wantHash {
		t.Fatalf("value hash=%q, want %q", other.ValueHash, wantHash)
	}
	if npm := findingBySource(t, rep, ".npmrc"); npm.Provider != "npm" {
		t.Fatalf("npm provider=%q", npm.Provider)
	}

	blob, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	dump := string(blob) + fmt.Sprintf("%+v", rep)
	for _, raw := range []string{fakeClaudeKey, fakeOtherKey, fakeNPMToken} {
		if strings.Contains(dump, raw) {
			t.Fatalf("raw secret leaked into serialized report (len=%d)", len(raw))
		}
		if middle := raw[4 : len(raw)-4]; strings.Contains(dump, middle) {
			t.Fatalf("raw secret body leaked into serialized report (len=%d)", len(middle))
		}
	}

	again, err := Discover(context.Background(), Options{EnableCLIFiles: true, EnableEnvFiles: true, HomeDir: home})
	if err != nil {
		t.Fatalf("second discover: %v", err)
	}
	if !reflect.DeepEqual(rep, again) {
		t.Fatal("discovery is not stable across identical runs")
	}
}

func TestCredsDiscoverErrorsAreSanitized(t *testing.T) {
	home := fixtureHome(t)

	// A synthetic PathError carries the absolute path an os call would report.
	// noteFailure must strip it before the message can reach the Report.
	probe := &collector{home: home}
	probe.noteFailure(".env", &fs.PathError{Op: "open", Path: filepath.Join(home, ".env"), Err: fs.ErrPermission})
	probe.noteFailure(".npmrc", &fs.PathError{Op: "open", Path: filepath.Join(home, ".npmrc"), Err: errors.New("boom")})
	probe.noteFailure(".netrc", &fs.PathError{Op: "open", Path: filepath.Join(home, ".netrc"), Err: fs.ErrNotExist})
	sanitized := probe.report()
	if len(sanitized.Errors) != 2 {
		t.Fatalf("sanitized errors=%v, want 2", sanitized.Errors)
	}
	if sanitized.Errors[0] != ".env: permission denied" || sanitized.Errors[1] != ".npmrc: read failed" {
		t.Fatalf("unexpected sanitized errors: %v", sanitized.Errors)
	}

	rep, err := Discover(context.Background(), Options{EnableCLIFiles: true, EnableEnvFiles: true, HomeDir: home})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	joined := strings.Join(append(rep.Errors, sanitized.Errors...), "\n")
	if strings.Contains(joined, home) || strings.Contains(joined, filepath.Clean(home)) {
		t.Fatalf("error note leaked the absolute home path: %s", joined)
	}
	for _, raw := range []string{fakeClaudeKey, fakeOtherKey, fakeNPMToken} {
		if strings.Contains(joined, raw) {
			t.Fatal("error note leaked a secret")
		}
	}
}

func TestCredsDiscoverAllStagesOff(t *testing.T) {
	home := fixtureHome(t)
	rep, err := Discover(context.Background(), Options{HomeDir: home})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if rep.Scanned != 0 || rep.Found != 0 || rep.Deduped != 0 || len(rep.Findings) != 0 || len(rep.Errors) != 0 {
		t.Fatalf("stages-off report is not empty: %+v", rep)
	}
	blob, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(blob), `"findings":[]`) || !strings.Contains(string(blob), `"errors":[]`) {
		t.Fatalf("empty report must serialize as arrays, got %s", blob)
	}
}

func TestCredentialPathGuardsAndFileClassification(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "safe"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := safeJoin(home, "safe"); err != nil || got != filepath.Join(home, "safe") {
		t.Fatalf("safeJoin = %q, %v", got, err)
	}
	for _, rel := range []string{"", ".", "../outside"} {
		if _, err := safeJoin(home, rel); !errors.Is(err, errPathRejected) {
			t.Fatalf("unsafe path %q accepted: %v", rel, err)
		}
	}
	if err := os.Symlink(filepath.Join(home, "safe"), filepath.Join(home, "link")); err == nil {
		if _, err := safeJoin(home, "link"); !errors.Is(err, errPathRejected) {
			t.Fatalf("symlink accepted: %v", err)
		}
	}
	if !allowedTreeFile("AUTH.JSON") || allowedTreeFile("payload.exe") || !skipDir("NODE_MODULES") || skipDir("config") {
		t.Fatal("file classification changed")
	}
	if !looksText([]byte("plain")) || looksText([]byte{'a', 0, 'b'}) {
		t.Fatal("text detection changed")
	}
}
