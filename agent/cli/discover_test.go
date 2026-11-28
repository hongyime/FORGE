package cli

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func discoverSeamFor(t *testing.T, names ...string) (discoverySeam, string) {
	t.Helper()
	exe := testExePath(t)
	home := t.TempDir()
	paths := make(map[string]string, len(names))
	for _, n := range names {
		paths[n] = exe
	}
	return discoverySeam{exePaths: paths, codexHome: home, homeDir: t.TempDir()}, home
}

func discoveryRow(t *testing.T, rows []Discovery, name string) Discovery {
	t.Helper()
	for _, r := range rows {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("%s missing from discovery report (%d rows)", name, len(rows))
	return Discovery{}
}

func readDiscoverLog(t *testing.T, home string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, fakeDiscoverLog))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read discover log: %v", err)
	}
	s := strings.TrimRight(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func callsLogExists(t *testing.T, home string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(home, fakeLogName))
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("stat calls log: %v", err)
	}
	return err == nil
}

// TestDiscoverCandidatesDeterministic pins the candidate universe: every
// adapter, codex, the unsupported CLIs and the documented extended list, in
// sorted duplicate-free order -- and the report preserves that order.
func TestDiscoverCandidatesDeterministic(t *testing.T) {
	names := discoveryCandidates()
	if !sort.StringsAreSorted(names) {
		t.Fatalf("candidates not sorted: %v", names)
	}
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if seen[n] {
			t.Fatalf("duplicate candidate %q", n)
		}
		seen[n] = true
	}
	for _, want := range []string{
		"codex", "claude", "gemini", "opencode", "pi", "agy", "copilot",
		"cursor-agent", "aider", "goose", "qwen", "gh", "ollama",
	} {
		if !seen[want] {
			t.Fatalf("candidate %q missing from %v", want, names)
		}
	}

	rows := discoverWith(context.Background(), DiscoverOptions{}, discoverySeam{exePaths: map[string]string{}, homeDir: t.TempDir()})
	got := make([]string, 0, len(rows))
	for _, r := range rows {
		got = append(got, r.Name)
	}
	if !reflect.DeepEqual(got, names) {
		t.Fatalf("report order %v want %v", got, names)
	}
}

// TestDiscoverPresentKnownCLI proves one installed adapter is reported present,
// supported and version-parsed, with readiness withheld on the default path.
func TestDiscoverPresentKnownCLI(t *testing.T) {
	seam, _ := discoverSeamFor(t, "claude")
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{}, seam), "claude")
	if !r.Present || !r.Supported || !r.KnownAdapter {
		t.Fatalf("claude row: %+v", r)
	}
	if r.Ready || r.Verified {
		t.Fatalf("deep=0 must not verify readiness: %+v", r)
	}
	if r.Configured || r.NeedsProbe {
		t.Fatalf("no config fixture must stay unconfigured: %+v", r)
	}
	if r.Version != "claude 2.0.14" {
		t.Fatalf("version=%q", r.Version)
	}
	if r.Path == "" || !strings.Contains(r.Hint, "deep=1") {
		t.Fatalf("path/hint: %+v", r)
	}
	t.Logf("claude present=%v supported=%v configured=%v verified=%v needs_probe=%v version=%q hint=%q", r.Present, r.Supported, r.Configured, r.Verified, r.NeedsProbe, r.Version, r.Hint)
}

// TestDiscoverAbsentCLIHint proves an unresolved candidate is reported absent
// with an actionable hint rather than silently dropped.
func TestDiscoverAbsentCLIHint(t *testing.T) {
	rows := discoverWith(context.Background(), DiscoverOptions{}, discoverySeam{exePaths: map[string]string{}, homeDir: t.TempDir()})
	if len(rows) == 0 {
		t.Fatal("empty report")
	}
	for _, r := range rows {
		if r.Present || r.Supported || r.Ready || r.Configured || r.Verified || r.NeedsProbe {
			t.Fatalf("%s must be absent: %+v", r.Name, r)
		}
		if r.Path != "" || !strings.Contains(r.Hint, "not found in PATH") {
			t.Fatalf("%s hint/path: %+v", r.Name, r)
		}
	}
	t.Logf("absent row: name=%s present=%v supported=%v hint=%q", rows[0].Name, rows[0].Present, rows[0].Supported, rows[0].Hint)
}

// TestDiscoverUnknownPresentCLI proves a present CLI with no adapter and no
// unsupported-probe entry stays visible as unadapted instead of pretending to
// be routable.
func TestDiscoverUnknownPresentCLI(t *testing.T) {
	seam, _ := discoverSeamFor(t, "qwen")
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{}, seam), "qwen")
	if !r.Present || r.KnownAdapter || r.Supported || r.Ready {
		t.Fatalf("qwen row: %+v", r)
	}
	if r.Version != "qwen 0.42.1" || !strings.Contains(r.Hint, "not adapted by FORGE") {
		t.Fatalf("version/hint: %+v", r)
	}
	t.Logf("qwen present=%v known_adapter=%v supported=%v version=%q hint=%q", r.Present, r.KnownAdapter, r.Supported, r.Version, r.Hint)
}

// TestDiscoverDefaultMakesNoModelTurn is the zero-turn proof: the fake logs
// every non-turn invocation, and the exec/turn log must stay empty.
func TestDiscoverDefaultMakesNoModelTurn(t *testing.T) {
	seam, home := discoverSeamFor(t, "claude")
	discoverWith(context.Background(), DiscoverOptions{}, seam)
	if got := readDiscoverLog(t, home); !reflect.DeepEqual(got, []string{"--version"}) {
		t.Fatalf("invocations=%v want only --version", got)
	}
	if callsLogExists(t, home) {
		t.Fatal("deep=false attempted a turn invocation")
	}
	t.Logf("deep=false child invocations=%v calls.log present=%v", readDiscoverLog(t, home), callsLogExists(t, home))
}

// TestDiscoverDeepCodexFillsReadiness proves deep=1 fills readiness through the
// cheap status ladder while codex still spends no model turn (version + login
// status only).
func TestDiscoverDeepCodexFillsReadiness(t *testing.T) {
	seam, home := discoverSeamFor(t, "codex")
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "codex")
	if !r.Present || !r.Supported || !r.Ready || r.Version != "codex-cli 0.42.1" {
		t.Fatalf("codex deep row: %+v", r)
	}
	if !r.Configured || !r.Verified || r.NeedsProbe {
		t.Fatalf("codex must be configured+verified: %+v", r)
	}
	if r.Hint != "" || r.Remediation != "" {
		t.Fatalf("ready codex must not carry a hint/remediation: %+v", r)
	}
	want := []string{"--version", "login status"}
	if got := readDiscoverLog(t, home); !reflect.DeepEqual(got, want) {
		t.Fatalf("invocations=%v want %v", got, want)
	}
	if callsLogExists(t, home) {
		t.Fatal("codex readiness must never run a model turn")
	}
	t.Logf("codex configured=%v verified=%v invocations=%v calls.log present=%v", r.Configured, r.Verified, readDiscoverLog(t, home), callsLogExists(t, home))
}
