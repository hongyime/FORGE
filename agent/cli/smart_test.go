package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func smartSeam(t *testing.T, names ...string) (discoverySeam, string, string) {
	t.Helper()
	exe := testExePath(t)
	paths := make(map[string]string, len(names))
	for _, n := range names {
		paths[n] = exe
	}
	markerDir, homeDir := t.TempDir(), t.TempDir()
	return discoverySeam{exePaths: paths, codexHome: markerDir, homeDir: homeDir}, markerDir, homeDir
}

func writeFixture(t *testing.T, root, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir fixture: %v", err)
	}
	if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
}

func writeMarker(t *testing.T, root, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte("1"), 0o644); err != nil {
		t.Fatalf("write marker: %v", err)
	}
}

func readLog(t *testing.T, root, name string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read %s: %v", name, err)
	}
	s := strings.TrimRight(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// TestSmartPS1ShimResolvesToNodeTarget proves a PowerShell npm shim is no
// longer discarded: its embedded .js entry is run as `node <js> --version`.
func TestSmartPS1ShimResolvesToNodeTarget(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; shim-to-node resolution needs a runtime")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "entry.js"), []byte(`console.log("claude 1.2.3")`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "claude.ps1")
	body := `$basedir=Split-Path $MyInvocation.MyCommand.Definition -Parent` + "\n" +
		`& "$basedir/node$exe" "$basedir/entry.js" $args` + "\n"
	if err := os.WriteFile(shim, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	seam := discoverySeam{exePaths: map[string]string{"claude": shim}, codexHome: t.TempDir(), homeDir: t.TempDir()}
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{}, seam), "claude")
	if !r.Present || !r.Supported || r.Version != "claude 1.2.3" {
		t.Fatalf("ps1 shim row: %+v", r)
	}
	if !strings.EqualFold(r.Path, node) || r.ResolvedFrom != shim {
		t.Fatalf("resolved exe=%q from=%q want node=%q shim=%q", r.Path, r.ResolvedFrom, node, shim)
	}
	t.Logf("ps1 shim present=%v supported=%v version=%q exe=%q", r.Present, r.Supported, r.Version, filepath.Base(r.Path))
}

// TestSmartCmdShimResolvesToNodeTarget is the cmd/bat twin of the ps1 case.
func TestSmartCmdShimResolvesToNodeTarget(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; shim-to-node resolution needs a runtime")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "entry.js"), []byte(`console.log("gemini 9.9.9")`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(dir, "gemini.cmd")
	body := "@ECHO off\r\n\"%dp0%\\entry.js\" %*\r\n"
	if err := os.WriteFile(shim, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	seam := discoverySeam{exePaths: map[string]string{"gemini": shim}, codexHome: t.TempDir(), homeDir: t.TempDir()}
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{}, seam), "gemini")
	if !r.Present || !r.Supported || r.Version != "gemini 9.9.9" {
		t.Fatalf("cmd shim row: %+v", r)
	}
	if !strings.EqualFold(r.Path, node) || r.ResolvedFrom != shim {
		t.Fatalf("resolved exe=%q from=%q", r.Path, r.ResolvedFrom)
	}
	t.Logf("cmd shim present=%v supported=%v version=%q exe=%q", r.Present, r.Supported, r.Version, filepath.Base(r.Path))
}

// TestSmartConfiguredVerifiedMatrix pins the three-way split requested by the
// owner: auth-material presence is not login, and a definitive logged-out
// answer is not "needs probe".
func TestSmartConfiguredVerifiedMatrix(t *testing.T) {
	t.Run("config_absent_status_logged_out", func(t *testing.T) {
		seam, marker, _ := smartSeam(t, "codex")
		writeMarker(t, marker, fakeLoggedOutMark)
		r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "codex")
		if !r.Present || r.Configured || r.Verified || r.Ready || r.NeedsProbe {
			t.Fatalf("logged-out row: %+v", r)
		}
		if r.Remediation != "run: codex login" {
			t.Fatalf("remediation=%q", r.Remediation)
		}
		t.Logf("logged-out: configured=%v verified=%v needs_probe=%v remediation=%q", r.Configured, r.Verified, r.NeedsProbe, r.Remediation)
	})

	t.Run("config_present_status_logged_in", func(t *testing.T) {
		seam, _, home := smartSeam(t, "codex")
		writeFixture(t, home, ".codex/auth.json")
		r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "codex")
		if !r.Configured || !r.Verified || !r.Ready || r.NeedsProbe {
			t.Fatalf("logged-in row: %+v", r)
		}
		if r.Remediation != "" || r.Hint != "" {
			t.Fatalf("verified row must be clean: %+v", r)
		}
		t.Logf("logged-in: configured=%v verified=%v needs_probe=%v", r.Configured, r.Verified, r.NeedsProbe)
	})

	t.Run("config_present_no_status_command", func(t *testing.T) {
		seam, _, home := smartSeam(t, "gemini")
		writeFixture(t, home, ".gemini/oauth_creds.json")
		r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "gemini")
		if !r.Configured || r.Verified || r.Ready || !r.NeedsProbe {
			t.Fatalf("gemini row: %+v", r)
		}
		if r.Remediation != "run: gemini" {
			t.Fatalf("remediation=%q", r.Remediation)
		}
		t.Logf("no-status CLI: configured=%v verified=%v needs_probe=%v remediation=%q", r.Configured, r.Verified, r.NeedsProbe, r.Remediation)
	})

	t.Run("claude_status_logged_out_is_definitive", func(t *testing.T) {
		seam, marker, home := smartSeam(t, "claude")
		writeFixture(t, home, ".claude.json")
		writeMarker(t, marker, fakeLoggedOutMark)
		r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "claude")
		if !r.Configured || r.Verified || r.NeedsProbe {
			t.Fatalf("claude logged-out row: %+v", r)
		}
		if r.Remediation != "run: claude" {
			t.Fatalf("remediation=%q", r.Remediation)
		}
		t.Logf("claude definitive logged-out: configured=%v verified=%v needs_probe=%v", r.Configured, r.Verified, r.NeedsProbe)
	})
}

// TestSmartHangingStatusBounded proves a hanging status command never blocks
// discovery: the statusTimeout bound fires and the row degrades to needs_probe.
func TestSmartHangingStatusBounded(t *testing.T) {
	seam, marker, home := smartSeam(t, "codex")
	writeFixture(t, home, ".codex/auth.json")
	writeMarker(t, marker, fakeHangStatusMark)
	start := time.Now()
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "codex")
	elapsed := time.Since(start)
	// Bound is statusTimeout plus a scheduling margin -- asserts the timeout
	// fired, independent of its exact configured value.
	if elapsed > statusTimeout+3*time.Second {
		t.Fatalf("hanging status was not bounded: %v (statusTimeout=%v)", elapsed, statusTimeout)
	}
	if !r.Configured || r.Verified || !r.NeedsProbe {
		t.Fatalf("hang row: %+v", r)
	}
	if !strings.Contains(r.ProbeNote, "timed out") {
		t.Fatalf("probe note must record the timeout: %q", r.ProbeNote)
	}
	t.Logf("hanging status bounded in %v: configured=%v verified=%v needs_probe=%v note=%q", elapsed.Round(time.Millisecond), r.Configured, r.Verified, r.NeedsProbe, r.ProbeNote)
}

// TestSmartDeepZeroSpawnsNoStatus is the zero-status proof: deep=0 runs only
// --version, never a status command.
func TestSmartDeepZeroSpawnsNoStatus(t *testing.T) {
	seam, marker, home := smartSeam(t, "claude")
	writeFixture(t, home, ".claude.json")
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{}, seam), "claude")
	if got := readLog(t, marker, fakeDiscoverLog); len(got) != 1 || got[0] != "--version" {
		t.Fatalf("deep=0 invocations=%v want only --version", got)
	}
	if !r.Configured || r.Verified || !r.NeedsProbe {
		t.Fatalf("deep=0 row: %+v", r)
	}
	t.Logf("deep=0 invocations=%v configured=%v verified=%v needs_probe=%v", readLog(t, marker, fakeDiscoverLog), r.Configured, r.Verified, r.NeedsProbe)
}

// TestSmartProbeSpendsOneTurnOnlyWhenConfigured pins the opt-in turn probe:
// one turn when configured, zero when not.
func TestSmartProbeSpendsOneTurnOnlyWhenConfigured(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		seam, marker, home := smartSeam(t, "claude")
		writeFixture(t, home, ".claude.json")
		writeMarker(t, marker, fakeClaudeUnknown)
		r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Probe: true}, seam), "claude")
		turns := readLog(t, marker, fakeTurnLog)
		if len(turns) != 1 {
			t.Fatalf("probe turns=%d want exactly 1 (%v)", len(turns), turns)
		}
		if !r.Verified || r.NeedsProbe || !strings.Contains(r.ProbeNote, "model-turn probe") {
			t.Fatalf("probe row: %+v", r)
		}
		t.Logf("probe=1 configured: turns=%d verified=%v note=%q", len(turns), r.Verified, r.ProbeNote)
	})

	t.Run("unconfigured", func(t *testing.T) {
		seam, marker, _ := smartSeam(t, "claude")
		writeMarker(t, marker, fakeClaudeUnknown)
		r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Probe: true}, seam), "claude")
		if turns := readLog(t, marker, fakeTurnLog); len(turns) != 0 {
			t.Fatalf("unconfigured probe spent %d turns (%v)", len(turns), turns)
		}
		if r.Verified || r.Configured {
			t.Fatalf("unconfigured probe row: %+v", r)
		}
		t.Logf("probe=1 unconfigured: turns=0 verified=%v remediation=%q", r.Verified, r.Remediation)
	})
}

// TestSmartUsableGuard proves the dispatch predicate refuses an unverified CLI
// and allows a verified one.
func TestSmartUsableGuard(t *testing.T) {
	seam, marker, home := smartSeam(t, "codex")
	writeFixture(t, home, ".codex/auth.json")

	good, ok := usableWith(Options{Adapter: "codex"}, seam)
	if !ok || !good.Usable() {
		t.Fatalf("verified CLI must be usable: %+v ok=%v", good, ok)
	}
	writeMarker(t, marker, fakeLoggedOutMark)
	bad, ok := usableWith(Options{Adapter: "codex"}, seam)
	if ok || bad.Usable() {
		t.Fatalf("unverified CLI must be refused: %+v ok=%v", bad, ok)
	}
	if bad.Remediation != "run: codex login" {
		t.Fatalf("refusal must carry remediation: %q", bad.Remediation)
	}
	t.Logf("guard verified=%v refused=%v remediation=%q", good.Usable(), !bad.Usable(), bad.Remediation)
}

// TestAgyUnprobedStaysNeedsProbe pins the ladder: a configured but unprobed
// agy reports needs_probe and never becomes dispatch-ready.
func TestAgyUnprobedStaysNeedsProbe(t *testing.T) {
	seam, marker, home := smartSeam(t, "agy")
	writeFixture(t, home, ".gemini/antigravity-cli")
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{}, seam), "agy")
	if !r.Present || !r.Supported || !r.Configured || r.Verified || r.Ready || !r.NeedsProbe {
		t.Fatalf("unprobed agy row: %+v", r)
	}
	if got := readLog(t, marker, fakeDiscoverLog); len(got) != 1 || got[0] != "--version" {
		t.Fatalf("deep=0 invocations=%v want only --version", got)
	}
	if callsLogExists(t, marker) {
		t.Fatal("unprobed agy must not run a model turn")
	}
	t.Logf("agy unprobed: present=%v configured=%v verified=%v needs_probe=%v invocations=%v", r.Present, r.Configured, r.Verified, r.NeedsProbe, readLog(t, marker, fakeDiscoverLog))
}

// TestAgyStatusProbeFlipsVerified proves `agy models` is the cheap login
// signal: deep=1 flips verified with no model turn, and the provider gate then
// accepts the adapter.
func TestAgyStatusProbeFlipsVerified(t *testing.T) {
	seam, marker, home := smartSeam(t, "agy")
	writeFixture(t, home, ".gemini/antigravity-cli")
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "agy")
	if !r.Present || !r.Supported || !r.Configured || !r.Verified || !r.Ready || r.NeedsProbe {
		t.Fatalf("probed agy row: %+v", r)
	}
	if r.Remediation != "" || r.Hint != "" {
		t.Fatalf("verified agy must be clean: %+v", r)
	}
	if got := readLog(t, marker, fakeDiscoverLog); len(got) != 2 || got[1] != "models" {
		t.Fatalf("deep=1 invocations=%v want --version then models", got)
	}
	if callsLogExists(t, marker) {
		t.Fatal("agy status check must never run a model turn")
	}
	usable, ok := usableWith(Options{Adapter: "agy"}, seam)
	if !ok || !usable.Usable() {
		t.Fatalf("verified agy must pass the provider gate: %+v ok=%v", usable, ok)
	}
	t.Logf("agy probed: verified=%v usable=%v invocations=%v turns=%v", r.Verified, usable.Usable(), readLog(t, marker, fakeDiscoverLog), callsLogExists(t, marker))
}

// TestAgyLoggedOutIsDefinitiveRefusal proves a failed `agy models` is a
// definitive logged-out answer, not a "needs probe" limbo.
func TestAgyLoggedOutIsDefinitiveRefusal(t *testing.T) {
	seam, marker, home := smartSeam(t, "agy")
	writeFixture(t, home, ".gemini/antigravity-cli")
	writeMarker(t, marker, fakeLoggedOutMark)
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "agy")
	if !r.Configured || r.Verified || r.Ready || r.NeedsProbe {
		t.Fatalf("logged-out agy row: %+v", r)
	}
	if r.Remediation != "run: agy" {
		t.Fatalf("remediation=%q", r.Remediation)
	}
	usable, ok := usableWith(Options{Adapter: "agy"}, seam)
	if ok || usable.Usable() {
		t.Fatalf("logged-out agy must be refused: %+v ok=%v", usable, ok)
	}
	t.Logf("agy logged out: verified=%v needs_probe=%v remediation=%q", r.Verified, r.NeedsProbe, r.Remediation)
}

// TestArkcliAdapterNotAdaptedSurface proves arkcli stays owner-visible with an
// explicit not-adapted reason instead of appearing routable.
func TestArkcliAdapterNotAdaptedSurface(t *testing.T) {
	seam, marker, _ := smartSeam(t, "arkcli")
	r := discoveryRow(t, discoverWith(context.Background(), DiscoverOptions{Deep: 1}, seam), "arkcli")
	if !r.Present || !r.KnownAdapter || r.Supported || r.Verified || r.Ready {
		t.Fatalf("arkcli row: %+v", r)
	}
	if !strings.Contains(r.Hint, "not adapted by FORGE") || !strings.Contains(r.Hint, "HTTP profile") {
		t.Fatalf("arkcli hint must carry the exact reason: %q", r.Hint)
	}
	if callsLogExists(t, marker) {
		t.Fatal("arkcli must never be dispatched a model turn")
	}
	t.Logf("arkcli present=%v known_adapter=%v supported=%v hint=%q", r.Present, r.KnownAdapter, r.Supported, r.Hint)
}

// TestLiveSmartCLIMatrix is the manual-QA hook: it only runs on a real host
// when FORGE_LIVE_CLI_MATRIX=1, so the hermetic suite stays hermetic.
func TestLiveSmartCLIMatrix(t *testing.T) {
	if os.Getenv("FORGE_LIVE_CLI_MATRIX") != "1" {
		t.Skip("set FORGE_LIVE_CLI_MATRIX=1 to probe this host's CLIs")
	}
	names := []string{"claude", "codex", "gemini", "opencode", "agy", "copilot", "kiro-cli"}
	for _, opt := range []DiscoverOptions{{}, {Deep: 1}} {
		rows := DiscoverWithOptions(context.Background(), opt)
		for _, n := range names {
			r := discoveryRow(t, rows, n)
			t.Logf("LIVE deep=%d name=%s present=%v supported=%v configured=%v verified=%v needs_probe=%v remediation=%q note=%q",
				opt.Deep, r.Name, r.Present, r.Supported, r.Configured, r.Verified, r.NeedsProbe, r.Remediation, r.ProbeNote)
		}
	}
}

func TestCliProbeTimeoutEnvOverride(t *testing.T) {
	cases := []struct {
		name string
		env  string
		want time.Duration
	}{
		{"default when unset", "", 8 * time.Second},
		{"valid override", "15", 15 * time.Second},
		{"zero ignored", "0", 8 * time.Second},
		{"negative ignored", "-3", 8 * time.Second},
		{"over-cap ignored", "120", 8 * time.Second},
		{"garbage ignored", "soon", 8 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FORGE_CLI_PROBE_TIMEOUT_SECONDS", tc.env)
			if got := cliProbeTimeout(); got != tc.want {
				t.Fatalf("cliProbeTimeout() with env=%q = %v, want %v", tc.env, got, tc.want)
			}
		})
	}
}

func TestModelTurnTimeoutEnvOverride(t *testing.T) {
	cases := []struct {
		name    string
		env     string
		adapter string
		want    time.Duration
	}{
		{"minimum valid", "1", "codex", time.Second},
		{"maximum valid", "300", "opencode", 300 * time.Second},
		{"zero falls back", "0", "opencode", 90 * time.Second},
		{"negative falls back", "-1", "codex", 60 * time.Second},
		{"over-cap falls back", "301", "opencode", 90 * time.Second},
		{"malformed falls back", "soon", "codex", 60 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(cliModelTurnTimeoutEnv, tc.env)
			if got := ModelTurnTimeout(tc.adapter); got != tc.want {
				t.Fatalf("ModelTurnTimeout(%q) with env=%q = %v, want %v", tc.adapter, tc.env, got, tc.want)
			}
		})
	}
}

func TestMaskAccountHint(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"bryanseah234", "br...34"},
		{"github.com:bryanseah234", "github.com:br...34"},
		{"shotsbyseah234@gmail.com", "sh...34@gmail.com"},
		{"ChatGPT", "ChatGPT"},
		{"Google / Antigravity", "Google / Antigravity"},
		{"AWS / Kiro", "AWS / Kiro"},
		{"OpenAI oauth", "OpenAI oauth"},
		{"", ""},
		{"a", "a..."},
		{"ab", "a..."},
		{"abc", "a..."},
		{"abcd", "a...d"},
		{"abcde", "a...e"},
		// Space-containing hints and multi-word display names
		{"John Doe", "J...n D..."},
		{"Jane Alice Smith", "J...e A...e S...h"},
		{"John Doe github.com:bryanseah234", "J...n D... github.com:br...34"},
		{"Jane Smith <jane@example.com>", "J...e S...h <j...e@example.com>"},
		{"Admin (Production)", "A...n (Pr...on)"},
		{"user / organization", "u...r / or...on"},
		{"(John Doe)", "(J...n D...)"},
		{"prefix:john@example.com", "prefix:j...n@example.com"},
		{"\x1b]0;Title\x07OpenAI oauth", "OpenAI oauth"},
		{"\x1b]8;;https://example.com\x1b\\OpenAI oauth\x1b]8;;\x1b\\", "OpenAI oauth"},
		{"\x1b[90mJohn Doe\x1b[0m", "J...n D..."},
	}
	for _, tc := range cases {
		got := maskAccountHint(tc.input)
		if got != tc.want {
			t.Errorf("maskAccountHint(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestStripANSI(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"plain text", "hello world", "hello world"},
		{"CSI color", "\x1b[32mhello\x1b[0m world", "hello world"},
		{"CSI high-intensity and dim", "\x1b[90mhello\x1b[0m", "hello"},
		{"CSI private mode cursor", "\x1b[?25hvisible", "visible"},
		{"OSC with BEL", "\x1b]0;My Window Title\x07window content", "window content"},
		{"OSC hyperlink with ST", "\x1b]8;;https://example.com\x1b\\click here\x1b]8;;\x1b\\", "click here"},
		{"2-byte Fe sequence", "\x1b=keypad", "keypad"},
		{"combined OSC and CSI", "\x1b]0;Title\x07\x1b[1mBold\x1b[0m Text", "Bold Text"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := stripANSI(tc.input)
			if got != tc.want {
				t.Errorf("stripANSI(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}
