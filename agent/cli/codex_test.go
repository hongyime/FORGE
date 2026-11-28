package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"forge/internal/norma/llm"
	"forge/internal/norma/transcript"
)

// fakeTurnUsage is the token usage the fake CLI reports for every complete
// turn (emitTurnCompleted): 11 in / 7 out / 4 cached.
var fakeTurnUsage = llm.Usage{InputTokens: 11, OutputTokens: 7, CacheReadTokens: 4}

// fakeThreadStore satisfies ThreadStore in memory, recording every save so
// tests can assert the DB projection discipline (fresh runs upsert the anchor
// during the turn; resume runs never tangent-save).
type fakeThreadStore struct {
	mu    sync.Mutex
	rows  map[string]string // sessionKey -> threadID (latest wins)
	saved []string          // "profileID|sessionKey|threadID" audit trail
}

func newFakeThreadStore(rows map[string]string) *fakeThreadStore {
	if rows == nil {
		rows = map[string]string{}
	}
	return &fakeThreadStore{rows: rows}
}

func (s *fakeThreadStore) SaveCLIThread(profileID int64, sessionKey, threadID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[sessionKey] = threadID
	s.saved = append(s.saved, fmt.Sprintf("%d|%s|%s", profileID, sessionKey, threadID))
	return nil
}

func (s *fakeThreadStore) CLIThread(profileID int64, sessionKey string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tid, ok := s.rows[sessionKey]
	return tid, ok, nil
}

// banTestEnvSecrets feeds the keys the fake CLI audits (fakeForbiddenEnv).
// If buildChildEnv forwarding ever regresses, the child exits 3 and every
// spawn-backed test in this file fails loudly instead of passing silently.
func banTestEnvSecrets(t testing.TB) {
	t.Setenv("FORGE_TEST_SECRET", "leaky-forge-secret")
	t.Setenv("OPENAI_API_KEY", "sk-leaky")
	t.Setenv("CODEX_AUTH_TOKEN", "tok-leaky")
}

func testExePath(t testing.TB) string {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test binary: %v", err)
	}
	return exe
}

func userMsg(text string) llm.Message {
	return llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock(text)}}
}

func reqFor(sys string, texts ...string) llm.CompletionRequest {
	req := llm.CompletionRequest{System: []string{sys}}
	for _, s := range texts {
		req.Messages = append(req.Messages, userMsg(s))
	}
	return req
}

// reqCtx returns a context without a session key for sid "" (stateless fresh
// turns) and transcript.WithSessionID otherwise.
func reqCtx(sid string) context.Context {
	if sid == "" {
		return context.Background()
	}
	return transcript.WithSessionID(context.Background(), sid)
}

// newTestCodex builds an adapter driving this test binary as the fake codex
// CLI. SpawnAttempts -1 keeps classification tests single-spawn (the argv
// itself is validated inside the child; a retry would only mask drift).
func newTestCodex(t testing.TB, tweak func(*Options)) *Codex {
	t.Helper()
	banTestEnvSecrets(t)
	opts := Options{
		Adapter:       AdapterCodex,
		Model:         "fake-ok",
		ExePath:       testExePath(t),
		CodexHome:     t.TempDir(),
		RootDir:       t.TempDir(),
		SpawnAttempts: -1,
	}
	if tweak != nil {
		tweak(&opts)
	}
	p, err := New(opts)
	if err != nil {
		t.Fatalf("build codex adapter: %v", err)
	}
	return p
}

func readFakeCalls(t testing.TB, opts Options) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(opts.CodexHome, fakeLogName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read fake call log: %v", err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func turnDirPrefix(root string) string {
	return filepath.Join(root, "cli-codex", "turn-")
}

func needErr(t testing.TB, err error, want error, stage string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: want %v, got %v", stage, want, err)
	}
}

// collectStream consumes p.Stream completely and returns every emitted event
// plus the terminal error carried in the final yield pair.
func collectStream(p *Codex, ctx context.Context, req llm.CompletionRequest) ([]llm.StreamEvent, error) {
	var evs []llm.StreamEvent
	var term error
	p.Stream(ctx, req)(func(ev llm.StreamEvent, err error) bool {
		if err != nil {
			term = err
			return false
		}
		evs = append(evs, ev)
		return true
	})
	return evs, term
}

// Round trip over a fresh projection. The fake replies
// ECHO|model|CODEX_HOME|workdir|effort=<effort>|prompt, verified inside the
// child by parseFakeArgv -- so every claim below is cross-checked both sides
// of the process boundary.
func TestCodexRoundTripFresh(t *testing.T) {
	p := newTestCodex(t, nil)
	msg, stop, usage, err := p.Complete(reqCtx(""), reqFor("You are FORGE probe 42.", "probe-x9"))
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if len(msg.Content) != 1 || msg.Content[0].Type != llm.BlockText {
		t.Fatalf("content %+v", msg.Content)
	}
	if msg.Role != llm.RoleAssistant {
		t.Fatalf("role %q", msg.Role)
	}
	text := msg.Content[0].Text
	if !strings.HasPrefix(text, "ECHO|fake-ok|") {
		t.Fatalf("echo prefix %q", text)
	}
	if !strings.Contains(text, p.opts.CodexHome) {
		t.Fatalf("echo must carry CODEX_HOME %q: %q", p.opts.CodexHome, text)
	}
	if !strings.Contains(text, turnDirPrefix(p.opts.RootDir)) {
		t.Fatalf("echo must carry the turn workdir: %q", text)
	}
	if !strings.HasSuffix(text, "You are FORGE probe 42.\n\nprobe-x9") {
		t.Fatalf("echo prompt %q", text)
	}
	if stop != "stop" {
		t.Fatalf("stop reason %q", stop)
	}
	if usage != fakeTurnUsage {
		t.Fatalf("usage %+v, want %+v", usage, fakeTurnUsage)
	}
	calls := readFakeCalls(t, p.opts)
	if !reflect.DeepEqual(calls, []string{"fresh fake-ok"}) {
		t.Fatalf("invocation log %q", calls)
	}
}

// CLI turns use the structured compatibility prompt when tools are present;
// plain output remains a valid text response if the model chooses no action.
func TestCodexToolsAllowTextFallback(t *testing.T) {
	p := newTestCodex(t, nil)
	req := reqFor("sys", "with tool schemas")
	req.Tools = []llm.ToolSchema{{
		Name:        "approved",
		Description: "approved-scan",
		InputSchema: map[string]any{"type": "object"},
	}}
	msg, stop, _, err := p.Complete(reqCtx(""), req)
	if err != nil || stop != "stop" || msg.Text() == "" {
		t.Fatalf("complete msg=%+v stop=%q err=%v", msg, stop, err)
	}
	evs, serr := collectStream(p, reqCtx(""), req)
	if serr != nil || len(evs) == 0 {
		t.Fatalf("stream events=%d err=%v", len(evs), serr)
	}
	if calls := readFakeCalls(t, p.opts); len(calls) != 2 {
		t.Fatalf("expected complete and stream child turns: %v", calls)
	}
}

// fresh -> resume -> fresh-by-system-change. The resume turn ships only its
// delta; lowering the model/system contract reopens a full projection.
func TestCodexResumeFlowAcrossTurns(t *testing.T) {
	store := newFakeThreadStore(nil)
	p := newTestCodex(t, func(o *Options) {
		o.ProfileID = 77
		o.Threads = store
	})
	ctx := reqCtx("sess-1")

	_, _, _, err := p.Complete(ctx, reqFor("sys-a", "first hello"))
	if err != nil {
		t.Fatalf("turn1: %v", err)
	}
	if got := store.rows["sess-1"]; got != fakeThreadID {
		t.Fatalf("turn1 anchor %q, want %q", got, fakeThreadID)
	}

	msg, _, _, err := p.Complete(ctx, reqFor("sys-a", "first hello", "second delta"))
	if err != nil {
		t.Fatalf("turn2: %v", err)
	}
	if msg.Content[0].Text != "RESUME|fake-thread-1|second delta" {
		t.Fatalf("turn2 resume projection %q", msg.Content[0].Text)
	}

	msg3, _, _, err := p.Complete(ctx, reqFor("sys-b", "first hello", "second delta", "third delta"))
	if err != nil {
		t.Fatalf("turn3: %v", err)
	}
	if !strings.HasSuffix(msg3.Content[0].Text, "sys-b\n\nfirst hello\n\nsecond delta\n\nthird delta") {
		t.Fatalf("turn3 fresh projection %q", msg3.Content[0].Text)
	}

	calls := readFakeCalls(t, p.opts)
	want := []string{"fresh fake-ok", "resume fake-thread-1", "fresh fake-ok"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("invocation log %q, want %q", calls, want)
	}
	if got := store.rows["sess-1"]; got != fakeThreadID {
		t.Fatalf("final anchor %q", got)
	}
	// Only the two fresh projections adopted the anchor; resume never saves.
	if len(store.saved) != 2 {
		t.Fatalf("saved anchors %q", store.saved)
	}
	for _, s := range store.saved {
		if s != "77|sess-1|fake-thread-1" {
			t.Fatalf("saved anchor %q", s)
		}
	}
}

// Hydration turns even an existing anchor row into a fresh projection (the
// record has no message baseline yet); a later resume miss against a stale
// anchor downgrades exactly once and completes silently.
func TestCodexResumeMissDowngradesToFreshProjection(t *testing.T) {
	store := newFakeThreadStore(map[string]string{"sess-2": "stale-thread-999"})
	p := newTestCodex(t, func(o *Options) {
		o.ProfileID = 77
		o.Threads = store
	})
	if err := os.WriteFile(filepath.Join(p.opts.CodexHome, fakeResumeMissMark), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := reqCtx("sess-2")

	// Turn 1: the hydrated record carries no message list, so the first
	// projection of the resumed session is fresh and re-anchors.
	msg1, _, _, err := p.Complete(ctx, reqFor("sys-s", "seed one"))
	if err != nil {
		t.Fatalf("turn1: %v", err)
	}
	if !strings.HasSuffix(msg1.Content[0].Text, "sys-s\n\nseed one") {
		t.Fatalf("turn1 fresh projection %q", msg1.Content[0].Text)
	}
	if got := store.rows["sess-2"]; got != fakeThreadID {
		t.Fatalf("turn1 re-anchored %q", got)
	}

	// Turn 2: ships the delta, the fake refuses the anchor, attemptLoop
	// downgrades to the full projection and the turn still succeeds.
	msg2, _, _, err := p.Complete(ctx, reqFor("sys-s", "seed one", "seed two"))
	if err != nil {
		t.Fatalf("turn2: %v", err)
	}
	if !strings.HasSuffix(msg2.Content[0].Text, "sys-s\n\nseed one\n\nseed two") {
		t.Fatalf("turn2 fresh projection %q", msg2.Content[0].Text)
	}

	calls := readFakeCalls(t, p.opts)
	want := []string{"fresh fake-ok", "resume fake-thread-1", "fresh fake-ok"}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("invocation log %q, want %q", calls, want)
	}
	if got := store.rows["sess-2"]; got != fakeThreadID {
		t.Fatalf("final anchor %q", got)
	}
	if len(store.saved) != 2 {
		t.Fatalf("saved anchors %q", store.saved)
	}
}

// Every exit evidence class in the C-contract taxonomy, through the real
// runProcess pipe. Classified failures must be terminal: exactly one spawn
// with SpawnAttempts -1 regardless of the failure class.
func TestCodexFailureClasses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		model string
		want  error
	}{
		{"auth/not-logged-in", "fake-auth", ErrAuthFailed},
		{"quota/usage-limit", "fake-quota", ErrQuotaExhausted},
		{"args/unexpected-argument", "fake-args", ErrAdapterIncompatible},
		{"malformed-line", "fake-malformed", ErrOutputMalformed},
		{"missing-thread.started", "fake-nothread", ErrOutputMalformed},
		{"no-turn.completed", "fake-nocomp", ErrOutputMalformed},
		{"completed-without-text", "fake-empty", ErrEmptyResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestCodex(t, func(o *Options) { o.Model = tc.model })
			_, _, _, err := p.Complete(reqCtx(""), reqFor("sys", "probe failure"))
			needErr(t, err, tc.want, tc.name)
			if calls := readFakeCalls(t, p.opts); len(calls) != 1 {
				t.Fatalf("single spawn discipline: %v", calls)
			}
		})
	}
}

// Stream wraps the same turn in the injected event vocabulary: header, ~1KB
// text chunks, stop+usage delta, terminator -- and the same usage truth.
func TestCodexStreamSyntheticSequence(t *testing.T) {
	p := newTestCodex(t, nil)
	var text strings.Builder
	var delta llm.StreamEvent
	sawStart, sawDelta, sawStop := false, false, false
	evs, term := collectStream(p, reqCtx(""), reqFor("sys-stream", "stream me"))
	if term != nil {
		t.Fatalf("stream: %v", term)
	}
	if len(evs) < 4 {
		t.Fatalf("only %d events", len(evs))
	}
	for _, ev := range evs {
		switch ev.Type {
		case llm.SEMessageStart:
			sawStart = true
		case llm.SETextDelta:
			text.WriteString(ev.Text)
		case llm.SEMessageDelta:
			sawDelta = true
			delta = ev
		case llm.SEMessageStop:
			sawStop = true
		}
	}
	if !sawStart || !sawDelta || !sawStop {
		t.Fatalf("sequence incomplete: start=%t delta=%t stop=%t (evs=%d)", sawStart, sawDelta, sawStop, len(evs))
	}
	if delta.StopReason != "stop" {
		t.Fatalf("delta stop reason %q", delta.StopReason)
	}
	if delta.Usage != fakeTurnUsage {
		t.Fatalf("delta usage %+v", delta.Usage)
	}
	streamed := text.String()
	if !strings.HasPrefix(streamed, "ECHO|fake-ok|") {
		t.Fatalf("streamed text %q", streamed)
	}
	if !strings.HasSuffix(streamed, "sys-stream\n\nstream me") {
		t.Fatalf("streamed text %q", streamed)
	}
}

// A prompt projection past the bound must be refused before any spawn.
func TestCodexPromptOverflow(t *testing.T) {
	p := newTestCodex(t, func(o *Options) { o.MaxPromptBytes = 32 })
	_, _, _, err := p.Complete(reqCtx(""), reqFor("You are FORGE probe 42.", "probe-x9"))
	needErr(t, err, ErrOverflow, "Complete")
	if calls := readFakeCalls(t, p.opts); len(calls) != 0 {
		t.Fatalf("prompt bound must precede any spawn: %v", calls)
	}
}

// The stdout flood is valid-tolerated JSONL, so only the running byte bound
// can stop it: the scan loop flags overflow and tears the process down.
func TestCodexStdoutOverflow(t *testing.T) {
	p := newTestCodex(t, func(o *Options) {
		o.Model = "fake-huge"
		o.MaxStdoutBytes = 32 << 10
	})
	_, _, _, err := p.Complete(reqCtx(""), reqFor("sys", "probe the flood"))
	needErr(t, err, ErrOverflow, "Complete")
	if calls := readFakeCalls(t, p.opts); len(calls) != 1 {
		t.Fatalf("flood spawn log %v", calls)
	}
}

// Cancellation is full teardown, not abandonment: a deadline whose child
// sleeps for a minute comes back within milliseconds as context.DeadlineExceeded.
func TestCodexCancelTeardown(t *testing.T) {
	p := newTestCodex(t, func(o *Options) { o.Model = "fake-stuck" })
	ctx, cancel := context.WithTimeout(reqCtx(""), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, _, err := p.Complete(ctx, reqFor("sys", "probe the stall"))
	dur := time.Since(start)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want %v, got %v", context.DeadlineExceeded, err)
	}
	if !strings.Contains(err.Error(), "turn canceled") {
		t.Fatalf("cancellation wording %q", err.Error())
	}
	if dur > 10*time.Second {
		t.Fatalf("teardown lingered %v", dur)
	}
}

// Probe states (C contract section 3): presence, adapter support and account
// readiness are independent facts, and hints never echo CLI output.
func TestProbeStates(t *testing.T) {
	t.Run("ready", func(t *testing.T) {
		banTestEnvSecrets(t)
		res := Probe(reqCtx(""), Options{
			Adapter:   AdapterCodex,
			Model:     "fake-ok",
			ExePath:   testExePath(t),
			CodexHome: t.TempDir(),
		})
		if !res.Present || !res.Supported || !res.Ready {
			t.Fatalf("not ready: %+v", res)
		}
		if res.Version != "codex-cli 0.42.1" {
			t.Fatalf("version %q", res.Version)
		}
		if res.Hint != "" {
			t.Fatalf("hint %q", res.Hint)
		}
	})

	t.Run("logged_out", func(t *testing.T) {
		banTestEnvSecrets(t)
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(home, fakeLoggedOutMark), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		res := Probe(reqCtx(""), Options{
			Adapter:   AdapterCodex,
			Model:     "fake-ok",
			ExePath:   testExePath(t),
			CodexHome: home,
		})
		if !res.Present || !res.Supported {
			t.Fatalf("present=%t supported=%t", res.Present, res.Supported)
		}
		if res.Ready {
			t.Fatal("logged-out probe must not be ready")
		}
		if !strings.Contains(strings.ToLower(res.Hint), "not logged in") {
			t.Fatalf("hint %q", res.Hint)
		}
		if res.Version != "codex-cli 0.42.1" {
			t.Fatalf("version %q", res.Version)
		}
	})

	t.Run("ghost_exe", func(t *testing.T) {
		banTestEnvSecrets(t)
		res := Probe(reqCtx(""), Options{
			Adapter: AdapterCodex,
			Model:   "fake-ok",
			ExePath: filepath.Join(t.TempDir(), "ghost-codex.exe"),
		})
		if res.Present || res.Supported || res.Ready {
			t.Fatalf("ghost must be absent: %+v", res)
		}
		if !strings.Contains(strings.ToLower(res.Hint), "not found") {
			t.Fatalf("hint %q", res.Hint)
		}
	})

	t.Run("path_shim", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("shim resolution is a windows-mechanics outcome")
		}
		banTestEnvSecrets(t)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "codex.cmd"), []byte("@echo off\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		t.Setenv("PATHEXT", ".COM;.EXE;.BAT;.CMD")
		res := Probe(reqCtx(""), Options{Adapter: AdapterCodex, Model: "fake-ok"})
		if !res.Present {
			t.Fatalf("shim must count as present: %+v", res)
		}
		if res.Supported || res.Ready {
			t.Fatalf("shim must never run: %+v", res)
		}
		if !strings.Contains(res.Hint, "shim") {
			t.Fatalf("hint %q", res.Hint)
		}
	})
}

func TestProbeCodexLoginStatusUsesShortBound(t *testing.T) {
	banTestEnvSecrets(t)
	oldTimeout := statusTimeout
	statusTimeout = 100 * time.Millisecond
	t.Cleanup(func() { statusTimeout = oldTimeout })

	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, fakeHangStatusMark), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res := Probe(context.Background(), Options{
		Adapter:   AdapterCodex,
		ExePath:   testExePath(t),
		CodexHome: home,
	})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("hanging login status exceeded short bound: %v", elapsed)
	}
	if !res.Present || !res.Supported || res.Ready {
		t.Fatalf("hanging login status result: %+v", res)
	}
}

// Rate limits gate admission through the same wait the attempt loop runs
// before spawn: first admission free, next spaced by 1/rate, canceled
// contexts never admitted, and limits-off admits directly (nil limiter).
func TestRateLimiterPacingAndCancellation(t *testing.T) {
	t.Run("paced-second-admission", func(t *testing.T) {
		l := newRateLimiter(Options{RatePerSecond: 500}) // 2ms spacing
		if err := l.wait(reqCtx("")); err != nil {
			t.Fatalf("first admission: %v", err)
		}
		start := time.Now()
		if err := l.wait(reqCtx("")); err != nil {
			t.Fatalf("second admission: %v", err)
		}
		if d := time.Since(start); d < time.Millisecond {
			t.Fatalf("second admission not paced: %v", d)
		}
	})

	t.Run("canceled-context", func(t *testing.T) {
		l := newRateLimiter(Options{RatePerSecond: 500})
		ctx, cancel := context.WithCancel(reqCtx(""))
		cancel()
		if err := l.wait(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", err)
		}
	})

	t.Run("no-limits-admits-directly", func(t *testing.T) {
		l := newRateLimiter(Options{})
		if err := l.wait(reqCtx("")); err != nil {
			t.Fatalf("unbounded limiter must admit instantly: %v", err)
		}
	})
}

// The spawn argv is the adapter's own contract with the CLI (execve, never a
// shell): fresh runs carry model/sandbox/effort/workdir, resume runs carry
// only the thread anchor.
func TestCodexExecArgsShapes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resume   bool
		threadID string
		model    string
		effort   string
		workdir  string
		want     []string
	}{
		{
			name:  "fresh-bare",
			model: "gpx",
			want:  []string{"exec", "--json", "--skip-git-repo-check", "-m", "gpx", "-s", "read-only", "-"},
		},
		{
			name:   "fresh-effort",
			model:  "gpx",
			effort: "high",
			want:   []string{"exec", "--json", "--skip-git-repo-check", "-m", "gpx", "-s", "read-only", "-c", `model_reasoning_effort="high"`, "-"},
		},
		{
			name:    "fresh-workdir",
			model:   "gpx",
			workdir: "D:/wd",
			want:    []string{"exec", "--json", "--skip-git-repo-check", "-m", "gpx", "-s", "read-only", "-C", "D:/wd", "-"},
		},
		{
			name:    "fresh-effort-and-workdir",
			model:   "gpx",
			effort:  "low",
			workdir: "E:/w",
			want:    []string{"exec", "--json", "--skip-git-repo-check", "-m", "gpx", "-s", "read-only", "-c", `model_reasoning_effort="low"`, "-C", "E:/w", "-"},
		},
		{
			name:     "resume-exact-argv",
			resume:   true,
			threadID: "abcd-1234",
			model:    "ignored-because-resume",
			workdir:  "also-ignored",
			want:     []string{"exec", "resume", "abcd-1234", "--json", "-c", `sandbox_mode="read-only"`},
		},
		{
			name:   "resume-without-anchor-rebuilds-fresh",
			resume: true,
			model:  "gpx",
			want:   []string{"exec", "--json", "--skip-git-repo-check", "-m", "gpx", "-s", "read-only", "-"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := codexExecArgs(tc.resume, tc.threadID, tc.model, tc.effort, tc.workdir)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("argv %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCodexExecArgsDefaultUsesConfiguredModel(t *testing.T) {
	got := codexExecArgs(false, "", "default", "", "")
	want := []string{"exec", "--json", "--skip-git-repo-check", "-s", "read-only", "-"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv %q, want %q", got, want)
	}
}

// Effort mapping: verbatim wins, "enabled" degrades to medium, everything
// else sends nothing (codex cannot disable reasoning by flag).
func TestEffortFor(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
		want string
	}{
		{"verbatim-wins", Options{ReasoningEffort: " high "}, "high"},
		{"enabled-defaults-medium", Options{ThinkingType: "enabled"}, "medium"},
		{"disabled-goes-silent", Options{ThinkingType: "disabled"}, ""},
		{"unknown-thinking-goes-silent", Options{ThinkingType: "auto"}, ""},
		{"verbatim-beats-thinking", Options{ReasoningEffort: "xhigh", ThinkingType: "enabled"}, "xhigh"},
		{"defaults-silent", Options{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := effortFor(tc.opts); got != tc.want {
				t.Fatalf("effort %q, want %q", got, tc.want)
			}
		})
	}
}

// chunkText feeds Stream's byte-bounded synthesis: chunks respect rune
// boundaries (valid UTF-8 each), reassemble exactly, and degenerate input
// stays degenerate.
func TestChunkTextReassembly(t *testing.T) {
	text := strings.Repeat("\u03B1\u03B2\u03B3", 900) + "ascii tail \u672B"
	var re strings.Builder
	for _, c := range chunkText(text, 7) {
		if !utf8.ValidString(c) {
			t.Fatalf("torn chunk %q", c)
		}
		re.WriteString(c)
	}
	if re.String() != text {
		t.Fatal("reassembly drift")
	}
	if chunks := chunkText("", 8); len(chunks) != 0 {
		t.Fatalf("empty input produced %q", chunks)
	}
	if chunks := chunkText("werd", 512); len(chunks) != 1 || chunks[0] != "werd" {
		t.Fatalf("small input chunks %q", chunks)
	}
}

// Resume admission is solely about the message deltas: nil state, missing
// anchor, hydrated records without a baseline, system drift, zero deltas,
// extra deltas or drifted history all force a fresh projection.
func TestCanResumeMatrix(t *testing.T) {
	base := []llm.Message{userMsg("one"), userMsg("two")}
	fresh := func(mutate func(*sessionState)) *sessionState {
		s := &sessionState{threadID: "tid", system: "sys-a", msgs: append([]llm.Message{}, base...)}
		if mutate != nil {
			mutate(s)
		}
		return s
	}
	delta := append(append([]llm.Message{}, base...), userMsg("next"))
	for _, tc := range []struct {
		name      string
		state     *sessionState
		sys       string
		msgs      []llm.Message
		resumable bool
	}{
		{"nil-state", nil, "sys-a", delta, false},
		{"no-anchor", fresh(func(s *sessionState) { s.threadID = "" }), "sys-a", delta, false},
		{"hydrated-msgs-nil", fresh(func(s *sessionState) { s.msgs = nil }), "sys-a", delta, false},
		{"system-drift", fresh(nil), "sys-b", delta, false},
		{"no-delta", fresh(nil), "sys-a", base, false},
		{"two-delta", fresh(nil), "sys-a", append(delta, userMsg("extra")), false},
		{"drifted-history", fresh(func(s *sessionState) { s.msgs = []llm.Message{userMsg("stray"), userMsg("two")} }), "sys-a", delta, false},
		{"happy-one-delta", fresh(nil), "sys-a", delta, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := canResume(tc.state, tc.sys, tc.msgs); got != tc.resumable {
				t.Fatalf("got %v, want %v", got, tc.resumable)
			}
		})
	}
}

// Resume-miss evidence needs an exit plus miss wording in stderr or the CLI's
// own declared error; a clean exit or unrelated noise never downgrades.
func TestIsResumeMissMatrix(t *testing.T) {
	parse := func(declared string) *turnParse {
		tp := newTurnParse()
		tp.declaredErr = declared
		return tp
	}
	for _, tc := range []struct {
		name string
		rr   runResult
		decl string
		want bool
	}{
		{"clean-exit", runResult{}, "", false},
		{"wording-without-exit-failure", runResult{}, "thread not found", false},
		{"stderr-wording", runResult{exitErr: fmt.Errorf("boom"), stderrTail: "fake-codex: error: no thread with the given ID was found\n"}, "", true},
		{"declared-wording", runResult{exitErr: fmt.Errorf("boom")}, "thread not found", true},
		{"declared-wording-case", runResult{exitErr: fmt.Errorf("boom")}, "No Thread Found", true},
		{"unrelated-evidence", runResult{exitErr: fmt.Errorf("boom"), stderrTail: "boom: broken pipe\n"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isResumeMiss(tc.rr, parse(tc.decl)); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// The CLI child inherits only the allowlist plus the single CODEX_HOME
// injection: operator secrets, FORGE runtime state and DB credentials can
// never reach it (fake-codex would audit-exit 3 otherwise).
func TestChildEnvStripping(t *testing.T) {
	banTestEnvSecrets(t)
	t.Setenv("FORGE_RANDOM_VAR", "leakme")
	home := t.TempDir()
	have := map[string]string{}
	for _, kv := range buildChildEnv(Options{CodexHome: home}) {
		k, v, _ := strings.Cut(kv, "=")
		have[k] = v
	}
	for _, k := range []string{"FORGE_TEST_SECRET", "OPENAI_API_KEY", "CODEX_AUTH_TOKEN", "FORGE_RANDOM_VAR", "POSTGRES_DSN"} {
		if v, ok := have[k]; ok {
			t.Fatalf("%s must stay out of the child env (had %q)", k, v)
		}
	}
	if _, ok := have["PATH"]; !ok {
		t.Fatal("PATH must be inherited through the allowlist")
	}
	if runtime.GOOS == "windows" {
		if _, ok := have["PATHEXT"]; !ok {
			t.Fatal("PATHEXT must be inherited on windows")
		}
	}
	if got := have["CODEX_HOME"]; got != home {
		t.Fatalf("CODEX_HOME %q, want %q", got, home)
	}
	for _, kv := range buildChildEnv(Options{}) {
		if strings.HasPrefix(kv, "CODEX_HOME=") {
			t.Fatalf("CODEX_HOME injected without configuration: %q", kv)
		}
	}
}
