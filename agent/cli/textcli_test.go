package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"forge/internal/norma/llm"
)

func textOpts(t *testing.T, adapter, model string) Options {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return Options{Adapter: adapter, Model: model, ExePath: exe, CodexHome: t.TempDir()}
}

func textReq() llm.CompletionRequest {
	return llm.CompletionRequest{
		System:   []string{"sys"},
		Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("hello world")}}},
	}
}

// TestTextAdaptersRoundTrip pins each adapter's argv contract: the fake echoes
// its argv and prompt, so a drifting flag order or a lost prompt fails here.
func TestTextAdaptersRoundTrip(t *testing.T) {
	cases := []struct {
		adapter string
		want    []string
	}{
		{"claude", []string{"--print", "--model fake-ok"}},
		{"pi", []string{"--print", "--mode text", "-t", "--model fake-ok"}},
		{"opencode", []string{"run", "-m fake-ok"}},
		{"agy", []string{"--output-format text", "--model fake-ok", "-p"}},
	}
	for _, tc := range cases {
		t.Run(tc.adapter, func(t *testing.T) {
			p, err := NewText(textOpts(t, tc.adapter, "fake-ok"))
			if err != nil {
				t.Fatal(err)
			}
			msg, stop, _, err := p.Complete(context.Background(), textReq())
			if err != nil {
				t.Fatal(err)
			}
			if stop != "stop" {
				t.Fatalf("stop=%q", stop)
			}
			out := msg.Content[0].Text
			for _, want := range append(tc.want, "ECHO|model|fake-ok", "hello world") {
				if !strings.Contains(out, want) {
					t.Fatalf("%s output missing %q: %s", tc.adapter, want, out)
				}
			}
		})
	}
}

func TestPromptFlagAdapterArgv(t *testing.T) {
	for _, tc := range []struct {
		adapter string
		model   string
		flag    string
	}{
		{"gemini", "fake-ok", "-p"},
		{"copilot", "fake-ok", "-p"},
	} {
		spec, ok := LookupAdapter(tc.adapter)
		if !ok {
			t.Fatalf("%s adapter missing", tc.adapter)
		}
		got := turnArgv(spec, nil, tc.model, "hello world")
		joined := strings.Join(got, " ")
		if !strings.Contains(joined, tc.flag+" hello world") {
			t.Fatalf("%s argv=%q missing prompt flag", tc.adapter, got)
		}
		if !strings.Contains(joined, tc.model) {
			t.Fatalf("%s argv=%q missing model", tc.adapter, got)
		}
	}
}

func TestTurnArgvDefaultUsesConfiguredModel(t *testing.T) {
	for _, adapter := range []string{"copilot", "opencode", "claude", "gemini", "pi", "agy"} {
		spec, ok := LookupAdapter(adapter)
		if !ok {
			t.Fatalf("%s adapter missing", adapter)
		}
		for _, placeholder := range []string{"default", "DEFAULT", " default "} {
			got := turnArgv(spec, nil, placeholder, "hello world")
			for _, arg := range got {
				if arg == spec.ModelFlag || strings.EqualFold(strings.TrimSpace(arg), "default") {
					t.Fatalf("%s argv carries placeholder default model for %q: %v", adapter, placeholder, got)
				}
			}
		}
	}
}

func TestTextAdaptersFailureClasses(t *testing.T) {
	cases := []struct {
		model string
		want  error
	}{
		{"fake-auth", ErrAuthFailed},
		{"fake-quota", ErrQuotaExhausted},
		{"fake-empty", ErrEmptyResponse},
	}
	for _, tc := range cases {
		t.Run(tc.model, func(t *testing.T) {
			p, err := NewText(textOpts(t, "claude", tc.model))
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := p.Complete(context.Background(), textReq()); !errors.Is(err, tc.want) {
				t.Fatalf("err=%v want %v", err, tc.want)
			}
		})
	}
}

func TestTextAdapterRejectsCodexAndUnknown(t *testing.T) {
	for _, name := range []string{AdapterCodex, "nope"} {
		if _, err := NewText(textOpts(t, name, "m")); !errors.Is(err, ErrAdapterIncompatible) {
			t.Fatalf("%s: err=%v want ErrAdapterIncompatible", name, err)
		}
	}
	if _, err := NewText(Options{Adapter: "claude"}); err == nil {
		t.Fatal("empty model must be rejected")
	}
}

func TestTextAdapterAllowsTextFallbackWithTools(t *testing.T) {
	p, err := NewText(textOpts(t, "claude", "fake-ok"))
	if err != nil {
		t.Fatal(err)
	}
	req := textReq()
	req.Tools = []llm.ToolSchema{{Name: "Bash", InputSchema: map[string]any{"type": "object"}}}
	msg, stop, _, err := p.Complete(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if stop != "stop" || msg.Text() == "" {
		t.Fatalf("stop=%q message=%q", stop, msg.Text())
	}
}

func TestParseToolResponse(t *testing.T) {
	msg, isTool, err := parseToolResponse(`{"tool":"Bash","arguments":{"command":"printf ok"}}`, []llm.ToolSchema{
		{Name: "Bash", InputSchema: map[string]any{"type": "object"}},
	})
	if err != nil || !isTool || len(msg.ToolUses()) != 1 {
		t.Fatalf("msg=%+v isTool=%v err=%v", msg, isTool, err)
	}
	if msg.ToolUses()[0].Name != "Bash" {
		t.Fatalf("tool=%q", msg.ToolUses()[0].Name)
	}
}

func TestProbeTextAdapters(t *testing.T) {
	want := map[string]string{
		"claude":   "2.0.14",
		"opencode": "1.1.0",
		"pi":       "0.9.3",
		"agy":      "1.0.0",
	}
	for adapter, version := range want {
		t.Run(adapter, func(t *testing.T) {
			res := Probe(context.Background(), textOpts(t, adapter, "fake-ok"))
			if !res.Present || !res.Supported || !res.Ready {
				t.Fatalf("%s probe: %+v", adapter, res)
			}
			if !strings.Contains(res.Version, version) {
				t.Fatalf("%s version=%q want %q", adapter, res.Version, version)
			}
		})
	}
}

func TestModelTurnProbeAllowsSlowFakeWithinProviderBound(t *testing.T) {
	t.Setenv(cliModelTurnTimeoutEnv, "2")
	res := Probe(context.Background(), textOpts(t, "claude", "fake-slow"))
	if !res.Ready {
		t.Fatalf("slow fake probe timed out or failed: %+v", res)
	}
}

func TestProbeOpencodeUsesReadOnlyAuthStatus(t *testing.T) {
	home := t.TempDir()
	opts := textOpts(t, "opencode", "default")
	opts.CodexHome = home
	res := Probe(context.Background(), opts)
	if !res.Present || !res.Supported || !res.Ready {
		t.Fatalf("opencode probe: %+v", res)
	}
	b, err := os.ReadFile(filepath.Join(home, fakeDiscoverLog))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "auth list") || strings.Contains(string(b), "run Reply") {
		t.Fatalf("opencode probe commands = %q; want auth list without a model turn", b)
	}
}

func TestOpencodeAuthRejectsUnstructuredTokenText(t *testing.T) {
	if opencodeAuthReady("token available for google") {
		t.Fatal("generic token text must not count as an authenticated opencode credential")
	}
	if !opencodeAuthReady("*  OpenAI oauth\n*  Z.AI Coding Plan api") {
		t.Fatal("structured opencode credential rows should count as authenticated")
	}
}

func TestProbeUnsupportedCLIs(t *testing.T) {
	for _, name := range []string{"gh", "ollama"} {
		res := Probe(context.Background(), Options{Adapter: name})
		if !res.Present || res.Supported || res.Hint == "" {
			t.Fatalf("%s probe: %+v", name, res)
		}
	}
}

func TestProbeUnknownAdapter(t *testing.T) {
	if res := Probe(context.Background(), Options{Adapter: "nope"}); res.Hint == "" {
		t.Fatalf("unknown adapter must carry a hint: %+v", res)
	}
}
