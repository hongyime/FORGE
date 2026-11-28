package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"forge/config"
)

func TestRenderSystemOverrideAndFallback(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })

	// no override -> built-in default
	PromptOverride = nil
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "g"}); got != "DEFAULT" {
		t.Fatalf("no override should give default, got %q", got)
	}

	// override -> rendered with vars
	PromptOverride = func(k string) (string, bool) {
		if k == "planner" {
			return "\u76EE\u6807:{{.Goal}} \u8303\u56F4:{{.Scope}}", true
		}
		return "", false
	}
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "\u62FF\u4E0BX", Scope: "*.x.com"}); got != "\u76EE\u6807:\u62FF\u4E0BX \u8303\u56F4:*.x.com" {
		t.Fatalf("override render: %q", got)
	}

	// override referencing a non-catalog var -> execution error -> fallback to default
	PromptOverride = func(k string) (string, bool) { return "{{.NotInCatalog}}", true }
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "x"}); got != "DEFAULT" {
		t.Fatalf("bad var should fall back to default, got %q", got)
	}

	// full plannerSystem path: DB body [A] is honored, then the code-owned tail
	// [C] (Artifact output specification) is ALWAYS appended -- editing the body can't drop it.
	PromptOverride = func(k string) (string, bool) { return "PLANNER {{.Goal}}", true }
	got := plannerSystem("capture X", "/data", "/data")
	if !strings.HasPrefix(got, "PLANNER capture X") {
		t.Fatalf("plannerSystem body not honored: %q", got)
	}
	if !strings.Contains(got, "Artifact output specification") || !strings.Contains(got, "/data") {
		t.Fatalf("plannerSystem missing code-owned artifact tail: %q", got)
	}

	// worker dual-text via {{if .ProxyAddr}} in a user template, plus the code tail:
	// [B] trafficTool present only when RECORDING (caCert set -- the MITM is on, so
	// the traffic_* tools exist), [C] artifact spec always present. The trafficTool
	// block is gated on the CA (arg 2), NOT on ProxyAddr -- a global egress proxy
	// with capture off routes traffic but records nothing.
	PromptOverride = func(k string) (string, bool) {
		return "{{if .ProxyAddr}}\u8D70\u4EE3\u7406 {{.ProxyAddr}}{{else}}\u624B\u52A8{{end}}", true
	}
	recording := workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/data")
	if !strings.HasPrefix(recording, "\u8D70\u4EE3\u7406 127.0.0.1:8080") {
		t.Fatalf("worker proxy branch body: %q", recording)
	}
	if !strings.Contains(recording, "traffic_search") {
		t.Fatalf("worker while recording should inject trafficTool: %q", recording)
	}
	if strings.Contains(recording, "traffic_refs") {
		t.Fatalf("worker bypassed shared optional evidence policy: %q", recording)
	}
	if !strings.Contains(recording, "Artifact output specification") {
		t.Fatalf("worker missing artifact tail: %q", recording)
	}
	// Egress proxy set but capture OFF (no CA): the ProxyAddr template branch still
	// renders, but the trafficTool block must NOT -- those tools are not registered.
	egressOnly := workerSystem("127.0.0.1:8080", "", "/data", "/data")
	if !strings.HasPrefix(egressOnly, "\u8D70\u4EE3\u7406 127.0.0.1:8080") {
		t.Fatalf("worker egress-only branch body: %q", egressOnly)
	}
	if strings.Contains(egressOnly, "traffic_search") {
		t.Fatalf("worker without recording must NOT inject trafficTool: %q", egressOnly)
	}
	noProxy := workerSystem("", "", "/data", "/data")
	if !strings.HasPrefix(noProxy, "\u624B\u52A8") {
		t.Fatalf("worker no-proxy branch body: %q", noProxy)
	}
	if strings.Contains(noProxy, "traffic_search") {
		t.Fatalf("worker without proxy must NOT inject trafficTool: %q", noProxy)
	}
}

// TestLangDirectiveUsesEnglish pins that every language selection is expressed
// in an English system instruction while preserving raw technical evidence.
func TestLangDirectiveUsesEnglish(t *testing.T) {
	for _, code := range SupportedOutputLangs {
		dir := langDirective(code)
		if !strings.Contains(dir, langPhrase[code]) || !strings.Contains(dir, "payloads") || !strings.Contains(dir, "Preserve commands") || !strings.Contains(dir, "planner situation summaries") {
			t.Fatalf("%s: incomplete English output directive: %q", code, dir)
		}
		for _, r := range dir {
			if (r >= '\u4e00' && r <= '\u9fff') || (r >= '\uac00' && r <= '\ud7af') {
				t.Fatalf("%s: non-English instruction text in directive: %q", code, dir)
			}
		}
	}
}

// TestResolveOutputLangDefaultsToEnglish pins the reply-language default end to
// end: nothing configured resolves English and the directive names it, and both
// legacy and unsupported FORGE_LANG values fall back to English. OutputLanguage
// is wired the same way the server wires it (to config.Language), so this
// exercises the production resolution path while staying hermetic -- no network,
// no database.
func TestResolveOutputLangDefaultsToEnglish(t *testing.T) {
	t.Cleanup(func() { OutputLanguage = nil })
	// Point config.Load at a missing temp file so an ambient repo config.json
	// cannot inject a language into this test.
	t.Setenv("FORGE_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	OutputLanguage = config.Language

	want := func(env, code, marker string) {
		t.Helper()
		t.Setenv("FORGE_LANG", env)
		if got := resolveOutputLang(); got != code {
			t.Fatalf("FORGE_LANG=%q: resolveOutputLang() = %q, want %q", env, got, code)
		}
		if dir := langDirective(resolveOutputLang()); !strings.Contains(dir, marker) {
			t.Fatalf("FORGE_LANG=%q: directive must mention %q, got %q", env, marker, dir)
		}
	}
	want("", "en", langPhrase["en"])
	want("zh", "en", langPhrase["en"])
	want("ko", "en", langPhrase["en"])
	want("fr", "en", langPhrase["en"])

	// The settlement prompt must not re-impose a language of its own: with the
	// English default it carries the English directive.
	t.Setenv("FORGE_LANG", "")
	if w := withWrapupLang(settleWrapUpPrompt); !strings.Contains(w, langPhrase["en"]) {
		t.Fatalf("default wrap-up prompt must carry the English directive, got %q", w)
	}
}

// TestLangDirectiveAppendedToUserFacingRoles pins the localization tail wiring:
// every user-facing role's system prompt must end with the code-owned
// output-language directive in the configured language, and a DB-edited body must
// NOT be able to drop it. Exercised for each supported display language by driving
// the OutputLanguage hook the roles resolve through.
func TestLangDirectiveAppendedToUserFacingRoles(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil; OutputLanguage = nil })

	// Even with a DB body that is pure non-directive text, the code-owned tail is
	// still appended for each user-facing builder -- identical guarantee to the
	// artifact tail. A custom body can never translate away the output-language mandate.
	PromptOverride = func(string) (string, bool) { return "BODY-ONLY", true }

	for _, code := range SupportedOutputLangs {
		OutputLanguage = func() string { return code }
		marker := langPhrase[code]
		cases := map[string]string{
			"worker":    workerSystem("", "", "/data", "/data"),
			"planner":   plannerSystem("g", "/data", "/data"),
			"mainagent": mainAgentSystem("g", "/data", "/data"),
			"chat":      chatSystem("chat", "/data", "/data"),
			// goals is user-facing too: set_goals/set_constraints persist goal and
			// constraint nodes shown in the UI graph/plan tab. withScope=true exercises
			// the longer assembly (body + scope tail), so the language tail must still
			// land last -- after both the body and the code-owned scope tail.
			"goals": goalsSystem("/data", true),
		}
		for role, sys := range cases {
			if !strings.HasPrefix(sys, "BODY-ONLY") {
				t.Fatalf("%s/%s: DB body not honored: %q", code, role, sys)
			}
			if !strings.Contains(sys, marker) {
				t.Fatalf("%s/%s: missing output-language tail (%q): %q", code, role, marker, sys)
			}
			// The directive is the tail -- it must come AFTER the body (recency).
			if strings.Index(sys, marker) <= strings.Index(sys, "BODY-ONLY") {
				t.Fatalf("%s/%s: langDirective must be appended after the body: %q", code, role, sys)
			}
		}
	}
}
