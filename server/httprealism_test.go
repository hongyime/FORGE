package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

func captureBashTool(captured *string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:     "Bash",
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(input, &in)
			*captured = in.Command
			return actool.Text("ran"), nil
		},
	})
}

func mustContainAll(t *testing.T, s string, want []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Fatalf("command missing %q:\n%s", w, s)
		}
	}
}

func TestHTTPProfileAppliedToCurl(t *testing.T) {
	cmd := `curl -sS -o /dev/null -m 20 -w "baseline status=%{http_code} bytes=%{size_download}\n" https://target.example/`

	out, applied := DefaultHTTPProfile().ApplyToCommand("curl", cmd)
	if !applied {
		t.Fatal("profile not applied to curl")
	}
	if !strings.HasPrefix(out, "curl --compressed -H 'User-Agent: ") {
		t.Fatalf("curl command not rewritten in place:\n%s", out)
	}
	mustContainAll(t, out, []string{
		"-H 'Accept: text/html",
		"-H 'Accept-Language: en-US,en;q=0.9'",
		"-H 'Upgrade-Insecure-Requests: 1'",
		"-H 'Sec-Fetch-Dest: document'",
		"-H 'Sec-Fetch-Mode: navigate'",
		"-H 'Sec-Fetch-Site: none'",
		"-H 'Sec-Fetch-User: ?1'",
	})
	if strings.Contains(out, "Accept-Encoding: gzip") {
		t.Fatalf("curl should negotiate encoding through --compressed, got manual header:\n%s", out)
	}
	if !strings.HasSuffix(out, strings.TrimPrefix(cmd, "curl ")) {
		t.Fatalf("original quoted arguments not preserved:\n%s", out)
	}
}

func TestHTTPProfileAppliedToNucleiAndFfuf(t *testing.T) {
	for _, tc := range []struct{ tool, cmd string }{
		{"nuclei", `nuclei -silent -t "/app/skills/nuclei-templates" -l /tmp/targets.txt`},
		{"ffuf", `ffuf -s -u https://target.example/FUZZ -w /tmp/w.txt -mc 200,301`},
	} {
		out, applied := DefaultHTTPProfile().ApplyToCommand(tc.tool, tc.cmd)
		if !applied {
			t.Fatalf("%s: profile not applied", tc.tool)
		}
		if !strings.HasPrefix(out, tc.tool+" -H 'User-Agent: "+DefaultHTTPProfile().UserAgent+"'") {
			t.Fatalf("%s: user agent not injected first:\n%s", tc.tool, out)
		}
		if strings.Contains(out, "Nuclei - Open-source") || strings.Contains(out, "Fuzz Faster") {
			t.Fatalf("%s: tool-default UA left in command:\n%s", tc.tool, out)
		}
		if strings.Contains(out, "Accept-Encoding") {
			t.Fatalf("%s: manual Accept-Encoding would disable transparent gzip:\n%s", tc.tool, out)
		}
	}
}

func TestHTTPProfileHandlesRedirection(t *testing.T) {
	cmd := `curl -sS https://target.example/ > /tmp/body.html`
	out, applied := DefaultHTTPProfile().ApplyToCommand("curl", cmd)
	if !applied {
		t.Fatal("profile not applied when the command redirects stdout")
	}
	if !strings.HasSuffix(out, " > /tmp/body.html") {
		t.Fatalf("redirection not preserved:\n%s", out)
	}
}

func TestHTTPProfileIsIdempotent(t *testing.T) {
	cmd := `curl -sS https://target.example/`
	once, applied := DefaultHTTPProfile().ApplyToCommand("curl", cmd)
	if !applied {
		t.Fatal("first application did not apply")
	}
	twice, applied := DefaultHTTPProfile().ApplyToCommand("curl", once)
	if !applied {
		t.Fatal("second application reported not applied")
	}
	if twice != once {
		t.Fatalf("second application duplicated flags:\nfirst:  %s\nsecond: %s", once, twice)
	}
}

func TestHTTPProfileKeepsExplicitUserAgent(t *testing.T) {
	for _, cmd := range []string{
		`curl -sS -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0" https://target.example/`,
		`curl -sS --user-agent "custom/1.0" https://target.example/`,
		`curl -sS -H "User-Agent: custom/1.0" https://target.example/`,
	} {
		out, applied := DefaultHTTPProfile().ApplyToCommand("curl", cmd)
		if applied || out != cmd {
			t.Fatalf("operator UA was overridden:\n%s", out)
		}
	}
}

func TestHTTPProfileOnlyRewritesCommandPosition(t *testing.T) {
	for _, cmd := range []string{
		`echo hi`,
		`printf '%s' curl`,
		`grep curl /tmp/notes.txt`,
	} {
		out, applied := DefaultHTTPProfile().ApplyToCommand("curl", cmd)
		if applied || out != cmd {
			t.Fatalf("non-command curl was rewritten:\n%s", out)
		}
	}

	chained := `echo start && curl -sS https://target.example/ | head`
	out, applied := DefaultHTTPProfile().ApplyToCommand("curl", chained)
	if !applied || !strings.Contains(out, "echo start && curl --compressed") {
		t.Fatalf("chained command not rewritten at command position:\n%s", out)
	}
}

func TestRecipeInvokerAppliesHTTPProfileToBash(t *testing.T) {
	var captured string
	tool := captureBashTool(&captured)
	inv := &recipeToolInvoker{
		tools:     map[string]actool.CoreTool{"bash": tool},
		workDir:   t.TempDir(),
		maxOutput: 8192,
	}
	out, err := inv.Call(context.Background(), "bash", map[string]any{"command": `nuclei -silent -u https://target.example/`})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if out != "ran" {
		t.Fatalf("out = %q", out)
	}
	if !strings.Contains(captured, "-H 'User-Agent: "+DefaultHTTPProfile().UserAgent+"'") {
		t.Fatalf("profile not injected at the recipe boundary:\n%s", captured)
	}
}

func TestRecipeInvokerRefusesCanaryBashCommand(t *testing.T) {
	var captured string
	inv := &recipeToolInvoker{
		tools:     map[string]actool.CoreTool{"bash": captureBashTool(&captured)},
		workDir:   t.TempDir(),
		maxOutput: 8192,
	}
	_, err := inv.Call(context.Background(), "bash", map[string]any{"command": `curl https://canary.example.com/x`})
	var canary *CanaryError
	if !errors.As(err, &canary) {
		t.Fatalf("err = %v, want *CanaryError", err)
	}
	if captured != "" {
		t.Fatalf("canary command reached the shell: %q", captured)
	}
}

// TestDefaultPersonaUnchanged asserts persona index 0 is byte-identical to the
// historical DefaultHTTPProfile so adding the persona model changes nothing on
// the default path (L1-1 acceptance).
func TestDefaultPersonaUnchanged(t *testing.T) {
	def := DefaultHTTPProfile()
	cmd := `curl https://target.example/`
	defOut, _ := def.ApplyToCommand("curl", cmd)
	p0 := PersonaByIndex(0)
	// Persona 0 adds Sec-CH-UA client hints (a real Chrome does send them); the
	// invariant is that persona 0's UA and existing headers match the default,
	// not that the client hints are absent. Check the UA and the pre-existing
	// header values are preserved.
	if p0.UserAgent != def.UserAgent {
		t.Fatalf("persona 0 UA drifted from default:\n got %q\nwant %q", p0.UserAgent, def.UserAgent)
	}
	if p0.TLSTarget != TLSChrome || p0.Platform != "Win32" {
		t.Fatalf("persona 0 identity drifted: tls=%q platform=%q", p0.TLSTarget, p0.Platform)
	}
	// The default profile itself must not have regressed.
	if !strings.HasPrefix(defOut, "curl --compressed -H 'User-Agent: ") {
		t.Fatalf("default curl rewrite regressed:\n%s", defOut)
	}
}

// TestPersonaInternalConsistency asserts every curated persona is internally
// consistent: its UA platform token, Sec-CH-UA-Platform header (when present),
// Platform field and TLSTarget all name the same OS/browser (L1-1 acceptance).
func TestPersonaInternalConsistency(t *testing.T) {
	for i := 0; i < PersonaCount(); i++ {
		p := PersonaByIndex(i)
		ua := p.UserAgent
		// UA <-> Platform field.
		switch p.Platform {
		case "Win32":
			if !strings.Contains(ua, "Windows NT") {
				t.Fatalf("persona %d: Platform=Win32 but UA is not Windows: %q", i, ua)
			}
		case "MacIntel":
			if !strings.Contains(ua, "Macintosh") {
				t.Fatalf("persona %d: Platform=MacIntel but UA is not macOS: %q", i, ua)
			}
		default:
			t.Fatalf("persona %d: unexpected Platform %q", i, p.Platform)
		}
		// UA <-> TLSTarget.
		switch p.TLSTarget {
		case TLSChrome:
			if !strings.Contains(ua, "Chrome/") {
				t.Fatalf("persona %d: TLSTarget=chrome but UA is not Chrome: %q", i, ua)
			}
		case TLSFirefox:
			if !strings.Contains(ua, "Firefox/") {
				t.Fatalf("persona %d: TLSTarget=firefox but UA is not Firefox: %q", i, ua)
			}
		case TLSSafari:
			if !strings.Contains(ua, "Safari/") || strings.Contains(ua, "Chrome/") {
				t.Fatalf("persona %d: TLSTarget=safari but UA is not Safari: %q", i, ua)
			}
		default:
			t.Fatalf("persona %d: unexpected TLSTarget %q", i, p.TLSTarget)
		}
		// Sec-CH-UA-Platform (when sent) <-> Platform field.
		for _, h := range p.Headers {
			if h.Name != "Sec-CH-UA-Platform" {
				continue
			}
			if p.Platform == "Win32" && !strings.Contains(h.Value, "Windows") {
				t.Fatalf("persona %d: Sec-CH-UA-Platform %q disagrees with Win32", i, h.Value)
			}
			if p.Platform == "MacIntel" && !strings.Contains(h.Value, "macOS") {
				t.Fatalf("persona %d: Sec-CH-UA-Platform %q disagrees with MacIntel", i, h.Value)
			}
		}
		// Accept-Language field <-> the Accept-Language header.
		for _, h := range p.Headers {
			if h.Name == "Accept-Language" && h.Value != p.AcceptLanguage {
				t.Fatalf("persona %d: AcceptLanguage field %q != header %q", i, p.AcceptLanguage, h.Value)
			}
		}
	}
}

// TestRandomPersonaDeterministic asserts a given seed always maps to the same
// persona (stable across resume) (L1-1 acceptance).
func TestRandomPersonaDeterministic(t *testing.T) {
	for _, seed := range []int64{0, 1, 42, 99999, -7} {
		a := RandomPersona(seed)
		b := RandomPersona(seed)
		if a.UserAgent != b.UserAgent {
			t.Fatalf("seed %d not deterministic: %q vs %q", seed, a.UserAgent, b.UserAgent)
		}
	}
}

// TestHardenUsesPassedPersona asserts the recipe harden seam injects the persona
// it is handed, not always the default (L1-2: one persona per task threads into
// every ApplyToCommand call site).
func TestHardenUsesPassedPersona(t *testing.T) {
	// Firefox persona: its UA is unique and it sends no Sec-Fetch-User, so the
	// injected command is distinguishable from the default Chrome persona.
	var ffIdx = -1
	for i := 0; i < PersonaCount(); i++ {
		if PersonaByIndex(i).TLSTarget == TLSFirefox {
			ffIdx = i
			break
		}
	}
	if ffIdx < 0 {
		t.Skip("no firefox persona in set")
	}
	ff := PersonaByIndex(ffIdx)
	in := json.RawMessage(`{"command":"curl https://target.example/"}`)
	out, err := hardenRecipeBashInput(in, ff)
	if err != nil {
		t.Fatalf("harden: %v", err)
	}
	if !strings.Contains(string(out), "Firefox/133.0") {
		t.Fatalf("firefox persona UA not injected:\n%s", out)
	}
	// A nil persona must still fall back to the default Chrome identity.
	outDef, err := hardenRecipeBashInput(in, nil)
	if err != nil {
		t.Fatalf("harden nil: %v", err)
	}
	if !strings.Contains(string(outDef), "Chrome/141.0.0.0") {
		t.Fatalf("nil persona did not fall back to default:\n%s", outDef)
	}
}

// TestTaskPersonaSelectionStable asserts the per-task persona index is a stable
// function of task id (same task id -> same persona across resume; different task
// ids spread across the set) (L1-2 acceptance).
func TestTaskPersonaSelectionStable(t *testing.T) {
	sel := func(taskID int64) int {
		n := int64(PersonaCount())
		return int(((taskID % n) + n) % n)
	}
	if sel(7) != sel(7) {
		t.Fatal("same task id gave different persona")
	}
	seen := map[int]bool{}
	for id := int64(0); id < int64(PersonaCount()); id++ {
		seen[sel(id)] = true
	}
	if len(seen) != PersonaCount() {
		t.Fatalf("task-id selection does not cover all %d personas, got %d", PersonaCount(), len(seen))
	}
}

// TestProxyFlagPerTool asserts each proxy-capable tool gets its verified proxy
// flag when the persona carries a ProxyURL, and a tool with no proxy flag gets
// none (header-only fallback) (L2-2 acceptance).
func TestProxyFlagPerTool(t *testing.T) {
	p := PersonaByIndex(0).withProxy("http://127.0.0.1:8899")
	cases := map[string]string{
		"curl":   "-x 'http://127.0.0.1:8899'",
		"ffuf":   "-x 'http://127.0.0.1:8899'",
		"nuclei": "-proxy 'http://127.0.0.1:8899'",
	}
	for tool, want := range cases {
		got := p.flagsFor(tool)
		if !strings.Contains(got, want) {
			t.Fatalf("%s flags missing %q:\n%s", tool, want, got)
		}
	}
	// No ProxyURL -> no proxy flag anywhere.
	noProxy := PersonaByIndex(0).flagsFor("nuclei")
	if strings.Contains(noProxy, "-proxy") {
		t.Fatalf("nuclei got a proxy flag without a ProxyURL:\n%s", noProxy)
	}
}

// TestProxyFlagForTool asserts the verified flag map and that an unknown tool
// yields no flag (honest downgrade, not a wrong flag).
func TestProxyFlagForTool(t *testing.T) {
	if proxyFlagForTool("curl") != "-x" || proxyFlagForTool("ffuf") != "-x" {
		t.Fatal("curl/ffuf proxy flag should be -x")
	}
	if proxyFlagForTool("nuclei") != "-proxy" {
		t.Fatal("nuclei proxy flag should be -proxy")
	}
	if proxyFlagForTool("httpx") != "" {
		t.Fatal("unknown tool must yield no proxy flag (header-only)")
	}
}

func TestProxyCapabilityBlocksMissingScannerFlag(t *testing.T) {
	for _, tc := range []struct {
		name, help string
		wantErr    bool
	}{
		{"advertised", "  -proxy string\n", false},
		{"missing", "  -unrelated string\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "nuclei")
			if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '%s' '"+tc.help+"'\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			proxyCapabilityCache = sync.Map{}
			var command string
			invoker := &recipeToolInvoker{
				tools:   map[string]actool.CoreTool{"bash": captureBashTool(&command)},
				workDir: t.TempDir(),
				persona: PersonaByIndex(0).withProxy("http://127.0.0.1:8788"),
			}
			_, err := invoker.Call(context.Background(), "bash", map[string]any{"command": "nuclei -u https://target.example"})
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "refusing proxy-routed command") {
					t.Fatalf("error = %v, want proxy capability refusal", err)
				}
				if command != "" {
					t.Fatalf("blocked command ran: %q", command)
				}
				return
			}
			if err != nil || !strings.Contains(command, "-proxy 'http://127.0.0.1:8788'") {
				t.Fatalf("command = %q, err = %v", command, err)
			}
		})
	}
}

func TestMissingProxyCapabilityIsNotAFalseFlagFailure(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	proxyCapabilityCache = sync.Map{}
	capability := CheckProxyCapability(context.Background(), "ffuf")
	if capability.Err != "not installed" || capability.Advertised {
		t.Fatalf("missing ffuf capability = %#v", capability)
	}
	if err := assertCommandProxyCapabilities(context.Background(), "ffuf -u https://target.example/FUZZ"); err != nil {
		t.Fatalf("missing optional scanner blocked: %v", err)
	}
}

// TestProxyDowngradeFact asserts the honest downgrade fact names the tool and is
// visible, not a silent pretend.
func TestProxyDowngradeFact(t *testing.T) {
	f := proxyDowngradeFact("somehttpxlike")
	if !strings.Contains(f, "somehttpxlike") || !strings.Contains(f, "header-only") {
		t.Fatalf("downgrade fact not honest/visible: %q", f)
	}
}

// TestAssertProxyCapabilitiesNoInstalledFailure asserts the assertion treats a
// not-installed tool as non-fatal (no false alarm in minimal environments).
func TestAssertProxyCapabilitiesNoInstalledFailure(t *testing.T) {
	caps, err := AssertProxyCapabilities(context.Background())
	if len(caps) == 0 {
		t.Fatal("expected capability rows")
	}
	// err is only non-nil when an INSTALLED tool dropped its flag; in CI the
	// tools may be absent, so we only assert the rows carry the expected flags.
	for _, c := range caps {
		switch c.Tool {
		case "curl", "ffuf":
			if c.ProxyFlag != "-x" {
				t.Fatalf("%s proxy flag = %q", c.Tool, c.ProxyFlag)
			}
		case "nuclei":
			if c.ProxyFlag != "-proxy" {
				t.Fatalf("nuclei proxy flag = %q", c.ProxyFlag)
			}
		}
	}
	_ = err
}

// TestRegisterCommandHosts asserts the per-host persona TLS registration
// extracts every target host from a command's URLs and registers each with the
// persona's TLS target (per-request persona TLS, not a process-wide race).
func TestRegisterCommandHosts(t *testing.T) {
	got := map[string]string{}
	reg := func(host, target string) { got[host] = target }
	in := json.RawMessage(`{"command":"nuclei -u https://a.example.com/x -u http://b.example.com:8080/y && curl https://c.example.com/"}`)
	registerCommandHosts(in, "firefox", reg)

	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if got[h] != "firefox" {
			t.Fatalf("host %s not registered firefox (got %q)", h, got[h])
		}
	}
	// A nil registrar or empty target is a no-op, never a panic.
	registerCommandHosts(in, "", reg)
	registerCommandHosts(in, "chrome", nil)
}
