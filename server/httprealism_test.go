package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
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
