package recipes

import (
	"strings"
	"testing"
)

// TestWinPrivescRecipesWireUploadedPayloads proves the Windows half of the
// privesc-recipes pack exists, references the uploaded payload names (never a
// download), and that the recipes this ticket authors run only on the target
// transport and end with a planner handoff instead of executing an escalation.
func TestWinPrivescRecipesWireUploadedPayloads(t *testing.T) {
	sets := packSets(t)
	set := sets["privesc-recipes"]
	if set == nil {
		t.Fatal("privesc-recipes pack has no recipes")
	}
	for _, id := range []string{
		"win-privesc-enumerate", "win-token-abuse", "win-service-misconfig", "win-weak-service-perms",
		"win-unquoted-service-paths", "win-alwaysinstallelevated", "win-dll-hijack",
		"win-uac-bypass", "win-kernel-cve", "win-privkit-bofs",
	} {
		r := mustRecipe(t, set, id)
		if len(r.Steps) == 0 {
			t.Errorf("%s: no steps", id)
		}
		for i, step := range r.Steps {
			if step.NeedsLLM == nil {
				t.Errorf("%s step %d: missing needs_llm", id, i+1)
			}
		}
	}

	for _, id := range []string{"win-privesc-enumerate", "win-token-abuse", "win-dll-hijack", "win-uac-bypass", "win-kernel-cve"} {
		r := mustRecipe(t, set, id)
		last := r.Steps[len(r.Steps)-1]
		if last.NeedsLLM == nil || !*last.NeedsLLM {
			t.Errorf("%s: last step must hand off to the planner", id)
		}
		for i, step := range r.Steps[:len(r.Steps)-1] {
			if strings.ToLower(step.Tool) != "bash" {
				t.Errorf("%s step %d: tool = %q, want bash", id, i+1, step.Tool)
			}
			if step.Transport != TransportTarget {
				t.Errorf("%s step %d: transport = %q, want %q", id, i+1, step.Transport, TransportTarget)
			}
			if step.TimeoutSeconds <= 0 {
				t.Errorf("%s step %d: timeout_seconds = %d", id, i+1, step.TimeoutSeconds)
			}
		}
	}

	enum := mustRecipe(t, set, "win-privesc-enumerate")
	for _, want := range []string{"winpeas_path", "privesccheck_path", "privesc_ps1_path"} {
		if !containsString(enum.Vars, want) {
			t.Errorf("win-privesc-enumerate: var %q is not declared", want)
		}
	}
	var commands strings.Builder
	for _, step := range enum.Steps {
		if cmd, ok := step.Params["command"].(string); ok {
			commands.WriteString(cmd)
			commands.WriteString("\n")
		}
	}
	joined := commands.String()
	for _, want := range []string{
		"{winpeas_path}", "{privesccheck_path}", "{privesc_ps1_path}",
		"C:/Windows/Temp/forge", "privkit",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("win-privesc-enumerate: command does not reference %q", want)
		}
	}
	lower := strings.ToLower(joined)
	for _, banned := range []string{
		"invoke-webrequest", "downloadstring", "net.webclient", "start-bitstransfer",
		"bitsadmin", "certutil -urlcache", "curl ", "wget ",
	} {
		if strings.Contains(lower, banned) {
			t.Errorf("win-privesc-enumerate downloads a payload (%q)", banned)
		}
	}
	if !strings.Contains(strings.ToLower(enum.Notes), "uploaded") {
		t.Error("win-privesc-enumerate: notes must state that payloads are uploaded")
	}

	for _, tc := range []struct{ id, varName string }{
		{"win-token-abuse", "printspoofer_path"},
		{"win-token-abuse", "godpotato_path"},
		{"win-uac-bypass", "uac_bypass_path"},
		{"win-kernel-cve", "os_banner"},
		{"win-privkit-bofs", "privkit_dir"},
		{"win-privkit-bofs", "privkit_loader"},
	} {
		r := mustRecipe(t, set, tc.id)
		if !containsString(r.Vars, tc.varName) {
			t.Errorf("%s: var %q is not declared", tc.id, tc.varName)
		}
		if !strings.Contains(recipeParamsText(r), "{"+tc.varName+"}") {
			t.Errorf("%s: no step or note references {%s}", tc.id, tc.varName)
		}
	}
}

func recipeParamsText(r Recipe) string {
	var b strings.Builder
	b.WriteString(r.Notes)
	for _, step := range r.Steps {
		for _, v := range step.Params {
			if s, ok := v.(string); ok {
				b.WriteString(" ")
				b.WriteString(s)
			}
		}
	}
	return b.String()
}

func containsString(list []string, want string) bool {
	for _, value := range list {
		if value == want {
			return true
		}
	}
	return false
}
