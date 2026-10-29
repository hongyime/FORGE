package server

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"forge/agent/recipes"
)

// TestADRecipesNoRawSecret proves no recipe note or generated command carries a
// literal NT hash, Kerberos blob or password assignment.
func TestADRecipesNoRawSecret(t *testing.T) {
	set := loadADRecipes(t)
	ntHash := regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	krbBlob := regexp.MustCompile(`\$krb5(tgs|asrep)\$[A-Za-z0-9+/]{20,}`)
	password := regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*[^\s*]`)

	for _, id := range adRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := adRecipeByID(t, set, id)
			text := r.Notes
			for _, step := range r.Steps {
				if cmd, ok := step.Params["command"].(string); ok {
					text += "\n" + cmd
				}
				if obj, ok := step.Params["objective"].(string); ok {
					text += "\n" + obj
				}
			}
			if loc := ntHash.FindString(text); loc != "" {
				t.Errorf("literal NTLM-sized hash in recipe: %q", loc)
			}
			if loc := krbBlob.FindString(text); loc != "" {
				t.Errorf("literal Kerberos blob in recipe: %q", loc)
			}
			if loc := password.FindString(text); loc != "" {
				t.Errorf("literal password assignment in recipe: %q", loc)
			}
			low := strings.ToLower(r.Notes)
			if !strings.Contains(low, "handle") {
				t.Error("notes do not state that the secret is referenced by handle")
			}
			if !strings.Contains(low, "mask") {
				t.Error("notes do not state that output is masked")
			}
		})
	}
}

// TestADRecipesToolPresenceSkip runs each guard with an empty PATH and proves
// it prints its skip marker and exits 0 instead of failing the task.
func TestADRecipesToolPresenceSkip(t *testing.T) {
	set := loadADRecipes(t)
	vars := adPlaceholderVars()
	emptyPath := t.TempDir()

	for _, id := range adRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := adRecipeByID(t, set, id)
			guard := adSubstitute(t, adStepCommand(t, r.Steps[0], 0), vars)
			cmd := exec.Command("/bin/bash", "-c", guard)
			cmd.Env = []string{"PATH=" + emptyPath, "HOME=" + t.TempDir()}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("guard exited non-zero with empty PATH: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), "skip="+id) {
				t.Fatalf("guard did not print skip=%s:\n%s", id, out)
			}
			t.Logf("recipe=%s skip_ok=true", id)
		})
	}
}

// TestADRecipesMetadata pins the scheduling metadata ticket 28 requires.
func TestADRecipesMetadata(t *testing.T) {
	set := loadADRecipes(t)
	allowedEntry := map[string]bool{"none": true, "low-priv-creds": true, "admin": true}
	allowedProduce := map[string]bool{"creds": true, "foothold": true, "persistence": true, "data": true}

	for _, id := range adRecipeIDs {
		t.Run(id, func(t *testing.T) {
			r := adRecipeByID(t, set, id)
			if r.Noise < 3 || r.Noise > 5 {
				t.Errorf("noise = %d, want 3..5", r.Noise)
			}
			if !allowedEntry[r.Entry] {
				t.Errorf("entry = %q, want none, low-priv-creds or admin", r.Entry)
			}
			if len(r.Produces) == 0 {
				t.Error("produces is empty")
			}
			for _, p := range r.Produces {
				if !allowedProduce[p] {
					t.Errorf("produces value %q is not one of creds/foothold/persistence", p)
				}
			}
			if r.Reversible {
				t.Error("reversible must be false: the technique leaves an irreversible audit or session event")
			}
			if len(r.Preconditions) == 0 {
				t.Error("preconditions are empty")
			}
		})
	}
}

// TestLateralADKerberoastCommandGenerated prints the substituted kerberoast
// command so the manual-QA report can paste it, and pins the credential handle
// and masking seams.
func TestLateralADKerberoastCommandGenerated(t *testing.T) {
	set := loadADRecipes(t)
	r := adRecipeByID(t, set, "ad-kerberoast")
	vars := adPlaceholderVars()
	var work recipes.Step
	for _, step := range r.Steps {
		cmd, ok := step.Params["command"].(string)
		if ok && strings.Contains(cmd, "GetUserSPNs") && strings.Contains(cmd, "mask_secret") {
			work = step
			break
		}
	}
	if work.Tool == "" {
		t.Fatal("ad-kerberoast has no GetUserSPNs work step")
	}
	generated := adSubstitute(t, adStepCommand(t, work, 0), vars)
	for _, want := range []string{
		"GetUserSPNs", "-request", "-outputfile", "KRB5CCNAME=\"/tmp/forge-test/krb5cc\"",
		"mask_secret", "max_attempts=2", "delay_seconds=2", "stop_after_failures=2",
		"krb5tgs",
	} {
		if !strings.Contains(generated, want) {
			t.Errorf("generated kerberoast command is missing %q", want)
		}
	}
	if strings.Contains(generated, "ntlmhash") {
		t.Error("generated command resolves a raw hash literal")
	}
	t.Logf("generated kerberoast command:\n%s", generated)
}
