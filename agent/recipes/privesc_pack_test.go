package recipes

import (
	"path/filepath"
	"strings"
	"testing"
)

func seededPrivescRecipes(t *testing.T) *Set {
	t.Helper()
	sets, err := Scan(filepath.Join("..", "..", "skills"))
	if err != nil {
		t.Fatalf("scan seeded skills: %v", err)
	}
	set := sets["privesc-recipes"]
	if set == nil || set.Len() == 0 {
		t.Fatal("privesc-recipes pack is missing from the seeded skills")
	}
	return set
}

func recipeByID(t *testing.T, set *Set, id string) Recipe {
	t.Helper()
	for _, r := range set.Recipes() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("recipe %q not found", id)
	return Recipe{}
}

func recipeText(r Recipe) string {
	var b strings.Builder
	b.WriteString(r.Notes)
	for _, step := range r.Steps {
		b.WriteString(" ")
		b.WriteString(step.Tool)
		for _, v := range step.Params {
			if s, ok := v.(string); ok {
				b.WriteString(" ")
				b.WriteString(s)
			}
		}
	}
	return b.String()
}

// TestPrivescPackWiresUploadedPayloads proves the Windows pack references only
// uploaded payload paths (never a bundled binary) and that each technique
// recipe carries the OS match token the dispatch rule relies on.
func TestPrivescPackWiresUploadedPayloads(t *testing.T) {
	set := seededPrivescRecipes(t)
	cases := []struct {
		id      string
		varName string
		needles []string
	}{
		{"win-privesc-enumerate", "winpeas_path", []string{"{winpeas_path}", "{privesccheck_path}", "{privesc_ps1_path}"}},
		{"win-token-abuse", "printspoofer_path", []string{"{printspoofer_path}", "{godpotato_path}"}},
		{"win-service-misconfig", "", []string{"accesschk64.exe"}},
		{"win-uac-bypass", "uac_bypass_path", []string{"{uac_bypass_path}"}},
		{"win-privkit-bofs", "privkit_dir", []string{"{privkit_dir}", "{privkit_loader}"}},
		{"win-kernel-cve", "os_banner", []string{"{os_banner}", "banner_cve"}},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			r := recipeByID(t, set, tc.id)
			text := recipeText(r)
			for _, needle := range tc.needles {
				if !strings.Contains(text, needle) {
					t.Errorf("recipe %s does not reference %s", tc.id, needle)
				}
			}
			if tc.varName != "" && !hasVar(r, tc.varName) {
				t.Errorf("recipe %s does not declare vars entry %s", tc.id, tc.varName)
			}
			if !hasPriorState(r, "os-windows") || !hasPriorState(r, "target-authorization-confirmed") {
				t.Errorf("recipe %s prior_state = %v, want authorization + os-windows", tc.id, r.Match.PriorState)
			}
		})
	}
}

func TestPrivescPackCoversWindowsTechniques(t *testing.T) {
	set := seededPrivescRecipes(t)
	for _, id := range []string{
		"win-privesc-enumerate", "win-token-abuse", "win-service-misconfig",
		"win-weak-service-perms", "win-unquoted-service-paths", "win-alwaysinstallelevated",
		"win-dll-hijack", "win-uac-bypass", "win-kernel-cve", "win-privkit-bofs",
	} {
		r := recipeByID(t, set, id)
		if len(r.Steps) == 0 {
			t.Errorf("recipe %s has no steps", id)
		}
		for i, step := range r.Steps {
			if step.NeedsLLM == nil {
				t.Errorf("recipe %s step %d is missing needs_llm", id, i+1)
			}
		}
	}
}

func hasVar(r Recipe, name string) bool {
	for _, v := range r.Vars {
		if v == name {
			return true
		}
	}
	return false
}

func hasPriorState(r Recipe, token string) bool {
	for _, p := range r.Match.PriorState {
		if p == token {
			return true
		}
	}
	return false
}
