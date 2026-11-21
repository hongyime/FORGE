package recipes

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestSeededRecipesUseDefaultMeta proves the shipped recipes rely on the
// documented metadata defaults. Capability packs that declare scheduling
// metadata on purpose are covered by their own pack tests instead.
func TestSeededRecipesUseDefaultMeta(t *testing.T) {
	catalog, err := Scan(filepath.Join(repoRoot(t), "skills"))
	if err != nil {
		t.Fatalf("Scan seeded skills: %v", err)
	}
	declaresMeta := map[string]bool{
		"auth-browser-recipes":   true,
		"chain-recipes":          true,
		"cloud-recipes-aws":      true,
		"cloud-recipes-azure":    true,
		"cloud-recipes-gcp":      true,
		"cloud-recipes-k8s":      true,
		"cve-recipes":            true,
		"exfil-recipes":          true,
		"lateral-recipes-ad":     true,
		"lolbins-recipes":        true,
		"persistence-recipes":    true,
		"privesc-recipes":        true,
		"service-attack-recipes": true,
		"service-enum-recipes":   true,
		"web-attack-recipes":     true,
	}
	total := 0
	for skill, set := range catalog {
		if declaresMeta[skill] {
			continue
		}
		for _, r := range set.Recipes() {
			total++
			if r.Noise != 3 {
				t.Errorf("%s/%s noise = %d, want default 3", skill, r.ID, r.Noise)
			}
			if r.Entry != "none" {
				t.Errorf("%s/%s entry = %q, want default none", skill, r.ID, r.Entry)
			}
			if !r.Reversible {
				t.Errorf("%s/%s reversible = false, want default true", skill, r.ID)
			}
			if len(r.Produces) != 0 || len(r.Preconditions) != 0 {
				t.Errorf("%s/%s produces/preconditions = %v/%v, want empty", skill, r.ID, r.Produces, r.Preconditions)
			}
		}
	}
	if total == 0 {
		t.Fatal("no seeded recipes loaded")
	}
}

func TestRecipeMetadataOverrideRoundTrip(t *testing.T) {
	dir := t.TempDir()
	writeRecipeFile(t, dir, "meta.yaml", `id: meta-recipe
notes: n
steps: [{tool: bash, params: {x: y}, needs_llm: false, timeout_seconds: 5}]
noise: 0
entry: admin
produces: [creds, foothold]
reversible: false
preconditions: [valid-credential]
`)
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	r := set.Recipes()[0]
	if r.Noise != 0 {
		t.Errorf("noise = %d, want explicit 0", r.Noise)
	}
	if r.Entry != "admin" {
		t.Errorf("entry = %q, want admin", r.Entry)
	}
	if len(r.Produces) != 2 || r.Produces[0] != "creds" || r.Produces[1] != "foothold" {
		t.Errorf("produces = %v, want [creds foothold]", r.Produces)
	}
	if r.Reversible {
		t.Error("reversible = true, want explicit false")
	}
	if len(r.Preconditions) != 1 || r.Preconditions[0] != "valid-credential" {
		t.Errorf("preconditions = %v, want [valid-credential]", r.Preconditions)
	}
}

func TestRecipeMetadataValidation(t *testing.T) {
	const steps = "steps: [{tool: bash, params: {x: y}, needs_llm: false, timeout_seconds: 5}]\n"
	cases := []struct {
		name   string
		body   string
		want   string
		wantID bool
	}{
		{
			name:   "noise too high",
			body:   "id: meta-recipe\nnotes: n\n" + steps + "noise: 6\n",
			want:   "noise 6 out of range 0..5",
			wantID: true,
		},
		{
			name:   "noise negative",
			body:   "id: meta-recipe\nnotes: n\n" + steps + "noise: -1\n",
			want:   "noise -1 out of range 0..5",
			wantID: true,
		},
		{
			name:   "unknown entry",
			body:   "id: meta-recipe\nnotes: n\n" + steps + "entry: bogus\n",
			want:   `unknown entry "bogus"`,
			wantID: true,
		},
		{
			name:   "unknown produces",
			body:   "id: meta-recipe\nnotes: n\n" + steps + "produces: [creds, bogus]\n",
			want:   `unknown produces value "bogus"`,
			wantID: true,
		},
		{
			name: "unknown metadata key stays strict",
			body: "id: meta-recipe\nnotes: n\n" + steps + "noize: 1\n",
			want: "field noize not found",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRecipeFile(t, dir, "r.yaml", tc.body)
			_, err := LoadDir(dir)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadDir err=%v, want substring %q", err, tc.want)
			}
			if tc.wantID && !strings.Contains(err.Error(), `"meta-recipe"`) {
				t.Fatalf("LoadDir err=%v, want the recipe id", err)
			}
		})
	}
}
