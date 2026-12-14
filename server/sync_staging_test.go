package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validRecipeYAML(id string) string {
	return "id: " + id + "\n" +
		"notes: \"check on authorized {url}\"\n" +
		"steps:\n" +
		"  - tool: bash\n" +
		"    params:\n" +
		"      command: \"echo ok {url}\"\n" +
		"    needs_llm: false\n" +
		"    timeout_seconds: 10\n"
}

func writeTestRecipe(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestRunStagedSyncPromotesValidCandidate(t *testing.T) {
	active := filepath.Join(t.TempDir(), "recipes")
	writeTestRecipe(t, active, "old.yaml", validRecipeYAML("old-recipe"))
	prior, _, err := TreeHash(active)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runStagedSync(active, false, "kev", "test", "v1", func(candidate string) (int64, error) {
		writeTestRecipe(t, candidate, "new.yaml", validRecipeYAML("new-recipe"))
		return 1, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Outcome != "promoted" {
		t.Fatalf("outcome = %q, want promoted", out.Outcome)
	}
	if out.PriorSHA256 != prior || out.PromotedSHA256 == prior {
		t.Fatalf("prior=%s promoted=%s want-promoted-hash != prior", out.PriorSHA256, out.PromotedSHA256)
	}
	after, _, _ := TreeHash(active)
	if after != out.PromotedSHA256 {
		t.Fatalf("promoted hash %s != disk hash %s", out.PromotedSHA256, after)
	}
	if _, err := os.Stat(filepath.Join(active, "new.yaml")); err != nil {
		t.Fatalf("promoted file missing: %v", err)
	}
}

func TestRunStagedSyncNoOpKeepsHash(t *testing.T) {
	active := filepath.Join(t.TempDir(), "recipes")
	writeTestRecipe(t, active, "old.yaml", validRecipeYAML("old-recipe"))
	before, _, _ := TreeHash(active)
	out, err := runStagedSync(active, false, "kev", "test", "v1", func(candidate string) (int64, error) {
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Outcome != "no_op" || out.PromotedSHA256 != before {
		t.Fatalf("outcome=%q promoted=%s want no_op/%s", out.Outcome, out.PromotedSHA256, before)
	}
}

func TestRunStagedSyncQuarantinesInvalidAndDuplicate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"malformed", "id: [unclosed\n"},
		{"duplicate", validRecipeYAML("old-recipe")},
		{"unknown-field", validRecipeYAML("new-recipe") + "bogus_field: 1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active := filepath.Join(t.TempDir(), "recipes")
			writeTestRecipe(t, active, "old.yaml", validRecipeYAML("old-recipe"))
			before, _, _ := TreeHash(active)
			out, err := runStagedSync(active, false, "kev", "test", "v1", func(candidate string) (int64, error) {
				writeTestRecipe(t, candidate, "bad.yaml", tc.content)
				return 1, nil
			})
			if err == nil {
				t.Fatal("expected validation error")
			}
			if out.Outcome != "quarantined" {
				t.Fatalf("outcome = %q, want quarantined", out.Outcome)
			}
			after, _, _ := TreeHash(active)
			if after != before {
				t.Fatalf("active tree mutated on quarantine: %s != %s", after, before)
			}
			qroot := filepath.Join(filepath.Dir(active), ".forge-sync-staging", "quarantine")
			entries, rerr := os.ReadDir(qroot)
			if rerr != nil || len(entries) == 0 {
				t.Fatalf("quarantine record missing: %v entries=%d", rerr, len(entries))
			}
			if strings.Contains(out.ValidationRef, "\n") {
				t.Fatalf("validation_ref not bounded: %q", out.ValidationRef)
			}
		})
	}
}

func TestRunStagedSyncDryRunDoesNotPromote(t *testing.T) {
	active := filepath.Join(t.TempDir(), "recipes")
	writeTestRecipe(t, active, "old.yaml", validRecipeYAML("old-recipe"))
	before, _, _ := TreeHash(active)
	out, err := runStagedSync(active, true, "kev", "test", "v1", func(candidate string) (int64, error) {
		writeTestRecipe(t, candidate, "new.yaml", validRecipeYAML("new-recipe"))
		return 1, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Outcome != "validated" {
		t.Fatalf("outcome = %q, want validated", out.Outcome)
	}
	after, _, _ := TreeHash(active)
	if after != before {
		t.Fatal("dry-run mutated active tree")
	}
	if _, err := os.Stat(filepath.Join(active, "new.yaml")); !os.IsNotExist(err) {
		t.Fatalf("dry-run promoted file: err=%v", err)
	}
}
