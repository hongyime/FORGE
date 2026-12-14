package recipes

import (
	"os"
	"path/filepath"
	"testing"
)

func packTestRecipe(t *testing.T, dir, file, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

const packRecipeYAML = "id: pack-probe\n" +
	"match:\n  goal_type: [recon]\n  asset_type: [service]\nnotes: \"probe {url}\"\n" +
	"steps:\n" +
	"  - tool: bash\n" +
	"    params:\n      command: \"echo {url}\"\n" +
	"    needs_llm: false\n" +
	"    timeout_seconds: 30\n" +
	"preconditions: [target-authorization-confirmed]\n"

func TestPackIndexGate(t *testing.T) {
	dir := t.TempDir()
	packTestRecipe(t, dir, "pack-probe.yaml", packRecipeYAML)
	idx, err := BuildPackIndex(dir, map[string]PackMeta{
		"pack-probe": {Phases: []string{"recon"}, Capabilities: []string{"bash"}, TimeoutSeconds: 60, SyncRunRef: "run_test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if idx.Len() != 1 {
		t.Fatalf("len = %d, want 1", idx.Len())
	}
	ev := []string{"target-authorization-confirmed"}
	if err := idx.Check("pack-probe", "recon", "bash", ev, 30); err != nil {
		t.Fatalf("allow case denied: %v", err)
	}
	if err := idx.Check("pack-probe", "exploit", "bash", ev, 30); err == nil {
		t.Fatal("wrong phase allowed")
	}
	if err := idx.Check("pack-probe", "recon", "sqlmap", ev, 30); err == nil {
		t.Fatal("unknown capability allowed")
	}
	if err := idx.Check("pack-probe", "recon", "bash", nil, 30); err == nil {
		t.Fatal("missing predecessor allowed")
	}
	if err := idx.Check("pack-probe", "recon", "bash", ev, 3600); err == nil {
		t.Fatal("timeout-cap violation allowed")
	}
	if err := idx.Check("nope", "recon", "bash", ev, 30); err == nil {
		t.Fatal("unknown recipe allowed")
	}
}

func TestPackIndexTamperDenied(t *testing.T) {
	dir := t.TempDir()
	packTestRecipe(t, dir, "pack-probe.yaml", packRecipeYAML)
	idx, err := BuildPackIndex(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Post-index body tamper invalidates the pinned hash.
	packTestRecipe(t, dir, "pack-probe.yaml", packRecipeYAML+"# tampered\n")
	if err := idx.Check("pack-probe", "recon", "", []string{"target-authorization-confirmed"}, 0); err == nil {
		t.Fatal("tampered recipe allowed")
	}
}

func TestPackIndexRejectsInvalidBundle(t *testing.T) {
	dir := t.TempDir()
	packTestRecipe(t, dir, "bad.yaml", packRecipeYAML+"bogus_field: 1\n")
	if _, err := BuildPackIndex(dir, nil); err == nil {
		t.Fatal("invalid bundle indexed")
	}
}
