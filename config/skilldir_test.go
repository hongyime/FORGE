package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func writeSkillPack(t *testing.T, dir, name string) {
	t.Helper()
	pack := filepath.Join(dir, name)
	if err := os.MkdirAll(pack, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", pack, err)
	}
	body := "---\nname: " + name + "\ndescription: demo pack\n---\n"
	if err := os.WriteFile(filepath.Join(pack, "SKILL.md"), []byte(body), 0o644); err != nil {
		t.Fatalf("write SKILL.md: %v", err)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Dir(filepath.Dir(file))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s has no go.mod: %v", root, err)
	}
	return root
}

// An empty skills/ next to the executable (dist/<arch>/skills from an earlier
// version) must never shadow the pack directory above it, and the result must
// not change with the working directory.
func TestResolveShippedSkillDirSkipsEmptyDirRegardlessOfCwd(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "dist", "amd64")
	if err := os.MkdirAll(filepath.Join(base, "skills"), 0o755); err != nil {
		t.Fatalf("mkdir empty skills: %v", err)
	}
	writeSkillPack(t, filepath.Join(root, "skills"), "pack-a")

	otherCwd := t.TempDir()
	t.Chdir(otherCwd)

	got := ResolveShippedSkillDir(base, otherCwd)
	want := filepath.Join(root, "skills")
	if got != want {
		t.Fatalf("ResolveShippedSkillDir = %q, want %q", got, want)
	}
}

func TestResolveShippedSkillDirFallsBackToCwdAncestors(t *testing.T) {
	root := t.TempDir()
	writeSkillPack(t, filepath.Join(root, "skills"), "pack-a")
	cwd := filepath.Join(root, "work", "nested")
	if err := os.MkdirAll(cwd, 0o755); err != nil {
		t.Fatalf("mkdir cwd: %v", err)
	}

	got := ResolveShippedSkillDir(t.TempDir(), cwd)
	want := filepath.Join(root, "skills")
	if got != want {
		t.Fatalf("ResolveShippedSkillDir = %q, want %q", got, want)
	}
}

func TestResolveShippedSkillDirReturnsEmptyWhenNoPacksExist(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "skills"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if got := ResolveShippedSkillDir(base, t.TempDir()); got != "" {
		t.Fatalf("ResolveShippedSkillDir = %q, want empty", got)
	}
}

func TestSkillDirExplicitSourcesWin(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	fromConfig := filepath.Join(dir, "from-config")
	fromEnv := filepath.Join(dir, "from-env")
	if err := os.WriteFile(cfgPath, []byte(`{"skill_dir":"`+fromConfig+`"}`), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("FORGE_CONFIG", cfgPath)

	t.Setenv("FORGE_SKILL_DIR", fromEnv)
	if got := SkillDir(); got != fromEnv {
		t.Fatalf("env override: got %q, want %q", got, fromEnv)
	}

	t.Setenv("FORGE_SKILL_DIR", "")
	if got := SkillDir(); got != fromConfig {
		t.Fatalf("config override: got %q, want %q", got, fromConfig)
	}
}

// The deployed binary lives in dist/<arch>/ while the packs live at the repo
// root, so default resolution must climb out of the executable directory.
func TestSkillDirFindsRepositoryPacksFromDistRuntime(t *testing.T) {
	root := repoRoot(t)
	want := filepath.Join(root, "skills")

	if got := ResolveShippedSkillDir(filepath.Join(root, "dist", "amd64"), t.TempDir()); got != want {
		t.Fatalf("ResolveShippedSkillDir = %q, want %q", got, want)
	}

	t.Setenv("FORGE_SKILL_DIR", "")
	t.Setenv("FORGE_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	if got := SkillDir(); got != want {
		t.Fatalf("SkillDir = %q, want %q", got, want)
	}

	packs := countSkillPacks(t, want)
	if packs < 32 {
		t.Fatalf("repository ships %d skill packs, want at least 32", packs)
	}
}

func countSkillPacks(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, e.Name(), "SKILL.md")); err == nil {
			n++
		}
	}
	return n
}
