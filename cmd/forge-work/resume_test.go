package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"forge/internal/workstate"
)

func TestResumeCleanAndDirtyTree(t *testing.T) {
	requireGit(t)
	dir := setupRepo(t)
	t.Chdir(dir)

	var out, errw bytes.Buffer
	if code := run([]string{"resume"}, &out, &errw); code != 0 {
		t.Fatalf("clean resume exit = %d, stderr = %s", code, errw.String())
	}
	stdout := out.String()
	for _, want := range []string{
		"Plan: test-plan",
		"Tasks: 1 done, 1 open, 1 gap",
		"Next task: 2. do the thing",
		"Stale heartbeats: none",
		"HEAD:",
		"Resume: clean tree, resumable.",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout)
		}
	}

	// Heartbeat files are runtime state and must not block resume.
	if _, err := workstate.WriteHeartbeat(filepath.Join(dir, ".omo", "run"), workstate.Heartbeat{
		Session: "ses_test", Task: "2", Phase: "implement", UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errw.Reset()
	if code := run([]string{"resume"}, &out, &errw); code != 0 {
		t.Fatalf("resume with heartbeat exit = %d, stderr = %s", code, errw.String())
	}

	if err := os.WriteFile(filepath.Join(dir, "tracked.txt"), []byte("modified"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errw.Reset()
	if code := run([]string{"resume"}, &out, &errw); code != 2 {
		t.Fatalf("dirty resume exit = %d, want 2; stderr = %s", code, errw.String())
	}
	if !strings.Contains(errw.String(), "working tree is dirty") || !strings.Contains(errw.String(), "--stash") {
		t.Fatalf("dirty resume stderr lacks guidance:\n%s", errw.String())
	}
	if !strings.Contains(errw.String(), "  tracked.txt") {
		t.Fatalf("dirty path was mangled (porcelain status column):\n%s", errw.String())
	}

	out.Reset()
	errw.Reset()
	if code := run([]string{"resume", "--stash"}, &out, &errw); code != 0 {
		t.Fatalf("resume --stash exit = %d, stderr = %s", code, errw.String())
	}
	if !strings.Contains(out.String(), "Stashed working tree changes") {
		t.Fatalf("resume --stash stdout lacks stash notice:\n%s", out.String())
	}
}

func TestResumeExplicitPlanAndStaleHeartbeat(t *testing.T) {
	requireGit(t)
	dir := setupRepo(t)
	t.Chdir(dir)

	other := filepath.Join(dir, ".omo", "plans", "other.md")
	if err := os.WriteFile(other, []byte("- [ ] F1. other task\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "add other plan")
	if _, err := workstate.WriteHeartbeat(filepath.Join(dir, ".omo", "run"), workstate.Heartbeat{
		Session: "ses_stale", Task: "1", Phase: "verify", UpdatedAt: time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	var out, errw bytes.Buffer
	if code := run([]string{"resume", "--plan", other}, &out, &errw); code != 0 {
		t.Fatalf("resume exit = %d, stderr = %s", code, errw.String())
	}
	stdout := out.String()
	if !strings.Contains(stdout, "Next task: F1. other task") {
		t.Fatalf("stdout missing explicit plan task:\n%s", stdout)
	}
	if !strings.Contains(stdout, "session=ses_stale") || !strings.Contains(stdout, "interrupted") {
		t.Fatalf("stdout missing stale heartbeat:\n%s", stdout)
	}
}

func TestResumeMissingBoulder(t *testing.T) {
	requireGit(t)
	dir := t.TempDir()
	git(t, dir, "init")
	git(t, dir, "commit", "--allow-empty", "-m", "init")
	t.Chdir(dir)

	var out, errw bytes.Buffer
	if code := run([]string{"resume"}, &out, &errw); code != 1 {
		t.Fatalf("exit = %d, want 1; stderr = %s", code, errw.String())
	}
	if !strings.Contains(errw.String(), "no active plan") {
		t.Fatalf("stderr = %s", errw.String())
	}
}

func setupRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init")

	planDir := filepath.Join(dir, ".omo", "plans")
	if err := os.MkdirAll(planDir, 0o755); err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(planDir, "test-plan.md")
	plan := "# Test plan\n\n- [x] 1. done task\n- [ ] 2. do the thing\n- [~] F1. gap task\n"
	if err := os.WriteFile(planPath, []byte(plan), 0o644); err != nil {
		t.Fatal(err)
	}
	boulder := fmt.Sprintf(`{
  "active_work_id": "work-1",
  "works": {
    "work-1": {
      "active_plan": %q,
      "plan_name": "test-plan",
      "status": "running"
    }
  }
}`, planPath)
	if err := os.WriteFile(filepath.Join(dir, ".omo", "boulder.json"), []byte(boulder), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "tracked.txt"), []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "seed plan")
	return dir
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	full := append([]string{"-C", dir}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=forge-work-test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=forge-work-test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}
