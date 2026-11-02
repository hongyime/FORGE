package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWaveStartCreatesWorktreeAndBranch(t *testing.T) {
	dir := waveRepo(t)
	t.Chdir(dir)
	wt := filepath.Join(t.TempDir(), "wt")

	var out, errw bytes.Buffer
	if code := run([]string{"wave", "start", "--plan", "p1", "--wave", "w1", "--path", wt}, &out, &errw); code != 0 {
		t.Fatalf("wave start exit = %d, stderr = %s", code, errw.String())
	}
	if !strings.Contains(out.String(), "Worktree: "+wt) || !strings.Contains(out.String(), "Branch: work/p1-w1") {
		t.Fatalf("start output missing path or branch:\n%s", out.String())
	}
	if info, err := os.Stat(wt); err != nil || !info.IsDir() {
		t.Fatalf("worktree not created: %v", err)
	}
	branchOut, err := exec.Command("git", "-C", dir, "show-ref", "--verify", "refs/heads/work/p1-w1").CombinedOutput()
	if err != nil {
		t.Fatalf("branch not created: %v\n%s", err, branchOut)
	}

	out.Reset()
	errw.Reset()
	if code := run([]string{"wave", "start", "--plan", "p1", "--wave", "w1", "--path", wt}, &out, &errw); code != 1 {
		t.Fatalf("start over existing path exit = %d, want 1", code)
	}
	if !strings.Contains(errw.String(), "already exists") {
		t.Fatalf("stderr = %s", errw.String())
	}

	out.Reset()
	errw.Reset()
	other := filepath.Join(t.TempDir(), "wt2")
	if code := run([]string{"wave", "start", "--plan", "p1", "--wave", "w1", "--path", other}, &out, &errw); code != 1 {
		t.Fatalf("start over existing branch exit = %d, want 1", code)
	}
	if !strings.Contains(errw.String(), "branch already exists") {
		t.Fatalf("stderr = %s", errw.String())
	}
}

func TestWaveLandWithPassingVerifyMergesAndRemoves(t *testing.T) {
	dir := waveRepo(t)
	t.Chdir(dir)
	wt := startWave(t, "p1", "w1")

	commitInWorktree(t, wt, "wave.txt", "from the wave\n")

	var out, errw bytes.Buffer
	if code := run([]string{"wave", "land", "--worktree", wt, "--verify", "true"}, &out, &errw); code != 0 {
		t.Fatalf("wave land exit = %d, stderr = %s", code, errw.String())
	}
	if _, err := os.Stat(wt); !os.IsNotExist(err) {
		t.Fatalf("worktree should be removed after land, stat err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wave.txt")); err != nil {
		t.Fatalf("merge did not reach main tree: %v", err)
	}
	log, err := exec.Command("git", "-C", dir, "log", "--oneline", "-5").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), "Merge work/p1-w1") {
		t.Fatalf("merge commit missing:\n%s", log)
	}
}

func TestWaveLandFailingVerifyKeepsWorktree(t *testing.T) {
	dir := waveRepo(t)
	t.Chdir(dir)
	wt := startWave(t, "p2", "w2")
	commitInWorktree(t, wt, "wave.txt", "not landed\n")

	var out, errw bytes.Buffer
	if code := run([]string{"wave", "land", "--worktree", wt, "--verify", "false"}, &out, &errw); code != 1 {
		t.Fatalf("land with failing verify exit = %d, want 1", code)
	}
	if !strings.Contains(errw.String(), "verification failed") {
		t.Fatalf("stderr = %s", errw.String())
	}
	if _, err := os.Stat(wt); err != nil {
		t.Fatalf("worktree must be kept after failed verify: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "wave.txt")); !os.IsNotExist(err) {
		t.Fatalf("failed verify must not merge, stat err = %v", err)
	}
}

func TestWaveLandRefusesDirtyWorktree(t *testing.T) {
	dir := waveRepo(t)
	t.Chdir(dir)
	wt := startWave(t, "p3", "w3")
	if err := os.WriteFile(filepath.Join(wt, "untracked.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errw bytes.Buffer
	if code := run([]string{"wave", "land", "--worktree", wt, "--no-verify"}, &out, &errw); code != 1 {
		t.Fatalf("dirty land exit = %d, want 1", code)
	}
	if !strings.Contains(errw.String(), "worktree is dirty") {
		t.Fatalf("stderr = %s", errw.String())
	}
	if _, err := os.Stat(wt); err != nil {
		t.Fatalf("worktree must be kept when dirty: %v", err)
	}
}

func TestWaveAbortRemovesWorktree(t *testing.T) {
	dir := waveRepo(t)
	t.Chdir(dir)
	wt := startWave(t, "p4", "w4")
	if err := os.WriteFile(filepath.Join(wt, "partial.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errw bytes.Buffer
	if code := run([]string{"wave", "abort", "--worktree", wt}, &out, &errw); code != 0 {
		t.Fatalf("wave abort exit = %d, stderr = %s", code, errw.String())
	}
	if _, err := os.Stat(wt); !os.IsNotExist(err) {
		t.Fatalf("worktree should be removed, stat err = %v", err)
	}
	list, err := exec.Command("git", "-C", dir, "worktree", "list", "--porcelain").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(list), wt) {
		t.Fatalf("worktree still registered:\n%s", list)
	}
}

func waveRepo(t *testing.T) string {
	t.Helper()
	requireGit(t)
	dir := t.TempDir()
	git(t, dir, "init")
	git(t, dir, "config", "user.name", "forge-work-test")
	git(t, dir, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(dir, "base.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "base")
	return dir
}

func startWave(t *testing.T, plan, wave string) string {
	t.Helper()
	wt := filepath.Join(t.TempDir(), plan+"-"+wave)
	var out, errw bytes.Buffer
	if code := run([]string{"wave", "start", "--plan", plan, "--wave", wave, "--path", wt}, &out, &errw); code != 0 {
		t.Fatalf("wave start exit = %d, stderr = %s", code, errw.String())
	}
	return wt
}

func commitInWorktree(t *testing.T, wt, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(wt, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, wt, "add", "-A")
	git(t, wt, "commit", "-m", "wave: "+name)
}
