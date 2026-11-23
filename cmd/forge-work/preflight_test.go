package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func passingPreflightDeps() preflightDeps {
	return preflightDeps{
		vpn:      func() (string, error) { return "Connected", nil },
		targets:  func(root string) (int, error) { return 2, nil },
		binaries: func() (string, error) { return "nuclei and ffuf found", nil },
		postgres: func() (string, error) { return "accepting connections", nil },
		plan:     func(root, planPath string) (string, error) { return "plan test-plan: all good", nil },
	}
}

func TestPreflightAllPass(t *testing.T) {
	t.Setenv("FORGE_LIVE_QA_RUNNER", "1")
	dir := setupRepo(t)
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join(dir, "feed"), 0o755); err != nil {
		t.Fatal(err)
	}
	targets := "# authorized targets\n\n10.0.0.1\n10.0.0.2\n"
	if err := os.WriteFile(filepath.Join(dir, "feed", "targets.txt"), []byte(targets), 0o644); err != nil {
		t.Fatal(err)
	}

	deps := passingPreflightDeps()
	deps.targets = checkTargetsFile

	var out, errw bytes.Buffer
	if code := cmdPreflightWith(nil, &out, &errw, deps); code != 0 {
		t.Fatalf("preflight exit = %d, stderr = %s\n%s", code, errw.String(), out.String())
	}
	stdout := out.String()
	for _, want := range []string{
		"Live-QA preflight (",
		"[PASS] Runner: FORGE_LIVE_QA_RUNNER=1",
		"[PASS] VPN: Connected",
		"[PASS] Targets: 2 target(s) in feed/targets.txt",
		"[PASS] Binaries: nuclei and ffuf found",
		"[PASS] Postgres: accepting connections",
		"Preflight: 5 passed, 0 failed, 0 skipped",
		"Preflight: OK",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout)
		}
	}
}

func TestPreflightFailures(t *testing.T) {
	t.Setenv("FORGE_LIVE_QA_RUNNER", "1")
	dir := setupRepo(t)
	t.Chdir(dir)
	tests := []struct {
		name   string
		mutate func(*preflightDeps)
		want   string
	}{
		{"vpn", func(d *preflightDeps) { d.vpn = func() (string, error) { return "", errors.New("not connected") } }, "[FAIL] VPN"},
		{"targets", func(d *preflightDeps) { d.targets = func(string) (int, error) { return 0, errors.New("empty") } }, "[FAIL] Targets"},
		{"binaries", func(d *preflightDeps) { d.binaries = func() (string, error) { return "", errors.New("missing ffuf") } }, "[FAIL] Binaries"},
		{"postgres", func(d *preflightDeps) { d.postgres = func() (string, error) { return "", errors.New("refused") } }, "[FAIL] Postgres"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			deps := passingPreflightDeps()
			tc.mutate(&deps)
			var out, errw bytes.Buffer
			if code := cmdPreflightWith(nil, &out, &errw, deps); code != 1 {
				t.Fatalf("exit = %d, want 1\n%s", code, out.String())
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("stdout missing %q:\n%s", tc.want, out.String())
			}
			if !strings.Contains(out.String(), "fix: ") {
				t.Fatalf("missing remediation line:\n%s", out.String())
			}
			if !strings.Contains(out.String(), "Preflight: FAIL") {
				t.Fatalf("missing failure summary:\n%s", out.String())
			}
		})
	}
}

func TestPreflightSkipFlags(t *testing.T) {
	dir := setupRepo(t)
	t.Chdir(dir)

	deps := passingPreflightDeps()
	deps.vpn = func() (string, error) { return "", errors.New("not connected") }
	deps.targets = func(string) (int, error) { return 0, errors.New("empty") }

	var out, errw bytes.Buffer
	if code := cmdPreflightWith([]string{"--allow-no-vpn", "--allow-empty-targets"}, &out, &errw, deps); code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "[SKIP] VPN") {
		t.Fatalf("VPN skip missing:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "[SKIP] Targets") {
		t.Fatalf("targets skip missing:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "[SKIP] Runner") {
		t.Fatalf("runner skip missing:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Preflight: 2 passed, 0 failed, 3 skipped") {
		t.Fatalf("summary = \n%s", out.String())
	}
}

func TestPreflightPlanCheck(t *testing.T) {
	t.Setenv("FORGE_LIVE_QA_RUNNER", "1")
	dir := setupRepo(t)
	t.Chdir(dir)
	deps := passingPreflightDeps()
	deps.plan = checkResumePlan

	var out, errw bytes.Buffer
	if code := cmdPreflightWith([]string{"--plan", ".omo/plans/test-plan.md"}, &out, &errw, deps); code != 0 {
		t.Fatalf("exit = %d, want 0\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "[PASS] Plan: plan test-plan: 1 open, next 2. do the thing") {
		t.Fatalf("plan detail missing:\n%s", out.String())
	}

	out.Reset()
	if code := cmdPreflightWith([]string{"--plan", "missing.md"}, &out, &errw, deps); code != 1 {
		t.Fatalf("missing plan exit = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "[FAIL] Plan") {
		t.Fatalf("plan failure missing:\n%s", out.String())
	}
}

func TestCheckTargetsFileIgnoresCommentsAndBlanks(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "feed"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "feed", "targets.txt")
	if err := os.WriteFile(path, []byte("# only comments\n\n   \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkTargetsFile(root); err == nil {
		t.Fatal("comment-only target list accepted")
	}
	if err := os.WriteFile(path, []byte("# header\n10.0.0.1\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := checkTargetsFile(root); err != nil || n != 1 {
		t.Fatalf("n = %d, err = %v; want 1, nil", n, err)
	}
}
func TestPreflightRefusesUnapprovedHostWithoutProbingVPN(t *testing.T) {
	dir := setupRepo(t)
	t.Chdir(dir)
	t.Setenv("FORGE_LIVE_QA_RUNNER", "")
	probed := false
	deps := passingPreflightDeps()
	deps.vpn = func() (string, error) {
		probed = true
		return "", errors.New("nordvpn should not be probed")
	}
	var out, errw bytes.Buffer
	if code := cmdPreflightWith(nil, &out, &errw, deps); code != 1 {
		t.Fatalf("exit = %d, want 1\n%s", code, out.String())
	}
	if probed {
		t.Fatal("unapproved host probed nordvpn")
	}
	stdout := out.String()
	if !strings.Contains(stdout, "[FAIL] Runner") || !strings.Contains(stdout, "[SKIP] VPN") {
		t.Fatalf("stdout = %s", stdout)
	}
	if strings.Contains(stdout, "nordvpn connect") {
		t.Fatalf("unapproved host was told to connect NordVPN:\n%s", stdout)
	}
}
