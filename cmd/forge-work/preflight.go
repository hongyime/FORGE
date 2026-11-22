package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"forge/internal/vpn"
	"forge/internal/workstate"
)

type preflightDeps struct {
	vpn      func() (string, error)
	targets  func(root string) (int, error)
	binaries func() (string, error)
	postgres func() (string, error)
	plan     func(root, planPath string) (string, error)
}

func defaultPreflightDeps() preflightDeps {
	return preflightDeps{
		vpn:      vpn.Status,
		targets:  checkTargetsFile,
		binaries: checkBinaries,
		postgres: checkPostgres,
		plan:     checkResumePlan,
	}
}

func cmdPreflight(args []string, out, errw io.Writer) int {
	return cmdPreflightWith(args, out, errw, defaultPreflightDeps())
}

func cmdPreflightWith(args []string, out, errw io.Writer, deps preflightDeps) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	fs.SetOutput(errw)
	allowNoVPN := fs.Bool("allow-no-vpn", false, "do not require a connected VPN")
	allowEmptyTargets := fs.Bool("allow-empty-targets", false, "do not require feed/targets.txt to list targets")
	planPath := fs.String("plan", "", "also verify this plan (default: skip)")
	fs.Usage = func() {
		fmt.Fprintln(errw, "Usage: forge-work preflight [--allow-no-vpn] [--allow-empty-targets] [--plan PATH]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	root, err := repoRoot()
	if err != nil {
		fmt.Fprintf(errw, "forge-work: %v\n", err)
		return 1
	}

	type check struct {
		name    string
		detail  string
		err     error
		skipped bool
		fix     string
	}
	var checks []check

	if *allowNoVPN {
		checks = append(checks, check{name: "Runner", skipped: true, detail: "skipped (--allow-no-vpn)"})
		checks = append(checks, check{name: "VPN", skipped: true, detail: "skipped (--allow-no-vpn)"})
	} else if os.Getenv("FORGE_LIVE_QA_RUNNER") != "1" {
		checks = append(checks, check{
			name: "Runner",
			err:  fmt.Errorf("FORGE_LIVE_QA_RUNNER is not 1"),
			fix:  "run this on the dedicated live-QA runner with FORGE_LIVE_QA_RUNNER=1. Do not connect NordVPN on the primary development host",
		})
		checks = append(checks, check{name: "VPN", skipped: true, detail: "not probed; this host is not the dedicated runner"})
	} else {
		checks = append(checks, check{name: "Runner", detail: "FORGE_LIVE_QA_RUNNER=1"})
		detail, err := deps.vpn()
		checks = append(checks, check{
			name: "VPN", detail: detail, err: err,
			fix: "on the dedicated runner only: nordvpn connect, then nordvpn status. Do not change the primary host route",
		})
	}

	if *allowEmptyTargets {
		checks = append(checks, check{name: "Targets", skipped: true, detail: "skipped (--allow-empty-targets)"})
	} else {
		n, err := deps.targets(root)
		detail := ""
		if n > 0 {
			detail = fmt.Sprintf("%d target(s) in feed/targets.txt", n)
		}
		checks = append(checks, check{
			name: "Targets", detail: detail, err: err,
			fix: "add at least one authorized target to feed/targets.txt",
		})
	}

	detail, err := deps.binaries()
	checks = append(checks, check{
		name: "Binaries", detail: detail, err: err,
		fix: "install the missing tool(s) and ensure they are on PATH",
	})

	detail, err = deps.postgres()
	checks = append(checks, check{
		name: "Postgres", detail: detail, err: err,
		fix: "start it: docker compose up -d postgres (container forge-postgres-1)",
	})

	if *planPath != "" {
		detail, err = deps.plan(root, *planPath)
		checks = append(checks, check{
			name: "Plan", detail: detail, err: err,
			fix: "fix the plan path or the boulder active plan",
		})
	}

	fmt.Fprintf(out, "Live-QA preflight (%s)\n", root)
	failed, skipped := 0, 0
	for _, c := range checks {
		status := "PASS"
		switch {
		case c.skipped:
			status = "SKIP"
			skipped++
		case c.err != nil:
			status = "FAIL"
			failed++
		}
		if c.detail == "" {
			fmt.Fprintf(out, "[%s] %s\n", status, c.name)
		} else {
			fmt.Fprintf(out, "[%s] %s: %s\n", status, c.name, c.detail)
		}
		if c.err != nil {
			fmt.Fprintf(out, "       reason: %v\n", c.err)
			fmt.Fprintf(out, "       fix: %s\n", c.fix)
		}
	}

	passed := len(checks) - failed - skipped
	fmt.Fprintf(out, "Preflight: %d passed, %d failed, %d skipped\n", passed, failed, skipped)
	if failed > 0 {
		fmt.Fprintln(out, "Preflight: FAIL - do not start the final wave")
		return 1
	}
	fmt.Fprintln(out, "Preflight: OK")
	return 0
}

func checkTargetsFile(root string) (int, error) {
	path := filepath.Join(root, "feed", "targets.txt")
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read feed/targets.txt: %v", err)
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		count++
	}
	if count == 0 {
		return 0, fmt.Errorf("feed/targets.txt has no targets")
	}
	return count, nil
}

func checkBinaries() (string, error) {
	var missing []string
	for _, name := range []string{"nuclei", "ffuf", "masscan", "nmap"} {
		if _, err := exec.LookPath(name); err != nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("missing from PATH: %s", strings.Join(missing, ", "))
	}
	return "nuclei, ffuf, masscan, nmap found", nil
}

func checkPostgres() (string, error) {
	output, err := exec.Command("docker", "exec", "forge-postgres-1", "pg_isready").CombinedOutput()
	detail := strings.TrimSpace(string(output))
	if err != nil {
		return detail, fmt.Errorf("pg_isready failed: %v", err)
	}
	return detail, nil
}

func checkResumePlan(root, planPath string) (string, error) {
	path, name := planPath, ""
	if path == "" {
		p, n, err := workstate.ActivePlan(root)
		if err != nil {
			return "", err
		}
		path, name = p, n
	} else {
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		name = strings.TrimSuffix(filepath.Base(path), ".md")
	}
	plan, err := workstate.ParsePlanFile(path)
	if err != nil {
		return "", err
	}
	if plan.Next != nil {
		return fmt.Sprintf("plan %s: %d open, next %s. %s", name, plan.Open, plan.Next.ID, plan.Next.Text), nil
	}
	return fmt.Sprintf("plan %s: no open tasks", name), nil
}
