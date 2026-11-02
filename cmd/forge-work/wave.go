package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const defaultLandVerify = "go build -o /tmp/forge-land ./cmd/forge"

func cmdWave(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errw, "Usage: forge-work wave start|land|abort [flags]")
		return 2
	}
	switch args[0] {
	case "start":
		return waveStart(args[1:], out, errw)
	case "land":
		return waveLand(args[1:], out, errw)
	case "abort":
		return waveAbort(args[1:], out, errw)
	case "-h", "--help", "help":
		fmt.Fprintln(out, "Usage: forge-work wave start|land|abort [flags]")
		return 0
	default:
		fmt.Fprintf(errw, "forge-work: unknown wave subcommand %q\n", args[0])
		return 2
	}
}

func waveStart(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("wave start", flag.ContinueOnError)
	fs.SetOutput(errw)
	plan := fs.String("plan", "", "plan stem, used in the branch and worktree name")
	wave := fs.String("wave", "", "wave name")
	base := fs.String("base", "HEAD", "git base revision")
	pathFlag := fs.String("path", "", "worktree path (default: <repo>-wt/<plan>-<wave>)")
	fs.Usage = func() {
		fmt.Fprintln(errw, "Usage: forge-work wave start --plan STEM --wave NAME [--base HEAD] [--path DIR]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if !validWaveName(*plan) || !validWaveName(*wave) {
		fmt.Fprintln(errw, "forge-work: --plan and --wave must be non-empty and contain only letters, digits, '.', '_' or '-'")
		fs.Usage()
		return 2
	}

	root, err := repoRoot()
	if err != nil {
		fmt.Fprintf(errw, "forge-work: %v\n", err)
		return 1
	}

	path := *pathFlag
	if path == "" {
		path = filepath.Join(filepath.Dir(root), filepath.Base(root)+"-wt", *plan+"-"+*wave)
	}
	path, err = filepath.Abs(path)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: resolve worktree path: %v\n", err)
		return 1
	}
	if _, err := os.Lstat(path); err == nil {
		fmt.Fprintf(errw, "forge-work: refusing to start: worktree path already exists: %s\n", path)
		return 1
	} else if !os.IsNotExist(err) {
		fmt.Fprintf(errw, "forge-work: stat worktree path: %v\n", err)
		return 1
	}

	branch := "work/" + *plan + "-" + *wave
	if gitBranchExists(root, branch) {
		fmt.Fprintf(errw, "forge-work: refusing to start: branch already exists: %s\n", branch)
		return 1
	}

	cmd := exec.Command("git", "-C", root, "worktree", "add", "-b", branch, path, *base)
	if output, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(errw, "forge-work: git worktree add failed: %v\n%s", err, output)
		return 1
	}

	fmt.Fprintf(out, "Worktree: %s\n", path)
	fmt.Fprintf(out, "Branch: %s\n", branch)
	return 0
}

func waveLand(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("wave land", flag.ContinueOnError)
	fs.SetOutput(errw)
	dir := fs.String("worktree", "", "worktree directory to land")
	verify := fs.String("verify", defaultLandVerify, "verification command run in the worktree")
	noVerify := fs.Bool("no-verify", false, "skip verification")
	fs.Usage = func() {
		fmt.Fprintln(errw, "Usage: forge-work wave land --worktree DIR [--verify \"cmd\"] [--no-verify]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(errw, "forge-work: --worktree is required")
		fs.Usage()
		return 2
	}
	worktree, err := filepath.Abs(*dir)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: resolve worktree path: %v\n", err)
		return 1
	}

	status, err := gitOutput(worktree, "status", "--porcelain")
	if err != nil {
		fmt.Fprintf(errw, "forge-work: read worktree status: %v\n", err)
		return 1
	}
	if strings.TrimSpace(status) != "" {
		fmt.Fprintf(errw, "forge-work: refusing to land: worktree is dirty, commit or stash first:\n%s\n", status)
		return 1
	}

	branch, err := gitOutput(worktree, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil || branch == "" || branch == "HEAD" {
		fmt.Fprintf(errw, "forge-work: worktree has no checked-out branch\n")
		return 1
	}

	if !*noVerify {
		cmdline := *verify
		if cmdline == "" {
			cmdline = defaultLandVerify
		}
		cmd := exec.Command("sh", "-c", cmdline)
		cmd.Dir = worktree
		cmd.Stdout = out
		cmd.Stderr = errw
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(errw, "forge-work: verification failed (%v); worktree kept at %s\n", err, worktree)
			return 1
		}
	}

	mainRoot, err := mainWorktreeRoot(worktree)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: locate main worktree: %v\n", err)
		return 1
	}

	merge := exec.Command("git", "-C", mainRoot, "merge", "--no-ff", branch, "-m", "Merge "+branch)
	merge.Env = append(os.Environ(), "GIT_MERGE_AUTOEDIT=no")
	if output, err := merge.CombinedOutput(); err != nil {
		fmt.Fprintf(errw, "forge-work: merge failed: %v\n%s", err, output)
		fmt.Fprintf(errw, "forge-work: worktree kept at %s\n", worktree)
		return 1
	}

	if output, err := exec.Command("git", "-C", mainRoot, "worktree", "remove", worktree).CombinedOutput(); err != nil {
		fmt.Fprintf(errw, "forge-work: merged %s but could not remove worktree: %v\n%s", branch, err, output)
		return 1
	}

	fmt.Fprintf(out, "Landed: %s into %s\n", branch, mainRoot)
	return 0
}

func waveAbort(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("wave abort", flag.ContinueOnError)
	fs.SetOutput(errw)
	dir := fs.String("worktree", "", "worktree directory to remove")
	fs.Usage = func() {
		fmt.Fprintln(errw, "Usage: forge-work wave abort --worktree DIR")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(errw, "forge-work: --worktree is required")
		fs.Usage()
		return 2
	}
	worktree, err := filepath.Abs(*dir)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: resolve worktree path: %v\n", err)
		return 1
	}

	mainRoot, err := mainWorktreeRoot(worktree)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: locate main worktree: %v\n", err)
		return 1
	}

	if _, statErr := os.Lstat(worktree); statErr == nil {
		if output, err := exec.Command("git", "-C", mainRoot, "worktree", "remove", "--force", worktree).CombinedOutput(); err != nil {
			fmt.Fprintf(errw, "forge-work: remove worktree: %v\n%s", err, output)
			return 1
		}
	} else if !os.IsNotExist(statErr) {
		fmt.Fprintf(errw, "forge-work: stat worktree: %v\n", statErr)
		return 1
	}

	if output, err := exec.Command("git", "-C", mainRoot, "worktree", "prune").CombinedOutput(); err != nil {
		fmt.Fprintf(errw, "forge-work: prune worktrees: %v\n%s", err, output)
		return 1
	}

	fmt.Fprintf(out, "Aborted: %s\n", worktree)
	return 0
}

func validWaveName(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return !strings.Contains(s, "..")
}

func gitBranchExists(root, branch string) bool {
	var stderr bytes.Buffer
	cmd := exec.Command("git", "-C", root, "show-ref", "--verify", "--quiet", "refs/heads/"+branch)
	cmd.Stderr = &stderr
	return cmd.Run() == nil
}

// mainWorktreeRoot returns the first entry of git worktree list, which is the
// main worktree. Operations that survive removal of the target must run there.
func mainWorktreeRoot(dir string) (string, error) {
	out, err := gitOutput(dir, "worktree", "list", "--porcelain")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		if path, ok := strings.CutPrefix(line, "worktree "); ok {
			return path, nil
		}
	}
	return "", fmt.Errorf("no worktree entry in %s", dir)
}
