package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"forge/internal/workstate"
)

func cmdResume(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	fs.SetOutput(errw)
	planFlag := fs.String("plan", "", "plan markdown path (default: active plan from .omo/boulder.json)")
	stale := fs.Duration("stale", 5*time.Minute, "report heartbeats older than this")
	stash := fs.Bool("stash", false, "git stash -u before resuming a dirty tree")
	fs.Usage = func() {
		fmt.Fprintln(errw, "Usage: forge-work resume [--plan PATH] [--stale 5m] [--stash]")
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

	planPath, planName := *planFlag, ""
	if planPath == "" {
		planPath, planName, err = workstate.ActivePlan(root)
		if err != nil {
			fmt.Fprintf(errw, "forge-work: no active plan: %v\n", err)
			return 1
		}
	} else {
		if !filepath.IsAbs(planPath) {
			planPath = filepath.Join(root, planPath)
		}
		planName = strings.TrimSuffix(filepath.Base(planPath), ".md")
	}

	plan, err := workstate.ParsePlanFile(planPath)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: %v\n", err)
		return 1
	}

	fmt.Fprintf(out, "Plan: %s\n", planName)
	fmt.Fprintf(out, "Path: %s\n", planPath)
	fmt.Fprintf(out, "Tasks: %d done, %d open, %d gap\n", plan.Done, plan.Open, plan.Gap)
	if plan.Next != nil {
		fmt.Fprintf(out, "Next task: %s. %s (line %d)\n", plan.Next.ID, plan.Next.Text, plan.Next.Line)
	} else {
		fmt.Fprintln(out, "Next task: none (no unchecked tasks)")
	}

	staleHeartbeats, err := workstate.Stale(filepath.Join(root, ".omo", "run"), *stale)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: read heartbeats: %v\n", err)
		return 1
	}
	if len(staleHeartbeats) == 0 {
		fmt.Fprintln(out, "Stale heartbeats: none")
	} else {
		fmt.Fprintf(out, "Stale heartbeats (interrupted, > %s):\n", stale)
		for _, hb := range staleHeartbeats {
			fmt.Fprintf(out, "  - session=%s task=%s phase=%s head=%s updated=%s\n",
				hb.Session, hb.Task, hb.Phase, orNone(hb.Head), hb.UpdatedAt.Format(time.RFC3339))
		}
	}

	head, err := gitOutput(root, "rev-parse", "--short", "HEAD")
	if err != nil {
		fmt.Fprintf(errw, "forge-work: read HEAD: %v\n", err)
		return 1
	}
	subject, err := gitOutput(root, "log", "-1", "--pretty=%s")
	if err != nil {
		fmt.Fprintf(errw, "forge-work: read last commit: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "HEAD: %s\n", head)
	fmt.Fprintf(out, "Last commit: %s\n", subject)

	dirty, err := dirtyPaths(root)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: read git status: %v\n", err)
		return 1
	}
	if len(dirty) > 0 && *stash {
		if err := gitStash(root); err != nil {
			fmt.Fprintf(errw, "forge-work: stash failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(out, "Stashed working tree changes (forge-work-resume).")
		dirty, err = dirtyPaths(root)
		if err != nil {
			fmt.Fprintf(errw, "forge-work: read git status: %v\n", err)
			return 1
		}
	}
	if len(dirty) > 0 {
		fmt.Fprintf(errw, "forge-work: refusing to resume: working tree is dirty (%d path(s)):\n", len(dirty))
		for i, p := range dirty {
			if i == 20 {
				fmt.Fprintf(errw, "  ... and %d more\n", len(dirty)-i)
				break
			}
			fmt.Fprintf(errw, "  %s\n", p)
		}
		fmt.Fprintln(errw, "Commit the current unit first, or rerun with --stash (git stash push -u -m forge-work-resume).")
		return 2
	}

	fmt.Fprintln(out, "Resume: clean tree, resumable.")
	return 0
}

func cmdHeartbeat(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("heartbeat", flag.ContinueOnError)
	fs.SetOutput(errw)
	session := fs.String("session", "", "session id (used as the heartbeat file name)")
	task := fs.String("task", "", "current task id")
	phase := fs.String("phase", "", "current phase")
	head := fs.String("head", "", "git HEAD (default: current short HEAD)")
	fs.Usage = func() {
		fmt.Fprintln(errw, "Usage: forge-work heartbeat --session S --task T --phase P [--head H]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *session == "" || *task == "" || *phase == "" {
		fmt.Fprintln(errw, "forge-work: --session, --task and --phase are required")
		fs.Usage()
		return 2
	}

	root, err := repoRoot()
	if err != nil {
		fmt.Fprintf(errw, "forge-work: %v\n", err)
		return 1
	}
	if *head == "" {
		*head, _ = gitOutput(root, "rev-parse", "--short", "HEAD")
	}
	path, err := workstate.WriteHeartbeat(filepath.Join(root, ".omo", "run"), workstate.Heartbeat{
		Session:   *session,
		Task:      *task,
		Phase:     *phase,
		Head:      *head,
		PID:       os.Getpid(),
		UpdatedAt: time.Now(),
	})
	if err != nil {
		fmt.Fprintf(errw, "forge-work: write heartbeat: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "Heartbeat written: %s\n", displayPath(root, path))
	return 0
}

func cmdJournal(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errw, "Usage: forge-work journal append --task T --event E [--note N] [--max-bytes N]")
		fmt.Fprintln(errw, "       forge-work journal replay")
		return 2
	}
	switch args[0] {
	case "append":
		return journalAppend(args[1:], out, errw)
	case "replay":
		return journalReplay(args[1:], out, errw)
	case "-h", "--help", "help":
		fmt.Fprintln(out, "Usage: forge-work journal append --task T --event E [--note N] [--max-bytes N]")
		fmt.Fprintln(out, "       forge-work journal replay")
		return 0
	default:
		fmt.Fprintf(errw, "forge-work: unknown journal subcommand %q\n", args[0])
		return 2
	}
}

func journalAppend(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("journal append", flag.ContinueOnError)
	fs.SetOutput(errw)
	task := fs.String("task", "", "task id")
	event := fs.String("event", "", "event name, e.g. task-completed")
	note := fs.String("note", "", "optional note")
	maxBytes := fs.Int64("max-bytes", workstate.DefaultJournalMaxBytes, "rotate the ledger to .1 once it reaches this size")
	fs.Usage = func() {
		fmt.Fprintln(errw, "Usage: forge-work journal append --task T --event E [--note N] [--max-bytes N]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *task == "" || *event == "" {
		fmt.Fprintln(errw, "forge-work: --task and --event are required")
		fs.Usage()
		return 2
	}

	root, err := repoRoot()
	if err != nil {
		fmt.Fprintf(errw, "forge-work: %v\n", err)
		return 1
	}
	path := filepath.Join(root, ".omo", "ulw-execute", "ledger.jsonl")
	if err := workstate.AppendEventLimit(path, workstate.Event{Task: *task, Event: *event, Note: *note}, *maxBytes); err != nil {
		fmt.Fprintf(errw, "forge-work: append journal: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "Journal appended: task=%s event=%s\n", *task, *event)
	return 0
}

func journalReplay(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("journal replay", flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.Usage = func() {
		fmt.Fprintln(errw, "Usage: forge-work journal replay")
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
	path := filepath.Join(root, ".omo", "ulw-execute", "ledger.jsonl")
	last, completed, skipped, err := workstate.ReplayFile(path)
	if err != nil {
		fmt.Fprintf(errw, "forge-work: %v\n", err)
		return 1
	}

	tasks := make([]string, 0, len(last))
	for task := range last {
		tasks = append(tasks, task)
	}
	sort.Strings(tasks)
	fmt.Fprintln(out, "Last event per task:")
	for _, task := range tasks {
		ev := last[task]
		fmt.Fprintf(out, "  %s  %s  %s\n", task, ev.Event, ev.TS.Format(time.RFC3339))
	}
	if len(tasks) == 0 {
		fmt.Fprintln(out, "  none")
	}

	done := make([]string, 0, len(completed))
	for task := range completed {
		done = append(done, task)
	}
	sort.Strings(done)
	if len(done) == 0 {
		fmt.Fprintln(out, "Completed: none")
	} else {
		fmt.Fprintf(out, "Completed: %s\n", strings.Join(done, ", "))
	}
	if skipped > 0 {
		fmt.Fprintf(out, "Skipped malformed lines: %d\n", skipped)
	}
	return 0
}

func repoRoot() (string, error) {
	cmd := exec.Command("git", "rev-parse", "--show-toplevel")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("not a git repository: %s", msg)
	}
	return strings.TrimSpace(string(data)), nil
}

func gitOutput(root string, args ...string) (string, error) {
	full := append([]string{"-C", root}, args...)
	data, err := exec.Command("git", full...).Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func gitStash(root string) error {
	cmd := exec.Command("git", "-C", root, "stash", "push", "-u", "-m", "forge-work-resume")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

// dirtyPaths returns non-runtime dirty paths. .omo/run holds heartbeat files
// written every 60 s; counting them would make every resume refuse.
func dirtyPaths(root string) ([]string, error) {
	raw, err := exec.Command("git", "-C", root, "status", "--porcelain").Output()
	if err != nil {
		return nil, err
	}
	// Do not TrimSpace the whole output: porcelain lines start with a status
	// column, and the first character may be a meaningful space.
	out := strings.TrimRight(string(raw), "\n")
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) < 3 {
			continue
		}
		p := strings.TrimSpace(line[3:])
		p = strings.Trim(p, `"`)
		if i := strings.Index(p, " -> "); i >= 0 {
			p = strings.Trim(strings.TrimSpace(p[i+4:]), `"`)
		}
		if p == ".omo/run" || strings.HasPrefix(p, ".omo/run/") {
			continue
		}
		paths = append(paths, p)
	}
	return paths, nil
}

func displayPath(root, path string) string {
	if rel, err := filepath.Rel(root, path); err == nil {
		return rel
	}
	return path
}

func orNone(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
