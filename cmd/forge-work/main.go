// Command forge-work makes interrupted FORGE work sessions recoverable.
// It is read-only with respect to product code and the database.
package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		usage(errw)
		return 2
	}
	switch args[0] {
	case "resume":
		return cmdResume(args[1:], out, errw)
	case "heartbeat":
		return cmdHeartbeat(args[1:], out, errw)
	case "journal":
		return cmdJournal(args[1:], out, errw)
	case "wave":
		return cmdWave(args[1:], out, errw)
	case "preflight":
		return cmdPreflight(args[1:], out, errw)
	case "repair-pipeline":
		return cmdRepairPipeline(args[1:], out, errw)
	case "posture":
		return runPosture(args[1:], out, errw)
	case "help", "-h", "--help":
		usage(out)
		return 0
	default:
		fmt.Fprintf(errw, "forge-work: unknown command %q\n\n", args[0])
		usage(errw)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `forge-work - crash-recovery tooling for FORGE work sessions

Usage:
  forge-work resume [--plan PATH] [--stale 5m] [--stash]
  forge-work heartbeat --session S --task T --phase P [--head H]
  forge-work journal append --task T --event E [--note N] [--max-bytes N]
  forge-work journal replay
  forge-work wave start --plan STEM --wave NAME [--base HEAD] [--path DIR]
  forge-work wave land --worktree DIR [--verify "cmd"] [--no-verify]
  forge-work wave abort --worktree DIR
  forge-work preflight [--allow-no-vpn] [--allow-empty-targets] [--plan PATH]
  forge-work repair-pipeline [--apply]
  forge-work posture [CONTAINER...]

Commands:
  resume     Print the active plan, counts, next unchecked task, stale
             heartbeats and HEAD. Refuses (exit 2) on a dirty tree.
  heartbeat  Atomically write .omo/run/<session>.json
  journal    Append to or replay .omo/ulw-execute/ledger.jsonl
  wave       Start, land or abort an isolated worktree per wave
  preflight  Check VPN, targets, binaries and Postgres before live QA
  posture    Inspect tool containers (default forge-forge-1) and fail closed
             unless they are non-privileged, capability-dropped, pids/memory
             bounded, read-only or tmpfs-rooted, and no-new-privileges
  repair-pipeline  Audit pipeline state; --apply performs only conservative repairs
`)
}
