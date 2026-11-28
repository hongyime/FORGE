# resilience-recovery - Work Plan

## TL;DR (For humans)
FORGE's *product* is getting sturdier, but the *way we build it* is fragile: a host restart mid-dispatch lost the in-flight worker, long workers time out silently, QA evidence lives in gitignored `.omo/` (so a fresh clone cannot prove anything), and ambient `POSTGRES_*`/`FORGE_*` env vars cause false test failures. This plan makes the work durable: track plan/ledger/evidence in git, commit small checkpoints, add a clean-env test wrapper, a crash-recovery resume command with heartbeat, bounded reviewer timeouts, and (later) per-wave worktrees + a durable journal. All work on `main`; no product-runtime changes.

Why now: the machine restarted at ~09:26Z mid-dispatch and the only reason nothing was lost is that every todo had already been committed. That is luck, not a mechanism.

What it will NOT do: no new database, no external orchestrator, no change to FORGE's runtime campaign behaviour, no Python.

## Observed failure modes (evidence from this run)
1. **Restart mid-dispatch** -- the host rebooted while a worker was running; that worker produced zero changes. Recovery worked only because completed todos were already committed (`git log` was the source of truth).
2. **Long workers** -- several workers ran 22-37 min; the harness reports "poll inactivity timeout" at 30 min even when the worker later finishes. A timeout is not a verdict.
3. **Evidence outside git** -- `.omo/` is gitignored; `1bdaf254` and `9c8ba5b6` were empty commits, so a clone cannot reproduce the QA trail.
4. **Ambient-env test failures** -- exporting `FORGE_PG_DSN`/`POSTGRES_*` made `config` tests fail by design; the same suite passed in a clean env. This looks like a regression and wastes a review cycle.
5. **Late-discovered environment gaps** -- the VPN was disconnected and the target list empty, which only surfaced at the final wave.
6. **Single-writer tree** -- everything runs on `main`; a killed worker can leave a dirty tree that blocks the next dispatch.

## Must have
1. Work state and evidence are recoverable from a fresh clone.
2. A killed worker loses at most one small unit of work.
3. A restart resumes with no duplicate work and no silent gap.
4. Test results are reproducible regardless of the operator's ambient environment.
5. Environment prerequisites for live QA are checked before the final wave, not during it.

## Must NOT have
- No new runtime dependency, database, or external service.
- No change to FORGE's product behaviour or campaign semantics.
- No Python in the toolchain.
- No force-push, history rewrite, or removal of the append-only ledger.

## P0 -- do immediately (under 1 hour, low risk)

### P0-1. Track the work state in git
- Un-ignore and commit `.omo/plans/`, `.omo/ulw-execute/ledger.jsonl`, and a curated evidence tree (either un-ignore `.omo/qa/` or mirror it to `docs/qa/<plan>/`).
- Stop creating empty commits: if a todo is evidence-only, commit the evidence file.
- Acceptance: `git ls-files .omo docs/qa | wc -l` > 0; `git log --stat` shows the evidence in the same commit as the todo; a fresh clone contains the plan, ledger, and evidence.

### P0-2. Small-checkpoint contract
- Every delegation prompt states: commit after each acceptance unit; never leave more than ~10 minutes or ~5 files uncommitted; `git status --short` must be empty when the worker exits.
- Acceptance: a `kill -9` during any worker loses at most the current unit; the next worker starts from a clean tree.

### P0-3. Clean-env test wrapper
- Add `scripts/test-clean-env.sh`: `env -u FORGE_PG_DSN -u FORGE_CONFIG -u POSTGRES_HOST -u POSTGRES_PORT -u POSTGRES_USER -u POSTGRES_PASSWORD -u POSTGRES_DB go test -p 1 ./... "$@"`.
- Add `scripts/test-with-pg.sh`: builds the DSN from `forge-postgres-1` and runs the DB-backed packages, never printing it.
- Document both in `AGENTS.md` Commands.
- Acceptance: both scripts exit 0 on the current tree; the suite result is identical with hostile ambient env vars set.

## P1 -- this week (medium)

### P1-1. Crash-recovery resume command
- `forge-work resume` (small Go or shell script): read `.omo/boulder.json`, the plan checkboxes, `git status`, and `git log`; verify HEAD matches the last recorded checkpoint; print the next unchecked task; refuse to resume on a dirty tree unless `--stash` is passed.
- Acceptance: simulate `kill -9` mid-unit, run `resume`, and it reports the exact next task with no duplicate dispatch.

### P1-2. Heartbeat and last-good marker
- Worker writes `.omo/run/<session>.json` every 60 s: `{task, phase, head, pid, updated_at}`; on startup, stale heartbeats (> 5 min) are reported as `interrupted`, not silently dropped.
- Acceptance: after a restart, the first turn prints the interrupted task and its last HEAD.

### P1-3. Bounded reviewer verdicts
- Reviewers write partial evidence every ~5 minutes to the evidence file and must emit a verdict on a bounded scope; the orchestrator treats a timeout as `inconclusive` (never a pass) and re-dispatches a smaller review.
- Acceptance: no reviewer run can end with silence; every F-row has a verdict or an explicit `inconclusive` record.

## P2 -- next (larger, after P0/P1 prove out)

### P2-1. Per-wave worktree isolation
- Each wave runs in `forge-wt/<plan>-<wave>`, auto-commits per todo, and merges to `main` only after verification. A crash leaves `main` clean and the worktree recoverable.
- Acceptance: abort a wave mid-run; `main` is clean; the worktree contains the partial work and can be resumed or discarded.

### P2-2. Durable journal
- Append-only JSONL with `fsync` and rotation; derive boulder state from the journal on startup so a `kill -9` loses no completed todo.
- Acceptance: kill -9 immediately after a todo commit; resume shows that todo completed and the next one pending.

### P2-3. Live-QA readiness gate
- A preflight script checks: VPN status (or explicit attestation), target list non-empty, required binaries (`nuclei`, `ffuf`, browser), Postgres reachable; it prints an operator checklist and blocks the final wave with a clear reason instead of a late surprise.
- Acceptance: running the final wave with VPN down fails fast with the checklist, before any task is dispatched.

## Verification strategy
- P0: run the scripts, commit evidence, verify from a clean clone (`git worktree add /tmp/verify-clone HEAD`) that plan + ledger + evidence are present.
- P1: scripted kill/resume test; heartbeat staleness test.
- P2: worktree abort/resume test; journal replay test.
- No product tests change; the existing `go test ./...` + web suite remain the regression gate.

## Todos
- [x] 1. Track `.omo/plans`, ledger and evidence in git; stop empty commits
- [x] 2. Add the small-checkpoint contract to every delegation prompt
- [x] 3. Add `scripts/test-clean-env.sh` and `scripts/test-with-pg.sh`; document in AGENTS.md
- [x] 4. Add `forge-work resume` (boulder + plan + git state, dirty-tree guard)
- [x] 5. Add worker heartbeat files and stale-run reporting on startup
- [x] 6. Bound reviewer scopes and record `inconclusive` on timeout
- [x] 7. Per-wave worktree execution with auto-commit and verified merge
- [x] 8. Durable append-only journal with replay on startup
- [x] 9. Live-QA readiness preflight (VPN/targets/binaries/Postgres)

## Success criteria
| Goal | Delivered by | Proof |
|---|---|---|
| Evidence survives a clone | todo 1 | clean-clone file listing |
| A crash loses at most one unit | todos 2, 7 | kill/resume test |
| Restart resumes without duplicates | todos 4, 5, 8 | resume transcript |
| Tests are env-independent | todo 3 | hostile-env run |
| Live-QA gaps surface early | todo 9 | preflight failure output |
