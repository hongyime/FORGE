# Learnings - lessons-learned-fixes

Conventions, patterns, and successful approaches discovered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---
- 2026-10-29 task-1: bootstrap preflight now validates DB config (FORGE_PG_DSN -> root/config.json database.* -> POSTGRES_USER/DB) and falls back to POSTGRES_PASSWORD in .env for the compose path; dry-run exits 1 with the English hint before printing stages. Tests: cmd/forge/bootstrap_test.go TestBootstrapFailsWithoutDatabaseConfig / AcceptsDotEnvPostgresPassword / AcceptsConfigFileDatabase. Commit 83f9f640.
- 2026-10-29 task-2: all six sh wrappers are now mode 100755 in git (`git update-index --chmod=+x`); verbose logging came from a `Verbose bool` on bootOptions + `fs.Bool("verbose", ...)`, printed only in runBootPlan (stage name + step Desc), so dry-run output is byte-identical with or without the flag. Test: TestBootstrapVerboseLogsStagesAndSteps. Commit 0fa510af.
- 2026-10-29 task-8: GAP-5 fixed by claim-before-fire: intervals via a guarded `UPDATE ... WHERE last_fire <= now()-interval RETURNING id`; event paths via `CompareAndSwapSchedState(old->maxID)` (INSERT..ON CONFLICT..WHERE value=old) run BEFORE the want-loop so losers fire nothing and watermarks advance with no active trigger. `Scheduler.fireHook` is the test seam. Commit 06c3e37c. NOTE: a duplicate concurrent worker in the shared worktree committed this task; DB-backed claim tests skip locally (no Postgres).

## Task 8 -- atomic trigger fires
- pgx v5: `$2::text` with an int arg fails to encode ("cannot find encode plan"); pass the value as a string (`strconv.Itoa`) when the SQL casts a param to text.
- Watermark CAS pattern that works with a possibly-missing row: `INSERT ... ON CONFLICT(key) DO UPDATE SET value=$3 WHERE scheduler_state.value=$2 RETURNING key`; 0 rows = stale read or missing mismatch.
- Server DB tests skip silently without FORGE_PG_DSN. Verify SQL against a throwaway `postgres:16-alpine` on a spare port; the default shell has no DSN.
- Shared worktree hazard: sibling agents run concurrently. A `git checkout`/reset can clobber uncommitted edits; commit only your explicit paths and re-verify `git show --stat`.

## Task 11 -- shared os.Root path guard (commit f85f527d)
- Verified on go1.27.2: `os.Root.Stat/Open` return "path escapes from parent" for symlinks leaving the root (including dangling ones); `fs.WalkDir(root.FS(), ".")` lists escaping symlinks as plain entries without following them.
- `confined` tolerates `fs.ErrNotExist` so write paths can name files that don't exist yet; escaping symlinks never surface as ErrNotExist, so this does not weaken the escape check.
- Helper pieces: `confined`, `rootOpen`, `rootStat`, `rootWalk`. All unexported in package server; todo 12's traffic caller will need its own access path.

## Task 5 -- Role-gated task restore
- `server.New` now takes `role string` as its last parameter; empty role means standalone so directly-constructed `Server` literals in tests keep legacy behavior via `isStandalone()`.
- `restoreTaskRuntimes` gates only the `engine.Run` loop; LoadExisting/reset/checkpoint/deadline-coordinator still run on every role.
- `reconcileConcurrency` gates only the queued-admission block; LLM-unavailable parking stays active on control/worker nodes.
- Role is parsed in `cmd/forge/main.go` before `server.New`; invalid roles degrade to standalone.
- In a shared worktree, stage only your own hunks: `git apply --cached` with a filtered patch for files that also carry other workers' uncommitted changes.

## Task 17 -- evidence manifest mtime/size cache (commit 416bc7ff)
- `scanEvidence` is the single walk for both manifest and ZIP; the cache is a package-level `map[taskRoot]map[relPath]{size,mtime,sha}` replaced (never mutated) per scan so deleted files drop out. Global map avoids touching `Server` fields (out-of-scope file).
- `evidenceHashFile` var is the counting seam in tests; `maxEvidenceZipBytes` is a var so the 413 bound is testable without a 2 GiB fixture.
- ZIP refusal happens before headers; manifest JSON shape untouched. `buildEvidenceManifest` kept as a thin wrapper for checkpoint/ioc_graph/case_workspace callers.

## Task 26 -- vault for aws_enum_creds (8db60da7)
- Shared worktree: other tasks commit concurrently. Verify `git diff --cached` before commit; stage only task hunks (git apply --cached for a partially-shared file).
- Vault: lazy `sync.Once` per Server rooted at `m.dir`; key file created O_EXCL 0600; sealed format `enc:`+base64(nonce|ct); open errors wrap the setting key.
- Tests need a real PG: docker run postgres:16-alpine on 127.0.0.1:55443, export FORGE_PG_DSN, tests skip without it.

- [2026-10-29] task 5 (role-gated restore): the worktree is shared with other todo workers mid-flight; commit with an explicit pathspec (`git commit -- <files>`) so unrelated staged changes stay out.
- task-26 verified: commit 8db60da7 implements server/vault.go (AES-256-GCM, data/vault.key 0600), seals aws_enum_creds on PUT /api/settings + read-side legacy migration in awsCreds(), GET exposes only aws_enum_creds_set. Focused tests (FORGE_PG_DSN 55443) and go build ./... pass independently in the worktree.
- todo 20: CREATE DATABASE now goes through `createDatabaseStmt()` using `pgx.Identifier{dbName}.Sanitize()`; identifier extraction pulled into that helper so it is unit-testable without a live PG. Test file: db/ensure_database_test.go.
- task-22: log sink DBID stamping now O(1) via logStore interface + map[seq]slot ring index (slotNext-len(ring) offset); add() deletes evicted seqs; newest-seq fast path. Tests use a fake logStore (no sqlmock). Shared worktree has concurrent agents editing server/manager.go & evidence_export.go; verify committed tree via `git archive` if the package build breaks transiently.
- Task 23: recipe dispatch resolves `<skills>/<rule.action.skill>/recipes`, so relocating a recipe requires updating the rule's `skill:` (nuclei-templates -> nuclei-recipes), not just the path. Added a minimal SKILL.md so the new package is discoverable/visible as a skill.
- `skills/` is gitignored (.gitignore:146); new files under it need `git add -f`. Existing skills are tracked, so `git status` silently omits new ones.
- This worktree is shared with concurrent agents: commits/HEAD move under us. Commit with explicit pathspecs and verify against a pristine `git archive HEAD` when the live tree is mid-edit.

## Task 15 (authStatus loopback-only)
- Reuse `isLoopbackAddr(r.RemoteAddr)` for request-side gating; it already handles host:port, missing port, and empty host (empty/odd addr -> non-loopback, fails closed).
- The 503 branch must run before `s.pg(w)`/DB read so the gate works even when the data source is down.
- Shared worktree hazard: concurrent agents stage files and edit packages mid-flight; commit with an explicit pathspec (`git commit -- <files>`) so the shared index is not swept in. Observed transient build breaks in logsink.go/manager.go/traffic.go.
- No Postgres in this env, so all *DB auth tests skip (including the 127.0.0.1->200 case); pair each DB-backed regression with a DB-free test where the branch allows it.

## todo 12 (four guards + evidence ZIP)
- `confined()` lives in package server; `traffic` cannot import it (server imports traffic), so `pathWithin` keeps `filepath.Rel` and re-stats via a local `os.OpenRoot` -- same boundary, duplicated primitive by necessity.
- Evidence ZIP: `rootWalk` over `os.Root.FS()` + explicit `d.Type()&fs.ModeSymlink != 0` skip; hashing seam (`evidenceHashFile(absPath)`) still takes an absolute path so the cache tests stay intact; ZIP reopens each file with `rootOpen(root, rel)`.
- Skill guards: keep `skillRelPath` (rune whitelist/messages) and add `skillConfine(root, clean)` for the os.Root resolution at the join.
- In this run another agent was editing the same worktree; focused tests were proven twice (isolated detached worktree + real one).

## Task 18 -- worker idle blocks on notify (commits d0b2a374, 82d9a139)
- The planner's `Task.notify` is a single-slot buffered edge with exactly one consumer. Letting workers select on it directly makes them steal planner wakes (last intent completion could delay a planning round to the 600s heartbeat). Instead `Task.Notify` also broadcasts a close-and-replace `workerWake` channel; planner semantics untouched.
- `Task.Notify` is the central admission hook: `add_intent` (human/orchestrator wiring), resume and worker-done all go through it, so parked workers wake on any of them. Planner/rule-layer intent creation bypasses it, so `runPlannerRound` defers `t.notifyWorkers()`.
- The shared worktree moved HEAD while this task ran: another process committed the parked task-18 work as d0b2a374 (message `perf(engine): wake workers on notify instead of polling`); the refinement landed as 82d9a139. Always re-check `git log`/`git status` before committing.

## Task 21 -- lazy mock data
- Static `import` of `@/lib/mock/handler` in `web/src/lib/api.ts` put the ~146 KB dataset in an eager shared chunk loaded by dashboard/tasks/logs.
- Fix: `await import("@/lib/mock/handler")` inside the `if (MOCK)` branch. Next/Turbopack emits it as a lazy chunk (no HTML reference), eager app-page payload dropped 150,875 bytes.
- Verify laziness by `grep -rl <chunk> out --include=*.html` = 0 and checking the chunk is referenced only from async JS.

## Task 35 - evasion/EDR recipes
- skills/ and docs/ are gitignored; new packs/docs need `git add -f`.
- Recipe packs with all `needs_llm: false` steps cannot be added to server/reference_skills_test.go (it requires a final handoff); use agent/recipes taskBoundPacks instead.
- Engine recipe layer calls recipes.Run without a TargetTransport; recipes declared `transport: target` fail closed in production (pre-existing pattern in edr-interference-recipes). Runner-level fake transport tests still pass.

## Task 7 -- enqueue at creation

- `enqueueCreatedTask` is a single helper in `server/distributed_api.go`; it reads the
  producer through `distributedProducer()` and no-ops on nil producer or `worker` role.
- Intake must only enqueue inside `if start`; a dormant `start=false` task must not be
  bootstrapped by a worker.
- The worktree was shared with concurrent plan tasks; verify `git status` per changed
  file before claiming a commit, because unrelated edits and even the same task can land
  from another process.

## Todo 24 (English-only comment fixes)
- Translate start.sh in place with a whole-file rewrite but diff-review the logic
  lines (`set -u`, trap, wait/exit-code loop must be byte-identical); only comments
  and echo strings change.
- `go build ./cmd/forge` in this shared worktree can fail on a peer task's
  uncommitted `server/distributed` edits. Verify the commit itself with
  `git worktree add --detach /tmp/x <sha>` + build there; prune afterwards.
- gopls is not installed; `go vet` on the touched packages is the substitute.

## todo 29 tunnel core (2026-10-29)
- server/tunnel exposes New(Config, Store) with ConfigFromEnv reading FORGE_TUNNEL_ENABLED; mounted at GET /api/tunnel/ws behind requireAuth (not exempt).
- Dialing is async so connection disconnect cancels in-flight dials; open+data is pipelined via per-stream pending buffer; idle streams closed by a janitor ticker (Config.StreamIdleTimeout is the test hook).
- Store interface keeps the package DB-free for tests: TaskRunnable + RecordActivity; server/tunnel_route.go adapts *db.DB.
- Acceptance run filter 'Tunnel|Auth' requires every tunnel test name to start with TestTunnel.

## Task 30 (tunnel relay + tool)
- Shared worktree was edited concurrently by other tasks (todo 37); stage explicit hunks with `git apply --cached` and verify the exact tree via `git write-tree` + `git commit-tree` + detached worktree.
- Client multiplexing: one readLoop routes data/close frames; per-stream inbound channel with a bounded cap, overflow ends the stream instead of blocking the socket.
- Relay teardown: ctx closes the listener; bridge closes both sides on first EOF so io.Copy never hangs; Run waits on its WaitGroup before returning stats.
- Tool derives the mandatory tunnel task id from agent.RunInfoFrom(ctx).TaskID (worker ctx), keeps token in env only, returns counters.

## Task 31 -- tunnel zero-approval contract
- Production code (todo 29/30) already had cap (MaxStreamsPerTask=4 via reserveTask), JWT gate in server.route, and activity on open/close. No approval plumbing existed.
- Locked it with TestTunnelZeroApprovalContract: reflect on Store method surface, source scan for approval identifiers (skips _test.go so the guard itself doesn't trip), and an open-below-cap functional check.
- Evidence: .omo/evidence/task-31-lessons-learned-fixes.log; commit b62b797b.

## Task 32 -- tunnel config surface
- Config lives in config/env.go (not config/config.go): add Env field, envBool load, and Redacted map entry together; env_test has allEnvVars + a table case pattern.
- Route wiring: gate `mux.HandleFunc("GET /api/tunnel/ws", ...)` on config.LoadEnv().TunnelEnabled in Handler(); absent route yields 404 and matches the inert-handler semantics.
- tunnel.ConfigFromEnv delegates to config.LoadEnv().TunnelEnabled; keep DefaultConfig bounds untouched.
- Worktree can contain concurrent writers' changes (server/distributed/* here): stage explicit paths, never `git add -A`.
## Todo 16 -- remove dead distributed Start/Run/Counters (73d2be6d)
- Deleted Coordinator.Start, Worker.Run, Worker.Counters from server/distributed/distributed.go; success/failure atomic.Int64 kept (heartbeat payload, todo 10).
- Ported every former w.Run/c.Start test onto Worker.RunLoop with cancellable ctx: runLoopOnce wraps the executor to cancel after one execution; startLoop cancels after a condition (queue drained / heartbeat visible).
- Assertions tightened: lease-key-specific delete checks (deregister Dels the heartbeat key, so raw q.deletes != 0 was no longer valid), held-lease owner must stay other-owner, adoption timeout checked via lastErrorText.
- TestCoordinatorWithoutExecutorErrors removed with Start; no-executor coverage remains via TestWorkerWithoutExecutorIsNoop on RunLoop.
- Evidence: .omo/evidence/task-16-lessons-learned-fixes.log
- todo 16: deleted Coordinator.Start/Worker.Run/Counters; tests folded onto RunLoop via cancelAfter/startLoop helpers; commit 73d2be6d.

## F3 -- real manual QA
- Run the server from the worktree cwd: launching from the main repo cwd loads that repo's 97-var .env and agent/rules, contaminating a "clean" QA run. Worktree has only .env.example.
- `-data` controls the SQLite/artifact root; jwt.key is still written to cwd (remove it after the run).
- Gate flags: `-open`/FORGE_NO_BROWSER controls dashboard launch; `-proxy ''` disables the recording proxy.
- Tunnel route is registered only when config.LoadEnv().TunnelEnabled; unauthenticated probes hit requireAuth first (401), authenticated disabled route is 404.
- Evidence: .omo/evidence/task-F3-lessons-learned-fixes.log; verdict APPROVE.

## F3 re-run (2026-10-29, Sisyphus-Junior) -- isolated namespace
- Concurrent QA on the same plan deletes shared `/tmp/forge-f3*` and the `forge-f3-pg` container mid-run; use a unique container name/port (e.g. `forge-f3-pg-f3a` / 55498) and keep the app address as specified.
- `POST /api/auth/login` needs `{"username":"FORGE", ...}`; password-only body returns 401 by design (`server/auth.go`).
- README/task literal "unauthenticated /api/tunnel/ws -> 404" is wrong: requireAuth returns 401 first; authenticated disabled route is 404 (matches `server/tunnel_route_test.go`).
- Evidence log rewritten with full commands/outputs: `.omo/evidence/task-F3-lessons-learned-fixes.log`. Verdict: APPROVE.

## 2026-10-29 -- lessons-learned-fixes execution (final wave)
- Role gating has a single choke point: `admitTaskWhen` (server/goals.go). Gating only restoreTaskRuntimes + reconcileConcurrency was insufficient; control nodes still launched local tasks via launchTask->admitTask, making enqueued jobs unadoptable through the owner CAS. Fix: gate at admitTaskWhen and enqueue with the caller's mode without touching DB run-state/owner.
- Owner CAS + requeue interplay is sound because requeue only fires on adopt-time errors; engine failures commit terminal status which clears owner.
- Pre-existing failures must be proven on the base commit (agent/cli Windows-shim tests fail on Linux; `sh -n` fails on a bash script). Both proven identical at 887d6cf0 -- neither is ours.
- Parallel same-file edits clobber: batch checkbox edits to one file must be sequential (single sed pass), not parallel edit calls.
- Give each DB-backed lane its own throwaway postgres on a unique host port; shared containers get stopped by concurrent lanes and cause phantom failures.
- Size the worker prompt with the design already derived (several lanes burned their budget re-analyzing; two produced no code at all until the prompt carried the decisions).
