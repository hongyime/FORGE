# lessons-learned-fixes - Work Plan

## TL;DR (For humans)
<!-- Fill this LAST, after the detailed plan below is written, so it summarizes the REAL plan. -->
<!-- Plain English for a non-engineer: NO file paths, NO todo numbers, NO wave/agent/tool names. -->

**Who this is for and what changes for them:** The FORGE operator, single-node and multi-node. After this work, first-run setup fails early with an English message that names the missing key instead of dying after a full build; multi-node mode runs each task exactly once on the node that owns it; workspace and evidence file access cannot escape its folder through shortcuts/links; no password ever reaches a log; and the repo's policy gate turns green.

**What you'll get:** A repo where every lesson from the old codebase is either already learned (the queue mechanics are built and tested) or fixed here: bootstrap/setup hardening, distributed-mode correctness, path confinement, secret hygiene, the performance/reproducibility cleanups -- and, newly authorized by the operator: a self-authored TCP/UDP tunnel with zero approval; a fully autonomous FORGE (self-minted goals, auto-growing target list); and work packages for cloud enumeration, evasion/EDR, sandbox/payload, and site inspection, with the integration notes rewritten as the authorization record -- each change with its own test.

**Why this approach:** The previous audit's 18 findings were all re-verified against the current tree, so they become the task list verbatim, ordered by dependency: setup first (blocking), then the distributed core that can stall or duplicate work, then the security gaps, then the perf/build/process items. Shared-path protection is done once and reused by all four callers instead of patching four times.

**What it will NOT do:** It will not edit the two owner-owned policy files (the hash manifest and the agent-guidelines file) -- that stays a separate owner-reviewed commit; it will not add new third-party dependencies; it will not rewrite the engine's architecture, only replace idle polling with wake-up signals; it will not touch the read-only reference corpus.

**Effort:** Large
**Risk:** Medium - cross-node claim semantics and file-path confinement are the risky parts; both get focused tests before and after.
**Decisions to sanity-check:** role-gated restore means control/worker nodes restore nothing locally and rely on the queue; admission becomes a real database claim with an owner column; the preflight check refuses to start when no database config resolves; task-adoption uses a short (60s) deadline; heartbeat carries per-job state; the tunnel is JWT-authed with a per-task stream cap and ZERO approval; and per your explicit direction (2026-10-29): goals are self-minted, discovered targets auto-join the target list, approval is removed everywhere (the target list is an auditable record, not a gate; a valid operator session is the only gate), the forbidden list is void, and adapted reference code carries no LICENSE/NOTICE.

Your next move: approve, or run a high-accuracy review. Full execution detail follows below.

---

> TL;DR (machine): Large, Medium - 37 implementation todos + F1-F4 final verification; bootstrap-first, distributed core, confinement, secrets, perf/build, process, tunneling + autonomy/capability waves.

## Scope
### Affected user and ideal state
**Affected user:** the FORGE operator (single- and multi-node deployments, first-run setup, container path), plus anyone who holds a FORGE token against an exposed instance; the policy gate is owned by the repository owner.

| Row | Statement | Reason |
| --- | --- | --- |
| IS-1 | In distributed mode a task executes on exactly one node for its role; control nodes never run tasks, worker nodes never silently run everything locally (even with Redis down) | double LLM spend and contradictory state are the mode's worst failure; silent local fallback is the old repo's #1 mistake |
| IS-2 | Queueing is part of task creation, and a claimed job actually starts the task on the claiming node | a healthy-looking empty queue or work that sits queued forever destroys trust in the mode |
| IS-3 | Admission and trigger fires are atomic database claims, so two nodes can never run the same thing | duplicates cost money and spam, exactly when under load |
| IS-4 | Workspace, evidence, skill and traffic paths cannot escape their root through symlinks; one shared guard | the code comments promise confinement; the API ships file bytes to a browser |
| IS-5 | No secret ever reaches stderr/ring/DB from a bad Redis URL; JWT only accepted from the URL on the two live-stream routes; the setup-status route leaks nothing unauthenticated; operator secrets are encrypted at rest, never plaintext | the log sink persists every line into the database the UI shows; one copied URL is a full admin session; the AWS secret currently sits plaintext in the settings KV |
| IS-6 | Evidence manifest/ZIP reuses hashes instead of re-hashing; idle tasks don't poll the database; the log sink doesn't scan thousands of entries per line | multi-GB evidence makes the UI feel broken; idle cost grows with task count; log loss when you need logs |
| IS-7 | Builds are reproducible and the demo dataset doesn't ship to real users; the Redis URL is parsed once; database creation is safely quoted | "same image, different toolset" and accidental demo-switch are operator landmines |
| IS-8 | The policy gate is green and setup fails fast with actionable English messages | a red gate desensitises reviewers; a full build followed by a config death is the current first-run experience |
| IS-9 | Heartbeats carry job state and the queue path has a real deadline the task honors | the old repo lost stuck-cycle observability and real timeouts; do not repeat |
| IS-10 | A zero-approval TCP/UDP tunneling capability exists over HTTP/WebSocket: self-authored Go, no reference code copied, JWT authentication + per-task stream cap + activity record, disabled by default | the operator explicitly authorized implementation (2026-10-29 override); the audit doc must stop saying "not integrated" |
| IS-11 | FORGE is autonomous with ZERO approval anywhere (operator decision 2026-10-29): goals are self-minted, discovered targets auto-join the target list, and no traffic, tunnel, or capability requires operator approval -- the target list is an auditable record, not an approval gate, and a valid operator session (JWT) is the only gate; every auto-add and self-minted goal carries an activity/provenance record; INTEGRATION_NOTES v2 records the authorizations and every formerly deferred/forbidden capability has a landed work package | the operator overrode the goal lock, the license gate, the forbidden list, and ALL approval gates (2026-10-29); the notes must stop deferring capabilities |

| GAP | How today differs | Closed by |
| --- | --- | --- |
| GAP-1 | restoreTaskRuntimes runs every task on every node regardless of role | todo 5 |
| GAP-2 | a claimed job only sets a DB flag; nodes without the in-memory handle never run it | todo 6 |
| GAP-3 | queueing is not part of task creation (only a manual HTTP endpoint enqueues) | todo 7 |
| GAP-4 | admission's compare-and-set lacks a queued/owner predicate; per-process lock only | todo 4 |
| GAP-5 | trigger fires read-then-write watermarks with no atomic claim | todo 8 |
| GAP-6 | four lexical path guards, none symlink-aware; evidence ZIP follows links | todo 11, 12 |
| GAP-7 | a malformed Redis URL writes its password into logs and the DB | todo 13 |
| GAP-8 | ?token= is accepted on every API route | todo 14 |
| GAP-9 | evidence manifest hashes every file on every request; ZIP walks again, unbounded | todo 17 |
| GAP-10 | idle worker loops sleep 800-1500ms instead of blocking on the notify channel | todo 18 |
| GAP-11 | Dockerfile installs nuclei/ffuf/playwright at @latest while templates are pinned | todo 19 |
| GAP-12 | CREATE DATABASE is built by string concatenation | todo 20 |
| GAP-13 | Coordinator.Start / Worker.Run / Counters are dead code reachable from tests only | todo 16 |
| GAP-14 | four divergent copies of the same guard mean the weakest defines posture | todo 11 |
| GAP-15 | ~232 KB of mock data is statically imported into the production bundle | todo 21 |
| GAP-16 | the Redis URL is parsed twice with different rules | todo 13 |
| GAP-17 | the log sink scans up to 3000 entries under a mutex per persisted line | todo 22 |
| GAP-18 | the unauthenticated setup-status route tells anyone whether first-run is still open | todo 15 |
| GAP-19 | the queue executor ignores its context; no per-job timeout; a hung job with a live heartbeat stalls forever | todo 9 |
| GAP-20 | heartbeats carry only a timestamp; success/failure counters are test-only | todo 10 |
| GAP-21 | the hash manifest pins the old agent-guidelines digest and marks the state dir absent while the discipline file is gone | todo 25 + owner commit |
| GAP-22 | a FORGE recipe yaml sits inside a directory passed to nuclei as a template root | todo 23 |
| GAP-23 | shell wrappers and comments carry non-English legacy text; two stale/false comments | todo 24 |
| GAP-24 | bootstrap preflight checks tools only; missing DB config dies after the full build | todo 1 |
| GAP-25 | the compose required-password error text is Korean and not actionable | todo 1 |
| GAP-26 | the bootstrap wrapper lacks the exec bit in git | todo 2 |
| GAP-27 | the runbook's -verbose flag is not defined | todo 2 |
| GAP-28 | the local web install's SWC native addon is broken (environment, not repo) | todo 3 |
| GAP-29 | Windows runbook ambiguity between the two bootstrap wrappers | todo 2 |
| GAP-30 | aws_enum_creds (access_key_id/secret_access_key) sits PLAINTEXT in the settings KV (db/settings.go:9-26; cloudenum.go:182-195 unmarshals it raw) while the code comments and docs claim secrets never touch disk; masking applies only to the error/audit view (cloudenum.go:44-55) | todo 26 |
| GAP-31 | both e2e scripts copy the working tree's web/node_modules into the clean-checkout fixture (scripts/test-bootstrap-e2e.sh:202-203, scripts/test-bootstrap-e2e.ps1:~129) so a broken/absent dependency install is never exercised; both shortcut markers lack a revisit trigger | todo 27 |
| GAP-32 | INTEGRATION_NOTES.md defers tunneling ("no root license -> design study only", :91; chisel-master row "当前不集成", :103; :17 item 6; :204) -- the operator has now overridden this (absence of a license does NOT mean design-only; implement) and the doc must record the authorization; there is no tunnel capability in the product | todo 28, 29, 30, 31, 32 |
| GAP-33 | INTEGRATION_NOTES defers/forbids Cairn, CloudPEASS, evasion/EDR/sandbox/payload-gen and site inspection (:17, :104, :204, :274-284) and the goal model is locked to predefined goals -- the operator overrode ALL of it (open goals, target auto-add without approval, no license/NOTICE retention, forbidden list void); none of these capabilities exist in the product yet | todo 28, 33, 34, 35, 36, 37 |

### Must have
- Bootstrap preflight validates database config resolution and fails fast with an English message; compose required-var message translated; wrapper executable; -verbose defined; web build environment remediated.
- Distributed: owner column + atomic admission; role-gated restore; claim-executes; enqueue-at-creation (all three creation sites); atomic trigger fires; ctx-honoring executor with a 60s adopt deadline; heartbeat payload with job state; dead queue code removed.
- Confinement: one os.Root-based helper used by all four guards and the evidence export; symlink-escape tests.
- Secrets/auth: single net/url parse, errors never embed the URL; ?token= only on the two SSE routes; setup-status loopback-only; AWS credentials AES-256-GCM encrypted at rest behind a data-dir key file, legacy plaintext migrated with a warning.
- Setup integrity: the e2e clean-checkout fixture installs dependencies with npm ci instead of copying the developer cache (offline fallback allowed only with a loud warning + revisit trigger).
- Tunneling work package (operator-authorized): INTEGRATION_NOTES.md rewritten to record the override and promote tunneling to an in-scope package; a self-authored Go TCP/UDP tunnel over HTTP/WebSocket (server endpoint on the existing auth'd mux, client relay, worker-bound `tunnel` host tool), zero approval (JWT + per-task stream cap + activity record), disabled by default, with its own safety + test plan as this wave.
- Autonomy + capability wave (operator-authorized 2026-10-29): INTEGRATION_NOTES v2 as the authorization record; Cairn-style open goals + target auto-add with zero approval; multi-cloud enumeration adapters; evasion/EDR, sandbox/payload, and site-inspection packages -- each a design note + first task-bound slice + tests, no license/NOTICE retention.
- Perf/build/process: evidence mtime/size cache; worker notify-block; pinned tool versions; quoted DDL; dynamic mock import; logsink map index; recipe relocated out of the nuclei root; English comment fixes; the state-discipline file re-authored (content only -- the manifest stays an owner commit).

### Must NOT have (guardrails, anti-slop, scope boundaries)
- No edits to policy/protected-files.sha256 or AGENTS.md by the worker (owner-reviewed commit only).
- No new third-party Go/npm dependencies; stdlib os.Root only.
- No changes under references/ (read-only policy).
- No engine re-architecture: keep the event-driven design; only swap the worker's fixed sleeps for notify blocking with a periodic fallback.
- No i18n translation sweep beyond the listed English-only violations.
- No guessing or creating a Postgres password; preflight only checks and names the missing key.
- No touching the foreign musicstream-postgres database on 127.0.0.1:5432.
- Tunneling: no code copied from references/chisel-master or any reference project (behaviour studied only, per the repo reference policy); references/ never becomes a runtime or build dependency; no jpillora/chisel module import and no chisel binary install; gorilla/websocket v1.5.3 (already in the module graph, indirect) is the only allowed WebSocket dependency and is merely promoted to direct use; the tunnel endpoint stays JWT-authenticated, zero approval (per-task stream cap + activity record only), and disabled by default.
- Capability wave: the references/ directory itself stays unmodified on disk (content is adapted into product code, never moved or vendored); ZERO approval gates anywhere (operator decision 2026-10-29 -- no traffic, tunnel, or capability requires operator approval; the target list is an auditable record, not a gate; authentication via the operator JWT is the only gate); destructive/stealthy capabilities remain task-bound (never global) and every auto-added target, self-minted goal, and tunnel open carries an activity/provenance record; LICENSE/NOTICE retention is dropped only per the operator's recorded decision (existing LICENSE/NOTICE files outside references/ are untouched).
- No running install/update/build/start/stack-up while another agent is actively using the repo (schedule execution for after).

## Verification strategy
> Zero human intervention - all verification is agent-executed.
- Test decision: TDD (failing test first) for todos 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18; tests-after for 1, 2, 16, 17, 19, 20, 21, 22, 23, 24, 25. Focused tests first, then widen per AGENTS.md.
- Evidence: .omo/evidence/task-<N>-lessons-learned-fixes.<ext> (workspace is not under the ulw-loop harness; use .omo/evidence/).
- Commands: `go test ./...`, `go build ./cmd/forge`, in web/ `npm ci`, `npm run test`, `npm run check`, `npm run build:static`.

## Execution strategy
### Timing constraint
- Builds, tests, npm, docker and any state-mutating commands run ONLY in the worker session, and only when the other agent currently using the repo is idle (or in a task-owned worktree). Read-only planning is already complete.
### Extrinsic ledger (defaulted; no repo evidence exists, veto at review)
- Distributed topology: single Redis instance, plain redis or rediss, no HA/TLS requirement; no spend ceiling beyond "no duplicate execution"; expected scale small (a handful of nodes). Cross-node data/: operator must mount a shared data/ + skills/ volume on every node (same shape as today's compose bind mounts) -- documented, not enforced.
### Parallel execution waves
- Wave 0 (setup, user priority): todos 1-3, 27.
- Wave 1 (distributed core): todos 4-9.
- Wave 2 (confinement + secrets + queue cleanup): todos 10-16, 26.
- Wave 3 (perf + build): todos 17-22.
- Wave 4 (process/docs): todos 23-25.
- Wave 5 (tunneling work package, operator-authorized): todos 28-32.
- Wave 6 (autonomy + capability promotion, operator-authorized): todos 33-37.
- Final verification wave (after ALL todos): F1-F4.

### Dependency matrix
| Todo | Depends on | Blocks | Can parallelize with |
| --- | --- | --- | --- |
| 1 | - | - | 2, 3 |
| 2 | - | - | 1, 3 |
| 3 | - | - | 1, 2 |
| 4 | - | - | 5, 6, 7, 8 |
| 5 | - | - | 4, 6, 7, 8 |
| 6 | - | 7, 9 | 4, 5, 8 |
| 7 | 6 | - | 4, 5, 8 |
| 8 | - | - | 4, 5, 6, 7 |
| 9 | 6 | 16 | 8 |
| 10 | 9 | 13, 16 | 11, 12 |
| 11 | - | 12 | 10, 13 |
| 12 | 11 | - | 10 |
| 13 | 10 | 16 | 11 |
| 14 | - | - | 15 |
| 15 | - | - | 14 |
| 16 | 9, 10, 13 | - | - |
| 17 | - | - | 18-22 |
| 18 | - | - | 17, 19-22 |
| 19 | - | - | 17, 18, 20-22 |
| 20 | - | - | 17-19, 21, 22 |
| 21 | - | - | 17-20, 22 |
| 22 | - | - | 17-21 |
| 23 | - | - | 24, 25 |
| 24 | - | - | 23, 25 |
| 25 | - | - | 23, 24 |
| 26 | - | - | 10-16 |
| 27 | - | - | 1-3 |
| 28 | - | 29, 31, 33, 34, 35, 36, 37 | 23-25 |
| 29 | 28 | 30, 31, 32 | - |
| 30 | 29 | - | 31 |
| 31 | 29 | - | 30 |
| 32 | 29, 30 | - | 28 |
| 33 | 28 | - | 34, 35, 36, 37 |
| 34 | 28 | - | 33, 35, 36, 37 |
| 35 | 28 | - | 33, 34, 36, 37 |
| 36 | 28 | - | 33, 34, 35, 37 |
| 37 | 28 | - | 33, 34, 35, 36 |

## Todos
> Implementation + Test = ONE todo. Never separate.

- [x] 1. Bootstrap preflight: resolve and validate DB config before start; English compose message
  What to do / Must NOT do: Extend the preflight stage in cmd/forge/bootstrap.go (buildBootPlan, currently lines 111-124) with a new environment step that mirrors config.PostgresDSN precedence (FORGE_PG_DSN -> config.json database.dsn/fields -> POSTGRES_* env) plus, when no DSN is resolvable and the compose path applies, a check that POSTGRES_PASSWORD exists in .env; on failure return a preflight error naming the exact missing key in English ("database configuration not found: set FORGE_PG_DSN, or POSTGRES_USER/POSTGRES_PASSWORD/POSTGRES_DB, or database.* in config.json"). Translate the docker-compose.yml:8 `${POSTGRES_PASSWORD:?...}` message to English. Do NOT create a password, do NOT write .env, do NOT change the fail-loudly contract of config.go.
  Closes: GAP-24, GAP-25
  Parallelization: Wave 0 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): cmd/forge/bootstrap.go:97-162 (buildBootPlan/preflight), :230-256 (runBootPlan error wrapping), :334-366 (runBootstrap flags); config/config.go:257-280 (PostgresDSN + final error), :325-346 (dsnFromPostgresEnv); config/postgres_env_test.go (existing fallback tests); docker-compose.yml:4-17; .env.example:1-5; cmd/forge/bootstrap_test.go:84,202-206 (preflight test shape)
  Acceptance criteria (agent-executable): `go test ./cmd/forge/... -run Bootstrap` passes; with no FORGE_PG_DSN/POSTGRES_*/config.json DB, `go run ./cmd/forge bootstrap --dry-run --no-start` exits non-zero BEFORE the web stage and stderr contains "database configuration not found"; with a valid DSN the plan prints and exit code is 0; `docker compose config` with no .env still reports the missing POSTGRES_PASSWORD but the message is English.
  QA scenarios (name the exact tool + invocation): happy - set FORGE_PG_DSN, run the dry-run command above, expect exit 0 and plan printed; failure - unset all DB vars, same command, expect early preflight error naming the missing key, capture stderr to Evidence .omo/evidence/task-1-lessons-learned-fixes.log
  Commit: Y | feat(bootstrap): fail preflight on unresolvable database config
  Recommended task executor category: unspecified-high - touches the bootstrap plan, docker-compose, and preflight tests across two packages

- [x] 2. bootstrap.sh exec bit + -verbose flag + Windows wrapper parity
  What to do / Must NOT do: `git update-index --chmod=+x bootstrap.sh` (verify with `git ls-files -s bootstrap.sh` showing mode 100755; also check start.sh, dev.sh, install.sh, update.sh, stack-up.sh and chmod any that are 100644). Add `verbose := fs.Bool("verbose", false, "log each stage as it starts")` to runBootstrap's flagset (bootstrap.go:334-344) and print stage/step start lines in runBootPlan when set. Confirm bootstrap.ps1 passes flags verbatim (no code change expected) and that README's Windows section canonicalizes `pwsh -File bootstrap.ps1`. Do NOT modify the flag grammar of existing flags, do NOT touch protected files.
  Closes: GAP-26, GAP-27, GAP-29
  Parallelization: Wave 0 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): cmd/forge/bootstrap.go:334-366; cmd/forge/bootstrap_test.go:84 (stage list) and :190-210 (flag/preflight error tests); README.md:363-411 (wrapper docs, Windows at :384-395); bootstrap.ps1 (arg passthrough)
  Acceptance criteria (agent-executable): `git ls-files -s bootstrap.sh` shows 100755; `./bootstrap.sh --dry-run -verbose` runs without Permission denied (exit 0, prints stages); `go run ./cmd/forge bootstrap -verbose --dry-run --no-start` exits 0 and prints verbose stage lines; `go test ./cmd/forge/...` passes.
  QA scenarios (name the exact tool + invocation): happy - the two verbose dry-run invocations above, expect exit 0 and stage lines in stdout; failure - `./bootstrap.sh -verbose` without +x would previously exit 126; now invoke directly and expect no 126; evidence .omo/evidence/task-2-lessons-learned-fixes.log
  Commit: Y | fix(bootstrap): executable wrapper, -verbose flag, Windows parity
  Recommended task executor category: unspecified-low - mechanical git-mode change plus a small flag and doc confirmation

- [x] 3. Remediate the broken web build environment (SWC native addon)
  What to do / Must NOT do: This is environment repair, not a repo change: `rm -rf web/node_modules && cd web && npm ci && npm run build:static`. If the SWC "cache root has a parent writable by another user" warning recurs, fix the permission on the cache parent (the owning directory of the cache root, e.g. /home/bryan/.cache or its parent must not be writable by others without sticky protection) and re-run. Do NOT commit node_modules, dist outputs, or any file under web/out; do NOT downgrade/upgrade dependencies beyond the lockfile.
  Closes: GAP-28
  Parallelization: Wave 0 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): runbook error log /tmp/forge-bootstrap.log:16,26 (SWC swc.linux-x64-gnu.node missing + cache-root validation); web/next.config.mjs:1 (next-intl plugin is the SWC consumer); web/package.json + lockfile
  Acceptance criteria (agent-executable): `cd web && npm run build:static` completes and refreshes web/out; `cd web && npm run check` passes; no *.node missing-module error in output.
  QA scenarios (name the exact tool + invocation): happy - the two commands above exit 0; failure - re-run build with a temporarily corrupted node_modules is NOT required; record command output to .omo/evidence/task-3-lessons-learned-fixes.log
  Commit: N (no source change; environment only)
  Recommended task executor category: quick - commands only, no code; prompt must forbid any file commits

- [x] 4. tasks.owner column + atomic admission claim (single arbiter for both queue paths)
  What to do / Must NOT do: Add an idempotent schema addition (`ADD COLUMN IF NOT EXISTS owner TEXT` on tasks, applied by the same idempotent boot-time schema mechanism the rest of db/ uses). The owner-claimed CAS is the SINGLE cross-node arbiter for BOTH entry points: (a) the local admission path (ApplyTaskAdmission dequeue/admit) and (b) the Redis claim path (AdoptTask in todo 6). Both must set `owner=$node` (node identity = hostname:pid, reuse the leaseToken pattern; add a shared helper so distributed and server agree on the format) when they win and clear it on release/enqueue. The new WHERE is `WHERE id=$1 AND deleted_at IS NULL AND status=$6 AND (owner IS NULL OR owner=$7)` with `owner=$7` written when $3=false (admit) and `owner=NULL` when $3=true (enqueue); EnqueueTask (local flows) sets owner=NULL. DO NOT add any predicate on the `queued` column: the dequeue transition (goals.go:359, old queued=true) and the already-running follow-up wake (goals.go:174, old queued=false) both pass $3=false and are indistinguishable by $3, and the enqueue step (goals.go:208, $3=true) operates on a row whose old queued is false -- any `queued`-column clause breaks one of the three (a scoped `(NOT $3 OR queued)` breaks the enqueue step). Mutual exclusion comes from the owner predicate alone: the first node writes owner=$7, every other node's `(owner IS NULL OR owner=$other)` then matches 0 rows; same-node races stay serialized by concMu. Crash recovery for the owner column (the DB-side analog of the dead lease): the control node's reapOnce (server/distributed/distributed.go:325-356), when it detects dead worker token W, must also run `UPDATE tasks SET owner=NULL, queued=true WHERE owner=$W AND status NOT IN ('done','failed','timeout')` so a re-delivered job can be adopted again -- otherwise a crashed owner leaves the row permanently unclaimable and the task stalls forever. NOTE: Coordinator has no DB handle today (distributed.go:112-116); wire the owner-reset through a DB-accessible hook (pass the pg store into NewCoordinator/New, or have the Server drive the reset where ReapLoop is started in cmd/forge/main.go) -- the executor picks the smallest wiring. Non-blocking review note (fold in, do not expand scope): terminal transitions (status done/failed/timeout, $3=false) re-assert owner instead of clearing it -- verify every cross-node re-run path routes through an owner-clearing enqueue first; if any re-admits a terminal row directly, also clear owner=NULL on terminal commit. reconcileConcurrency keeps its per-process concMu; do NOT remove the on-demand spawn sites. Do NOT introduce a new dependency; do NOT gate anything on Redis connectivity.
  Closes: GAP-4
  Parallelization: Wave 1 | Blocked by: - | Blocks: 6
  References (executor has NO interview context - be exhaustive): server/manager.go:1167-1247 (ApplyTaskAdmission SQL), :1286-1323 (EnqueueTask), :1253-1283 (ApplyTaskPause); server/goals.go:273-429 (reconcileConcurrency, admit loop at 337-360); server/distributed/distributed.go:600-606 (leaseToken node identity); db/ embedded schema (locate where tasks is defined and how idempotent additions are done)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'Admission|Concurrency'` passes; new test: two concurrent ApplyTaskAdmission calls for the same queued task against one DB - exactly one succeeds (the loser gets the "lifecycle changed" error); a second test: the claim path (AdoptTask) and the local admission path racing for the same queued task - exactly one wins; a third test: the reaper clearing a dead worker's owner resets owner=NULL/queued=true so the re-delivered job can be adopted; existing task_admission_test.go stays green -- this proves ALL THREE call shapes are unbroken by the owner-only predicate: the enqueue step (goals.go:208, old queued=false), the follow-up wake (goals.go:174, old queued=false), and the dequeue admit (goals.go:359, old queued=true).
  QA scenarios (name the exact tool + invocation): happy - single-node admission of a queued task still starts it (existing test rig); failure - concurrent double-admit + cross-path race tests assert exactly one winner each; evidence .omo/evidence/task-4-lessons-learned-fixes.log
  Commit: Y | fix(server): make task admission an owner-claimed CAS
  Recommended task executor category: unspecified-high - schema + cross-package claim semantics + concurrency tests

- [x] 5. Role-gated task restore
  What to do / Must NOT do: Parse FORGE_DISTRIBUTED_ROLE BEFORE server.New in cmd/forge/main.go (currently parsed inside the distributed block at :118-124) and pass the role into server.New as a new parameter -- a SetRole-after-New is TOO LATE because restoreTaskRuntimes runs synchronously inside New at server/server.go:393. In restoreTaskRuntimes (server/server.go:410-447), when role != standalone skip the engine.Run restore loop (lines 441-446). ALSO gate the local admission path: reconcileConcurrency (server/goals.go:273-367) must skip its queued-admission dequeue block when role != standalone (keep the LLM-unavailable parking block, which is a local safety net) -- otherwise worker/control nodes still locally admit and run every queued task, which is exactly the silent-local-fallback mistake (the restore gate alone does not stop it: reconcileConcurrency is started unconditionally at server.go:402 and re-invoked from the scheduler tick at scheduler.go:53 and other sites). The scheduler's trigger-fire paths stay active on every node (todo 8's CAS is their arbiter), but its reconcileConcurrency call is then a no-op for admission. Keep LoadExisting/ResetRunningIntents/checkpoint/deadline-coordinator behavior unchanged. Do NOT gate on whether Redis connected successfully -- the role decides, so a worker with dead Redis idles loudly instead of silently running everything.
  Closes: GAP-1
  Parallelization: Wave 1 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/server.go:393 (restoreTaskRuntimes call site), :410-447 (loop to gate), :449-452 (test env gate); cmd/forge/main.go:102-155 (manager/server/distributed wiring order); server/distributed/distributed.go:49-72 (Role + ParseRole); server/distributed_api.go:12-17 (SetDistributed role storage)
  Acceptance criteria (agent-executable): `go test ./server/...` and `go build ./cmd/forge` pass; new test: New with role=worker on a DB with an existing non-terminal task - engine.Run is NOT invoked (task stays non-running locally, no planner started); a second test: with a queued task and role=worker/control, a reconcileConcurrency pass does NOT dequeue/admit it (queued stays true, no engine start), while role=standalone admits as before.
  QA scenarios (name the exact tool + invocation): happy - standalone restore path unchanged (existing restart tests green); failure - worker-role restore asserts no engine loop started for the persisted task; evidence .omo/evidence/task-5-lessons-learned-fixes.log
  Commit: Y | fix(server): restore task runtimes only on standalone nodes
  Recommended task executor category: unspecified-high - server constructor signature + boot order + restore semantics

- [x] 6. Claim executes: load-from-PG adopt on the claiming node
  What to do / Must NOT do: Add Manager.AdoptTask(ctx, id int64, mode string) error that: checks ctx between steps, loads the task row + exploration from PG by id (verify pgdb has a single-task loader; if it only has list/bulk loaders, add one by id reusing the taskFromPG mapping used at manager.go:914-922), registers it in m.tasks if absent, then claims the owner-claimed admission CAS from todo 4 and starts the engine per mode (bootstrap: beginTaskOperation + startTaskEngine pattern from server/goals.go:247-271; resume: engine.Run + Resume + startDeadlineCoordinator). Wire it as the distributed executor in cmd/forge/main.go:128-130 (replace mgr.EnqueueTask). Keep EnqueueTask for local admission flows. Do NOT make the adopt call block on the task completing - starting the loops and returning is the contract. Cross-node filesystem note (defaulted, documented in the commit message): multi-node deployments must mount a shared data/ + skills/ volume on every node, exactly like the compose bind mounts today; the code does not enforce it.
  Closes: GAP-2
  Parallelization: Wave 1 | Blocked by: - | Blocks: 7, 9
  References (executor has NO interview context - be exhaustive): cmd/forge/main.go:124-155 (executor wiring); server/manager.go:909-924 (load + register pattern), :1286-1323 (current flag-only EnqueueTask); server/goals.go:247-271 (startAdmittedTask engine start); server/server.go:410-447 (LoadExisting); pgdb task loaders in db/ (find LoadExisting's query)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'Adopt|Distributed'` passes; new test: create a task in PG, claim it via the executor on a manager that does NOT hold it in memory - assert m.tasks now contains it, engine started (status leaves queued/running loop exists), and the ctx cancel before completion aborts adoption with an error.
  QA scenarios (name the exact tool + invocation): happy - executor adopts an unknown task and it runs; failure - cancelled ctx returns ctx.Err() and leaves no half-registered task; evidence .omo/evidence/task-6-lessons-learned-fixes.log
  Commit: Y | fix(server): claiming node adopts and starts the task
  Recommended task executor category: unspecified-high - cross-layer adopt path with engine lifecycle and tests

- [x] 7. Enqueue at creation
  What to do / Must NOT do: In every server-side task creation site - server/server.go:1721 (create handler), server/intake.go:145, server/orchestration.go:310 - after a successful CreateTaskWithOptions, push a bootstrap job to the distributed queue when the producer is attached and role != worker (use s.distributedProducer() from server/distributed_api.go:19-24; skip silently when nil -- worker nodes legitimately have no producer, so multi-node deployments create tasks through the control node; document this in the commit message). Keep POST /api/distributed/enqueue as the manual override. Do NOT enqueue from Manager directly (no producer access there); do NOT change creation semantics when distribution is disabled.
  Closes: GAP-3
  Parallelization: Wave 1 | Blocked by: 6 | Blocks: -
  References (executor has NO interview context - be exhaustive): server/server.go:1721 (task create handler), server/intake.go:145, server/orchestration.go:310; server/distributed_api.go:19-50 (producer access + manual endpoint); server/distributed/distributed.go:211-228 (Enqueue/Job/ModeBootstrap)
  Acceptance criteria (agent-executable): `go test ./server/...` passes; new test: with a fake coordinator attached, creating a task via each of the three sites produces exactly one enqueue (job.Mode == bootstrap); with no producer, creation behaves as today and enqueue is skipped.
  QA scenarios (name the exact tool + invocation): happy - task created on a control node appears in the fake queue; failure - worker-role node (nil producer) creation does not self-enqueue; evidence .omo/evidence/task-7-lessons-learned-fixes.log
  Commit: Y | feat(server): enqueue new tasks into the distributed queue
  Recommended task executor category: unspecified-high - three creation sites must all be covered

- [x] 8. Atomic trigger fires
  What to do / Must NOT do: In server/scheduler.go replace fire-then-write with claim-then-fire: interval triggers use a conditional UPDATE `SET last_fire=now() WHERE id=$1 AND (last_fire IS NULL OR last_fire <= now() - ($2 || ' seconds')::interval) RETURNING id` (add a pgdb helper TouchTriggerFireGuarded); finding/timeout/toolcall/taskcreate watermarks are claimed via a CAS on sched_state (`UPDATE sched_state SET value=$3 WHERE key=$1 AND value=$2 RETURNING key`) -- the node whose CAS wins fires the events in (old, new] and persists the new watermark; losers fire nothing. Same shape for the fired-goals set (claim by CAS before firing). Do NOT keep any read-then-fire path; do NOT fire before the claim succeeds (choose no-double-fire over at-most-once-on-crash, matching the existing "advance watermark whether or not active" comments).
  Closes: GAP-5
  Parallelization: Wave 1 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/scheduler.go:117-131 (step), :134-155 (fireIntervals), :159-189 (fireFindings), :192-224 (fireGoals), :228-286 (timeouts/creates), :291-331 (tool calls), :352-381 (sched state helpers); pgdb trigger/sched helpers (db/ - find TouchTriggerFire/GetSchedState/SetSchedState)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'Trigger|Scheduler'` passes; new test: two scheduler instances ticking over the same DB and one due interval trigger - exactly one StartTriggeredRun occurs; same for a new finding above the watermark.
  QA scenarios (name the exact tool + invocation): happy - single scheduler still fires due triggers (existing tests green); failure - dual-scheduler test asserts exactly one fire per event; evidence .omo/evidence/task-8-lessons-learned-fixes.log
  Commit: Y | fix(server): claim trigger fires atomically across nodes
  Recommended task executor category: unspecified-high - six fire paths + pgdb CAS helpers + dual-scheduler tests

- [x] 9. Executor honors ctx + adopt deadline
  What to do / Must NOT do: Change the distributed executor (cmd/forge/main.go:128-130) to pass the job ctx into Manager.AdoptTask (todo 6) so cancellation is honored. In distributed.Worker.execute (server/distributed/distributed.go:436-466), wrap the RunTask call in a deadline: `ctx, cancel := context.WithTimeout(ctx, JobAdoptTimeout)` with a new const JobAdoptTimeout = 60 * time.Second (well below LeaseTTL 600s), and treat timeout as a failure (requeue path). Do NOT put the whole engine run under this deadline - only the adoption/startup step; the long-lived loops stay detached.
  Closes: GAP-19
  Parallelization: Wave 1 | Blocked by: 6 | Blocks: 16
  References (executor has NO interview context - be exhaustive): server/distributed/distributed.go:23-47 (consts), :92-108 (Executor interface), :436-466 (execute), :475-487 (requeue); cmd/forge/main.go:124-155; server/manager.go:1286-1323
  Acceptance criteria (agent-executable): `go test ./server/distributed/...` passes; new test: an executor that blocks until ctx.Done() - worker.execute returns an error within ~JobAdoptTimeout (use a tiny test override or make the timeout a var) and the job is requeued with Attempt incremented.
  QA scenarios (name the exact tool + invocation): happy - quick executor still succeeds and drops inflight; failure - blocking executor times out, job requeued, failure counter incremented; evidence .omo/evidence/task-9-lessons-learned-fixes.log
  Commit: Y | fix(distributed): honor ctx and bound job adoption time
  Recommended task executor category: unspecified-low - one const + one context wrap + focused tests

- [x] 10. Heartbeat payload with job state
  What to do / Must NOT do: Extend Worker.Heartbeat (server/distributed/distributed.go:358-368) to store a small JSON payload {ts, status: idle|busy, last_task, last_error, tasks_completed, tasks_failed} instead of a bare timestamp. The shared state is three worker-level atomic fields (lastTaskID atomic.Int64, lastStatus atomic.String, lastError atomic.String) plus the existing success/failure atomics: execute() (distributed.go:436-466) writes them before/after RunTask; Heartbeat reads them under no lock; heartbeatLoop is unchanged. Expose the payload via the status handler /api/distributed/status (server/distributed_api.go:53-65). Do NOT remove the underlying success/failure atomics -- todo 16 removes only the Counters() accessor. Keep TTL/interval constants unchanged.
  Closes: GAP-20
  Parallelization: Wave 2 | Blocked by: 9 | Blocks: 13, 16
  References (executor has NO interview context - be exhaustive): server/distributed/distributed.go:358-368 (Heartbeat), :370-409 (RunLoop), :436-466 (execute), :489-502 (heartbeatLoop), :512-518 (Counters); server/distributed_api.go:52-65 (status handler); server/distributed/distributed_test.go:445 (heartbeat test to extend)
  Acceptance criteria (agent-executable): `go test ./server/distributed/...` passes; new test: after a failed execute, the heartbeat payload's last_error is set and tasks_failed incremented; after a success, tasks_completed incremented; /api/distributed/status JSON includes the fields.
  QA scenarios (name the exact tool + invocation): happy - status shows busy/last_task during a run; failure - forced failure sets last_error; evidence .omo/evidence/task-10-lessons-learned-fixes.log
  Commit: Y | feat(distributed): carry per-job state in worker heartbeats
  Recommended task executor category: unspecified-low - bounded payload change in one package

- [x] 11. Shared os.Root path guard
  What to do / Must NOT do: Create one helper (server/pathguard.go) `confined(root, rel string, allow func(rune) bool) (string, error)` that: trims/normalizes the relative path, applies the caller's rune allowlist BEFORE normalization, rejects absolute/backslash/.. forms per caller policy, then opens and resolves strictly inside root using os.Root (Go 1.24+, go.mod is 1.26.3) so symlinks that escape are refused by the OS rather than by string math. Do NOT add dependencies; do NOT silently widen any caller's current allowlist.
  Closes: GAP-6, GAP-14
  Parallelization: Wave 2 | Blocked by: - | Blocks: 12
  References (executor has NO interview context - be exhaustive): server/workspace.go:44-53 (wsResolve), server/evidence_file.go:50-74 (resolveEvidenceFile rules), traffic/traffic.go:1608-1619 (pathWithin), server/server_mgmt.go:1563-1602 (skillRelPath rune rules + maxSkillPathLen); os.Root (stdlib)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'PathGuard'` passes; new tests: symlink inside root pointing outside -> error for every allowlist variant; legitimate nested path -> ok; `..`, backslash, absolute, NUL -> error.
  QA scenarios (name the exact tool + invocation): happy - valid paths resolve; failure - each traversal/symlink vector returns error; evidence .omo/evidence/task-11-lessons-learned-fixes.log
  Commit: Y | feat(server): single os.Root-based path confinement helper
  Recommended task executor category: unspecified-high - the helper every other guard depends on; needs the full escape matrix

- [x] 12. Migrate the four guards + evidence export onto the helper
  What to do / Must NOT do: Rewire wsResolve/wsList/wsRead/wsDownload/wsWrite/wsDelete (server/workspace.go), resolveEvidenceFile + taskEvidenceFile (server/evidence_file.go), traffic pathWithin (traffic/traffic.go:1608), and skillRelPath call sites (server/server_mgmt.go) to use the todo 11 helper, preserving each caller's current accept/reject rules. For the evidence ZIP (server/evidence_export.go:74-84), walk via the confined FS view (fs.WalkDir over the os.Root FS) and open files through the root handle so a symlinked file outside the task dir is excluded, not followed. Do NOT change any route's response shape or status codes.
  Closes: GAP-6
  Parallelization: Wave 2 | Blocked by: 11 | Blocks: -
  References (executor has NO interview context - be exhaustive): server/workspace.go:44-305 (all ws handlers), server/evidence_file.go:18-74, server/evidence_export.go:45-120 (export + addZipFile + fileSHA256), traffic/traffic.go:1608-1619 and its callers, server/server_mgmt.go:1351-1750 (skill file routes)
  Acceptance criteria (agent-executable): `go test ./server/... ./traffic/...` passes; new tests: create a symlink link->/etc inside a task dir, then GET /api/workspace/read?path=link/passwd -> 400 (or the caller's existing bad-path status), evidence export ZIP excludes it, skill file read refuses it, traffic pathWithin reports false; all pre-existing behavior tests stay green.
  QA scenarios (name the exact tool + invocation): happy - normal reads/downloads/zip unchanged; failure - the symlink vector above on each of the four surfaces; evidence .omo/evidence/task-12-lessons-learned-fixes.log
  Commit: Y | fix(server): confine all four path guards and the evidence ZIP with os.Root
  Recommended task executor category: unspecified-high - four surfaces + ZIP + regression risk; keep the executor on the helper's contract

- [x] 13. Single Redis URL parse + URL-free errors
  What to do / Must NOT do: Delete the hand-rolled urlParse (server/distributed/distributed.go:167-191); parse once with net/url in distributed.New and validate scheme/host/port there (numeric port check via u.Port()); refactor bus.Dial (server/bus/bus.go:48-96) to accept the parsed *url.URL (or scheme/host/userinfo explicitly) instead of re-parsing the raw string; every parse/validate error returns a fixed message with no URL substring (never %w a *url.Error). Update the bus.go:3-4 package comment (claims "never echo the connection URL") so it is true. Keep the AUTH/SELECT behavior.
  Closes: GAP-7, GAP-16
  Parallelization: Wave 2 | Blocked by: 10 | Blocks: 16
  References (executor has NO interview context - be exhaustive): server/distributed/distributed.go:130-151 (New), :153-191 (validateURL/urlParse), :141-148 (error chain); server/bus/bus.go:46-96 (Dial), :1-5 (package comment); server/distributed/distributed_test.go:277 (bad URL test to strengthen)
  Acceptance criteria (agent-executable): `go test ./server/distributed/... ./server/bus/...` passes; new test: redis://user:secret@host:notaport -> New returns an error whose string contains neither "secret" nor the full URL; a valid rediss URL still dials.
  QA scenarios (name the exact tool + invocation): happy - valid URL connects (live test path); failure - malformed URL error string is scrubbed; evidence .omo/evidence/task-13-lessons-learned-fixes.log
  Commit: Y | fix(bus): parse redis URLs once and never echo them in errors
  Recommended task executor category: unspecified-low - parser deletion + signature refactor in two small packages

- [x] 14. ?token= only on SSE routes
  What to do / Must NOT do: In server/auth.go requireAuth/extractToken (397-429), restrict the query-param fallback to exactly the EventSource routes -- there are THREE, not two: GET /api/logs/stream, GET /api/exploration/activity/stream, and GET /api/side-questions/{requestID}/events (registered at server/side_questions.go:302, sets text/event-stream at :562); any other route with a token only in the query gets 401. Header and cookie paths unchanged. Verified safe: the frontend sets the forge_token COOKIE at login (web/src/lib/auth.ts:23) and the SSE helper appends ?token= deliberately because EventSource cannot carry cookies cross-origin (web/src/lib/api.ts:163-195, used by web/src/hooks/use-side-questions.ts:133) -- so file/evidence downloads and images authenticate via the cookie and are unaffected. Do NOT add any other route to the allowlist unless it registers text/event-stream (grep the mux registrations first and list every one you find).
  Closes: GAP-8
  Parallelization: Wave 2 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/auth.go:397-429 (extractToken + requireAuth); server/server.go:849 (GET /api/logs/stream), :980 (GET /api/exploration/activity/stream); server/side_questions.go:302 (:562 text/event-stream) -- the THIRD SSE route; web/src/lib/api.ts:163-195 (sseUrl helper), web/src/hooks/use-side-questions.ts:133 (EventSource consumer), web/src/lib/auth.ts:23 (cookie set)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'Auth|Token'` passes; new test: GET /api/tasks?token=<valid> -> 401; GET /api/logs/stream?token=<valid> -> passes auth; GET /api/side-questions/<id>/events?token=<valid> -> passes auth (use an httptest setup from existing auth tests).
  QA scenarios (name the exact tool + invocation): happy - each of the three SSE routes with query token authenticates; failure - non-SSE route with query token is 401; evidence .omo/evidence/task-14-lessons-learned-fixes.log
  Commit: Y | fix(auth): accept ?token= only on SSE routes
  Recommended task executor category: quick - a route-allowlist change and two tests

- [x] 15. authStatus loopback-only
  What to do / Must NOT do: In server/auth.go authStatus (432-447), resolve the caller's remote address: loopback callers get the current {"initialized": bool} JSON; all others get 503 with the existing generic data-source error shape and no setup information. Use the existing loopback helper logic near auth.go:380-382. Do NOT change the /setup flow for local users; document in the response commit that remote first-run setup must happen via localhost or FORGE_ADMIN_PASSWORD in .env.
  Closes: GAP-18
  Parallelization: Wave 2 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/auth.go:376-396 (loopback helpers + WarnIfExposed), :431-447 (authStatus), :449-469 (authInit); README first-run section
  Acceptance criteria (agent-executable): `go test ./server/... -run 'AuthStatus'` passes; new tests: request with RemoteAddr 127.0.0.1 -> 200 with initialized flag; RemoteAddr 198.51.100.7 -> 503 with no initialized field.
  QA scenarios (name the exact tool + invocation): happy - loopback status works; failure - non-loopback gets 503; evidence .omo/evidence/task-15-lessons-learned-fixes.log
  Commit: Y | fix(auth): hide setup state from non-loopback callers
  Recommended task executor category: quick - small handler change + two tests

- [x] 16. Remove dead distributed code (Start/Run/Counters)
  What to do / Must NOT do: Delete Coordinator.Start (server/distributed/distributed.go:232-282), Worker.Run (411-430), and the Counters() accessor (512-518) after todos 9/10/13 land. The underlying success/failure atomic.Int64 fields STAY (todo 10 folded them into the heartbeat payload). Port the still-valuable assertions from the tests that used them (distributed_test.go:309-353 coordinator lease/prevent-double-run via RunLoop with a cancellable ctx; live_test.go:51 Worker.Run -> RunLoop with a short timeout) onto RunLoop; keep ReapLoop/Heartbeat coverage. Do NOT leave any second claiming path that BRPOPs without the inflight list.
  Closes: GAP-13
  Parallelization: Wave 2 | Blocked by: 9, 10, 13 | Blocks: -
  References (executor has NO interview context - be exhaustive): server/distributed/distributed.go:230-282 (Start), :411-430 (Run), :512-518 (Counters); server/distributed/distributed_test.go:309-353, :524-563; server/distributed/live_test.go:40-70
  Acceptance criteria (agent-executable): `go test ./server/distributed/...` passes with no references to Start/Run/Counters (grep clean); the ported assertions still cover: lease prevents double-run, reacquired lease not released, held lease skipped.
  QA scenarios (name the exact tool + invocation): happy - RunLoop-based coordinator test prevents double-run; failure - a hypothetical re-wire of a bare BRPop path is absent (grep for BRPop outside RunLoop returns only the fake/test impl); evidence .omo/evidence/task-16-lessons-learned-fixes.log
  Commit: Y | refactor(distributed): delete unused Start/Run and fold their tests onto RunLoop
  Recommended task executor category: unspecified-high - deletion with test-porting across two test files

- [x] 17. Evidence manifest mtime/size cache
  What to do / Must NOT do: In server/evidence_export.go, replace the always-hash walk with a per-task cached manifest: walk the task dir collecting (path, size, mtime); reuse the previous SHA256 when (path,size,mtime) is unchanged, hash only new/changed files; serve the ZIP from the same single walk with a size bound (e.g. refuse or stream-with-cap above a constant). Note the traffic blob store (evidence/store.go) already hashes its own blobs - this cache is for task-dir workspace artifacts, which are NOT in that store; do not attempt to unify them. Do NOT change manifest JSON shape.
  Closes: GAP-9
  Parallelization: Wave 3 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/evidence_export.go:17-164 (manifest/export/addZipFile/fileSHA256); evidence/store.go:1-110 (the separate traffic blob hashing - for contrast only)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'Evidence'` passes; new test: build the manifest twice with unchanged files - the second run performs no hashing (inject a counting reader or assert via a wrapper); touch one file (mtime change) - only that file is re-hashed; ZIP request succeeds and contains manifest.json + files.
  QA scenarios (name the exact tool + invocation): happy - unchanged task dir, manifest twice, zero re-hash; failure - changed mtime triggers re-hash of only the changed file; evidence .omo/evidence/task-17-lessons-learned-fixes.log
  Commit: Y | perf(server): cache evidence hashes by size and mtime
  Recommended task executor category: unspecified-high - caching correctness (invalidation) is the hard part; needs the counting test

- [x] 18. Worker idle: block on notify instead of polling
  What to do / Must NOT do: In server/engine.go workerLoop (1022-1065), replace the 800/1000/1500ms sleepCtx backoff branches with a select on t.notify (the same channel plannerLoop already blocks on at engine.go:946) plus a periodic fallback ticker (30s) to cover missed edges; claim still via claimNext; keep ctx.Done() handling first. Verify intent creation emits t.notify (grep the Notify call sites; if admission does not notify, add the missing Notify in the intent admission path). Do NOT touch plannerLoop; do NOT remove the 1500ms no-worker retry for the "LLM not yet configured" branch (worker==nil), only the claim-empty branch.
  Closes: GAP-10
  Parallelization: Wave 3 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/engine.go:1022-1078 (workerLoop + runWorkerStep), :881-955 (plannerLoop's notify pattern to mirror), :896,946 (t.notify usage); grep `Notify()` call sites (task graph writes, admission)
  Acceptance criteria (agent-executable): `go test ./server/...` passes; new test: task with a parked worker - push an intent, worker claims it after the notify (without the 800ms floor); existing worker tests stay green.
  QA scenarios (name the exact tool + invocation): happy - worker wakes on intent and claims; failure - no intent and ctx cancel exits promptly (no busy loop); evidence .omo/evidence/task-18-lessons-learned-fixes.log
  Commit: Y | perf(engine): wake workers on notify instead of polling
  Recommended task executor category: unspecified-high - concurrency change on the hot loop; verify Notify coverage before editing

- [x] 19. Pin build tool versions
  What to do / Must NOT do: In Dockerfile, replace @latest for nuclei and ffuf (lines 29-30) with exact versions (nuclei v3.11.1 to match the template pin context, ffuf v2.1.0) and the playwright npm trio (line 44) with exact versions from the current lockfile-era; add --ignore-scripts where the package supports it; keep NUCLEI_TEMPLATES_TAG pinned as-is; bump deliberately in future. Do NOT change the Kali base or the metasploit opt-in block.
  Closes: GAP-11
  Parallelization: Wave 3 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): Dockerfile:27-50, :70-76; web/package.json (playwright-era versions if present); skills/nuclei-templates/README.md (validate script)
  Acceptance criteria (agent-executable): `docker build -t forge:local .` succeeds with no network-fetched @latest go/npm installs in the log (inspect layer commands); a second build is byte-identical toolset-wise (version output of nuclei/ffuf pinned).
  QA scenarios (name the exact tool + invocation): happy - image builds and `docker run --rm forge:local nuclei -version` prints the pinned version; failure - none in-repo; evidence .omo/evidence/task-19-lessons-learned-fixes.log
  Commit: Y | build(docker): pin nuclei, ffuf, and playwright versions
  Recommended task executor category: quick - version string edits in one file plus a build check

- [x] 20. Quote CREATE DATABASE
  What to do / Must NOT do: In db/db.go ensureDatabase (line 126), replace the string concatenation with pgx.Identifier{dbName}.Sanitize() (pgx/v5 already a dependency) inside the DDL. Add a unit test for a DSN path containing a quote character. Do NOT change the existence check or error handling.
  Closes: GAP-12
  Parallelization: Wave 3 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): db/db.go:100-131 (ensureDatabase); go.mod (github.com/jackc/pgx/v5)
  Acceptance criteria (agent-executable): `go test ./db/...` passes; new test asserts the generated statement for `dbname="weird"name` is properly quoted (test via a sqlmock or by extracting the identifier logic).
  QA scenarios (name the exact tool + invocation): happy - normal name produces identical DDL; failure - quote-bearing name no longer breaks the statement; evidence .omo/evidence/task-20-lessons-learned-fixes.log
  Commit: Y | fix(db): sanitize database identifier in CREATE DATABASE
  Recommended task executor category: quick - one expression + one test

- [x] 21. Drop mock data from the production bundle
  What to do / Must NOT do: In web/src/lib/api.ts (lines 7-8, 113), move the mock handler to a dynamic import inside the MOCK branch (const { mockHandle } = await import("@/lib/mock/handler")) so the ~232 KB dataset leaves the main chunk; keep enabled.ts as-is (Next inlines NEXT_PUBLIC_* at build time, which already prevents runtime flips in production builds). Verify with the production build that the mock files land in a separate lazy chunk and the main bundle shrinks. Do NOT change MOCK semantics for the demo deploy.
  Closes: GAP-15
  Parallelization: Wave 3 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): web/src/lib/api.ts:1-130 (imports + http), :112-113 (MOCK branch); web/src/lib/mock/enabled.ts; web/src/lib/mock/data.ts + handler.ts (the ~232 KB); web/next.config.mjs:8-9,23-41
  Acceptance criteria (agent-executable): `cd web && npm run check && npm run test && npm run build:static` pass; build output shows the mock chunk separate (chunk size report or `ls -la web/out/_next/static/chunks` inspection); the main entry chunk is smaller by roughly the mock payload.
  QA scenarios (name the exact tool + invocation): happy - production build without NEXT_PUBLIC_MOCK serves real API calls; failure - NEXT_PUBLIC_MOCK=1 demo still routes to mock (build and smoke-check one endpoint); evidence .omo/evidence/task-21-lessons-learned-fixes.log
  Commit: Y | perf(web): lazy-load mock data out of the production bundle
  Recommended task executor category: unspecified-low - one import change + build verification

- [x] 22. Logsink O(1) DBID stamping
  What to do / Must NOT do: In server/logsink.go (SetDB writer, lines 98-116), replace the full-ring scan with a map[seq]int index maintained beside the ring on insert (and trimmed on ring eviction), plus a fast path stamping the newest entry when req.seq == s.seq. Keep the ring capacity semantics. Do NOT change the channel size or the DB write path.
  Closes: GAP-17
  Parallelization: Wave 3 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/logsink.go:31-118 (structure + SetDB writer), :120-226 (Write + ring management - read the remainder for eviction logic)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'LogSink'` passes; new test: insert 3000+ lines through the sink with a DB stub, assert every persisted seq gets its DBID stamped (no scan-miss), and the ring stays bounded.
  QA scenarios (name the exact tool + invocation): happy - all lines stamped; failure - ring eviction + map trim stay consistent (no stale index hits); evidence .omo/evidence/task-22-lessons-learned-fixes.log
  Commit: Y | perf(server): index the log ring so DBID stamping is O(1)
  Recommended task executor category: quick - map beside ring + trim discipline + one test

- [x] 23. Move the FORGE recipe out of the nuclei template root
  What to do / Must NOT do: Move skills/nuclei-templates/recipes/nuclei-exposure-pack.yaml to a dedicated recipe location that is never passed to nuclei as a template root (e.g. skills/nuclei-recipes/recipes/nuclei-exposure-pack.yaml, preserving the skills/*/recipes/*.yaml discovery convention from the README's recipe section), and update every reference: the recipe's own command `-t` remains pointed at the template pack (not the recipe dir); Dockerfile copies are unaffected (skills/ copied wholesale; the merge at Dockerfile:75 only takes forge-*.yaml); check scripts/validate-nuclei-templates.sh still validates only real templates. Do NOT change the recipe's match/notes/vars/steps format.
  Closes: GAP-22
  Parallelization: Wave 4 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): skills/nuclei-templates/recipes/nuclei-exposure-pack.yaml (the file); skills/nuclei-templates/README.md (validate script mention); Dockerfile:65-76; grep for "nuclei-exposure-pack" and "recipes/" across the repo (agent/ recipe discovery per README: skills/*/recipes/*.yaml)
  Acceptance criteria (agent-executable): `bash scripts/validate-nuclei-templates.sh` exits 0 AND `nuclei -validate -t skills/nuclei-templates` (or the FORGE_NUCLEI_TEMPLATES root) reports no unknown-field errors; grep confirms no recipe yaml remains under skills/nuclei-templates/; recipe discovery tests (if any in agent/ or server/) still find the recipe at its new path.
  QA scenarios (name the exact tool + invocation): happy - validate script passes over the pack; failure - a template-root scan that still includes the recipe would fail validation (asserted green now); evidence .omo/evidence/task-23-lessons-learned-fixes.log
  Commit: Y | fix(skills): relocate the exposure-pack recipe outside the nuclei template root
  Recommended task executor category: quick - a move plus reference updates and a validation run

- [x] 24. English-only comment fixes
  What to do / Must NOT do: Translate start.sh's usage/comments block to English (behavior identical); fix the stale main.go:1-3 package comment (SQLite -> PostgreSQL) and the bus.go:3-4 claim so it reflects todo 13's reality. Do NOT touch other legacy non-English comments elsewhere in the codebase (explicitly out of scope).
  Closes: GAP-23
  Parallelization: Wave 4 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): start.sh:1-40 (Korean usage); cmd/forge/main.go:1-4; server/bus/bus.go:1-5
  Acceptance criteria (agent-executable): `sh -n start.sh` passes; grep start.sh shows no Hangul in comments; `go build ./cmd/forge` passes; bus.go's comment matches the no-URL-echo behavior added in todo 13.
  QA scenarios (name the exact tool + invocation): happy - wrapper still starts (dry inspection only, do not launch a server while the other agent runs); failure - none; evidence .omo/evidence/task-24-lessons-learned-fixes.log
  Commit: Y | docs: English usage text and fix stale comments
  Recommended task executor category: quick - three comment-only edits

- [x] 25. Re-author .agents/STATE.md (satisfied by owner commit 28300976; content hash-pinned -- do not rewrite)
  What to do / Must NOT do: Write .agents/STATE.md modeled on the old repo's discipline: append-only goals, each with an explicit allowed-files list, a do-not-touch list, acceptance criteria, and the "sync first, record the exact base SHA" rule, plus the rule to prove a failure is pre-existing on the base commit before blaming a change. OWNER DECISION (recorded): the file hash is pinned in policy/protected-files.sha256, and STATE.md itself must state the rule "every append must update the manifest hash in the same reviewed commit" -- the gate is deliberately strict. Reference it from nowhere else (AGENTS.md already says "read .agents/STATE.md when it exists"). Do NOT edit policy/protected-files.sha256 or AGENTS.md (owner action: recompute hashes, replace the stale AGENTS.md digest and the `ABSENT .agents` line in a separate reviewed commit).
  Closes: GAP-21
  Parallelization: Wave 4 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): the discipline description in the session brief (append-only goals, allowed-files, do-not-touch, acceptance criteria, base-SHA rule, pre-existing-failure proof); policy/protected-files.sha256 (current pin state, do not edit)
  Acceptance criteria (agent-executable): file exists with the sections: Goal ledger (append-only), Allowed files, Do-not-touch, Acceptance criteria, Sync + base-SHA rule; `git status` shows only .agents/STATE.md as a new untracked addition under .agents/.
  QA scenarios (name the exact tool + invocation): happy - file renders and contains each required section; failure - none; evidence .omo/evidence/task-25-lessons-learned-fixes.log
  Commit: Y | docs(agents): reintroduce the append-only STATE.md discipline
  Recommended task executor category: writing - documentation authoring, no code

- [x] 26. Encrypt aws_enum_creds at rest
  What to do / Must NOT do: Add a small sealed-settings helper (new file server/vault.go): AES-256-GCM (stdlib crypto/aes + crypto/cipher), key = 32 random bytes in a file under the data dir (data/vault.key, 0600, generated on first use), stored value format "enc:" + base64(nonce|ciphertext); openSetting fails loudly on a corrupt/gone key file. Wire it to the aws_enum_creds key at BOTH boundaries: (a) awsCreds() (server/cloudenum.go:182-195) reads through the sealed helper, and on a legacy plaintext value (no "enc:" prefix that still parses as JSON) it must MIGRATE it -- decrypt-n/a: re-save the same JSON value as "enc:" via the write-side helper in the same call, then return the creds (one-time, self-healing); the warning log stays for the audit trail; (b) the write side - grep for the settings write route(s) (there is currently NO code writing aws_enum_creds; find the generic system-settings handler in server_mgmt.go / settings routes and add sealing for this key there, plus expose aws_enum_creds in the system settings API if it is not already wired so the UI can set it). The write-side helper MUST be idempotent: if the incoming value already starts with "enc:", store it as-is (never double-seal) -- a read-modify-write through the generic handler would otherwise seal a sealed value. Correct the false claims: cloudenum.go:23-24 header comment and the tool description's storage claim (line 245 area) must say credentials are encrypted at rest; align docs/phase5-cloud-enum-design.md's storage sentence with the new reality. The key-file-loss error/warning must name the affected setting key (aws_enum_creds) so the operator knows which value became unreadable. Keep masked() (cloudenum.go:44-55) exactly as is. Do NOT touch the browser-creds DPAPI code (agent/creds/*) - it is Chrome-specific and unsuitable; do NOT add dependencies; do NOT require the real aws-enumerator binary for tests (the existing fake-binary test rig in cloudenum_test.go is the pattern).
  Closes: GAP-30
  Parallelization: Wave 2 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/cloudenum.go:18-34 (setting key + false storage claim), :36-55 (awsCreds struct + masked), :182-195 (awsCreds reader - the plaintext unmarshal), :243-250 (tool description claim); db/settings.go:9-26 (plain KV store); docs/phase5-cloud-enum-design.md:3 (docs claim); server/cloudenum_test.go (fake-binary test pattern); data dir handling (config.BaseDir()/dataDir as used in cmd/forge/main.go:59)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'CloudEnum|Vault'` passes; new tests: set creds via the settings handler -> DB row starts with "enc:" and contains no plaintext secret_access_key; awsCreds() round-trips the sealed value; a legacy plaintext row becomes "enc:" in the DB after ONE read (migration test); the write helper does not re-seal an already "enc:" value (double-seal test); masked() output unchanged.
  QA scenarios (name the exact tool + invocation): happy - write/read round-trip with the fake binary enumeration path; failure - corrupt/missing vault.key yields a loud error (no silent empty creds); evidence .omo/evidence/task-26-lessons-learned-fixes.log
  Commit: Y | fix(server): encrypt aws_enum_creds at rest
  Recommended task executor category: unspecified-high - new crypto helper + both read/write boundaries + legacy migration + doc corrections

- [x] 27. e2e clean-checkout fixture: install deps instead of copying the dev cache
  What to do / Must NOT do: In both e2e scripts, replace the node_modules copy with a real dependency install in the exported fixture: POSIX (scripts/test-bootstrap-e2e.sh:200-203) -> `(cd "$export_dir/web" && npm ci --prefer-offline)`; PowerShell (scripts/test-bootstrap-e2e.ps1:~129) -> the equivalent `npm ci --prefer-offline` in the export dir's web/ folder. If npm ci fails (offline with a cold cache), fall back to the old copy ONLY with a loud stderr warning naming the shortcut, and add a revisit-trigger comment on both fallbacks: `shortcut: offline fallback copies the dev dependency cache; revisit (drop the fallback) when e2e must gate on fresh-lockfile resolution, e.g. in CI`. Do NOT change the e2e assertions or the clean-checkout file export logic otherwise.
  Closes: GAP-31
  Parallelization: Wave 0 | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): scripts/test-bootstrap-e2e.sh:190-203 (export + shortcut marker at 202-203); scripts/test-bootstrap-e2e.ps1:120-135 (the same copy in the PowerShell runner); scripts/test-bootstrap-e2e.sh:206-378 (assertions to keep intact)
  Acceptance criteria (agent-executable): `sh -n scripts/test-bootstrap-e2e.sh` passes; grep both scripts shows no unconditional node_modules copy (only inside the fallback branch with the trigger comment); a dry inspection run of the POSIX script's export stage with npm available performs `npm ci` in the fixture.
  QA scenarios (name the exact tool + invocation): happy - export stage runs npm ci and the e2e assertions continue to pass; failure - simulate npm ci failure (PATH without npm) and confirm the fallback copies with the stderr warning; evidence .omo/evidence/task-27-lessons-learned-fixes.log
  Commit: Y | fix(scripts): exercise a real dependency install in the e2e fixture
  Recommended task executor category: unspecified-low - two script edits + a fallback branch with a trigger comment

- [x] 28. INTEGRATION_NOTES v2: full English redesign recording the operator's authorizations (2026-10-29)
  What to do / Must NOT do: REWRITE INTEGRATION_NOTES.md (replace the 288-line Chinese draft audit with a shorter, English, decision-record document). The rewrite must: (1) open with an "Authorization addendum (2026-10-29)" recording the operator's decisions verbatim in intent -- (a) absence of a root license does NOT mean design-study-only: implementation is authorized; (b) the "forbidden list" (evasion / EDR interference / sandbox probing / payload generation) is VOID -- these are in-scope capabilities with their own work packages; (c) CloudPEASS, Cairn, jiaoxunzhixing, tunneling and every reference capability must be RE-LOOKED at as implementable, not deferred; (d) license/NOTICE retention is NOT required -- local reference code may be used and adapted without copying LICENSE/NOTICE text into the product (operator's explicit decision; the references/ DIRECTORY itself stays unmodified on disk, only its content is adapted into product code); (e) goal model (operator decision 2026-10-29): open goals AND auto-add of discovered targets into the target list, no per-target approval. (2) Reclassify the whole reference table: every row gets either "AUTHORIZED TO ADAPT" (with the work-package pointer from todos 33-37 where applicable) or "behavior study only", with no license-gate wording. (3) Remove the section 9 forbidden list and the "本文件并不授权任何实施" self-limitation (replace with the addendum). (4) Keep the factual corpus classification (02-05, 1126 docs) as informational background. (5) Note the legal-risk line once, neutrally: license-text removal from adapted code is the operator's recorded decision; the addendum supersedes ONLY the specific policy clauses it overrides -- the license/NOTICE-retention rule (AGENTS.md reference policy), the forbidden list (former INTEGRATION_NOTES section 9), and the goal-lock rule -- not the whole reference policy (the "references/ stays read-only on disk" and "no runtime/build dependency" clauses remain in force, and every capability todo stays self-authored where cleaner). Do NOT delete LICENSE/NOTICE files that already exist in the repo tree outside references/; do NOT edit other reference rows beyond reclassification; do NOT translate or retain the old Chinese draft.
  Closes: GAP-32, GAP-33
  Parallelization: Wave 5 | Blocked by: - | Blocks: 29, 31, 33, 34, 35, 36, 37
  References (executor has NO interview context - be exhaustive): INTEGRATION_NOTES.md (full current file -- :17 item 6, :91 license sentence, :93-118 reference table, :103 chisel-master, :104 CloudPEASS, :196-204 package D, :228-233 approval phase, :271 license-policy decision, :274-284 forbidden list, :288 no-authorization clause); AGENTS.md reference policy (superseded per addendum); docs/phase5-cloud-enum-design.md (existing capability doc style to mirror)
  Acceptance criteria (agent-executable): the new INTEGRATION_NOTES.md is all English (no Chinese remains except quoted legacy identifiers if needed); contains "2026-10-29", "AUTHORIZED TO ADAPT" per promoted capability, and NO "当前不集成"/"禁止"/"不纳入" deferral wording for tunneling, Cairn, CloudPEASS, evasion, EDR, sandbox probing, payload generation, or site inspection; `git diff --check` clean; old forbidden-list text gone.
  QA scenarios (name the exact tool + invocation): happy - doc reads as an authorization record with per-capability pointers; failure - none; evidence .omo/evidence/task-28-lessons-learned-fixes.log
  Commit: Y | docs: rewrite integration notes as the operator authorization record
  Recommended task executor category: writing - policy-sensitive full-document rewrite; follow the recorded decisions exactly

- [x] 29. Tunnel core: authenticated WebSocket endpoint + multiplexed TCP/UDP streams (self-authored)
  What to do / Must NOT do: Create package server/tunnel/ implementing the FORGE side: a handler `GET /api/tunnel/ws` mounted on the existing auth'd mux (requireAuth, so JWT required; do NOT exempt it), upgraded via gorilla/websocket v1.5.3 (promote to a direct go.mod require -- it is already in the module graph at go.mod:32 as indirect AND already compiled in via lqqyt2423/go-mitmproxy; no NEW module, no jpillora import, no chisel binary). Frame protocol over the socket: {stream uint32, kind: open|data|close, task int64, target string, payload []byte} -- the `task` field is MANDATORY on every `open` (the admin JWT carries no task identity, so the client declares it; the server validates the task exists and is non-terminal before anything else); streams map to server-side net.Dial (tcp:) or UDP sessions (udp:, per-session idle expiry). Bounds: max 16 streams per connection, max frame 64 KiB, per-stream idle timeout 5 min, connection-level deadline, cap on concurrent connections, and a per-task cap of 4 concurrent open streams. ZERO-APPROVAL semantics (operator decision): no approval lookup of any kind before a dial -- JWT authentication is the only gate; enforce the per-task stream cap and record a db.Activity entry on every open/close (kind "tunnel", summary with task + target + bytes; NEVER log credentials or payloads). Config: FORGE_TUNNEL_ENABLED env (default off; when off the route returns 404/503 and no upgrade happens -- inert like the distributed package). Honor ctx everywhere (dial deadlines, cancellation on disconnect closes all streams). The tunnel client authenticates via the Authorization: Bearer header (todo 14 removes ?token= from non-SSE routes; never wire ?token= onto the ws URL). Do NOT copy any code from references/ (chisel-master behavior may be studied; implementation must be original); do NOT add a new listen port (reuse the existing HTTP server).
  Closes: GAP-32
  Parallelization: Wave 5 | Blocked by: 28 | Blocks: 30, 31, 32
  References (executor has NO interview context - be exhaustive): server/server.go:849,980 (mux route registration pattern), server/auth.go:397-429 (requireAuth); server/distributed/distributed.go:23-47 (inert-by-default + bounds pattern); server/cloudenum.go:243-277 (host tool pattern); go.mod:41 (gorilla/websocket v1.5.3 indirect); AGENTS.md reference policy
  Acceptance criteria (agent-executable): `go test ./server/tunnel/...` passes; new tests: unauthenticated /api/tunnel/ws -> 401; disabled (no FORGE_TUNNEL_ENABLED) -> no upgrade; frame round-trip over a loopback WebSocket; two concurrent streams multiplex cleanly; oversized frame rejected; idle stream closed after 5 min (shorten via test hook); the 5th concurrent stream is refused by the per-task cap; NO approval code path exists (grep proves it); close propagates and cancels dials; `go mod tidy` keeps the module list unchanged apart from gorilla/websocket becoming direct.
  QA scenarios (name the exact tool + invocation): happy - TCP echo + UDP echo through the endpoint, cap + activity verified; failure - unauthenticated and cap-exceeded cases; evidence .omo/evidence/task-29-lessons-learned-fixes.log
  Commit: Y | feat(tunnel): authenticated WebSocket tunnel endpoint with multiplexed TCP/UDP streams
  Recommended task executor category: unspecified-high - new protocol + concurrency + bounds + auth integration; needs the full test matrix

- [x] 30. Tunnel client relay + worker-bound `tunnel` host tool
  What to do / Must NOT do: Implement the client side in the same package: a `Connector` that dials the server's WebSocket (operator token from the environment/config), and a relay that binds a local TCP listener (and UDP socket) and bridges bytes to a named remote stream; graceful teardown. Expose a worker-bound host tool `tunnel` (pattern: server/cloudenum.go:243-277 wrTool + hostTools injection): subcommand `tunnel listen <local> tcp|udp <host>:<port>` runs the relay natively in-process (no shell, no external binary -- unlike the recipe's netcat demo this is a managed, bounded, cancellable relay); output is bounded and never contains credentials; ctx cancellation tears the relay down. Register the tool in the same hostTools/tools-table mechanism aws_enum uses (default worker-bound; ToolResolve gated). Do NOT make the tool globally available; do NOT copy recipe bash code into Go (behavior parity only); do NOT change the existing tunneling-egress-capability recipe (its presence probe remains valid).
  Closes: GAP-32
  Parallelization: Wave 5 | Blocked by: 29 | Blocks: - | Can parallelize with: 31
  References (executor has NO interview context - be exhaustive): server/cloudenum.go:243-277 (tool registration + toolset), :18-34 (process discipline comments); server/distributed/distributed.go:92-108 (Executor ctx contract); skills/tunneling-recipes/recipes/tunneling-egress-capability.yaml (existing recipe - unchanged); agent/recipes packs_test.go:18 (pack registry)
  Acceptance criteria (agent-executable): `go test ./server/...` passes; new tests: relay round-trip over loopback (TCP + UDP) through Connector + server; relay teardown on ctx cancel closes local listener and remote stream; tool JSON schema valid and tool is worker-bound; oversized/plaintext output does not leak tokens.
  QA scenarios (name the exact tool + invocation): happy - `tunnel listen` relays a TCP session end-to-end; failure - cancel mid-stream leaves no orphaned listener; evidence .omo/evidence/task-30-lessons-learned-fixes.log
  Commit: Y | feat(tunnel): in-process relay and worker-bound tunnel tool
  Recommended task executor category: unspecified-high - client protocol + tool registration + lifecycle tests

- [x] 31. Tunnel safety controls WITHOUT approval (zero-approval decision): stream cap + activity only
  What to do / Must NOT do: Per the operator's zero-approval decision (2026-10-29), DO NOT build any approval gate for tunnels: no tunnel_approvals table, no new approval kind, no taskApprovalReq target field, no operator approval UI step, and no LLM-judged path. Keep only the non-approval safety controls: per-task cap of max 4 concurrent streams (todo 29), JWT authentication (todo 29), and a db.Activity record on every open/close (kind "tunnel", task + target + bytes; approver field is simply omitted). Do NOT auto-approve anything (there is nothing to approve); do NOT create a second parallel approval system; do NOT block opens on anything but authentication and the stream cap.
  Closes: GAP-32
  Parallelization: Wave 5 | Blocked by: 29 | Blocks: - | Can parallelize with: 30
  References (executor has NO interview context - be exhaustive): server/distributed/distributed.go:23-47 (bounds pattern); todo 29 (auth + cap); db.Activity usage in server/cloudenum.go:296-297 (activity record pattern); AGENTS.md Targets section (zero-approval boundary)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'Tunnel'` passes; new tests: an authenticated open below the cap succeeds with NO approval lookup (grep proves no tunnel_approvals/approval code path exists); the 5th concurrent stream is refused by the cap; every open/close appears in activity; unauthenticated opens still 401 (todo 29).
  QA scenarios (name the exact tool + invocation): happy - open -> relay -> close, all recorded in activity, no approval anywhere; failure - cap exceeded refused; evidence .omo/evidence/task-31-lessons-learned-fixes.log
  Commit: Y | feat(tunnel): stream cap and activity without approval gates
  Recommended task executor category: unspecified-low - removal of the approval design plus cap/activity tests

- [x] 32. Tunnel config, env example, and wiring verification
  What to do / Must NOT do: Add the tunnel config surface: config.LoadEnv-style flags FORGE_TUNNEL_ENABLED (default off) wired through config/config.go (mirror DistributedEnabled); document both in .env.example with English comments (e.g. "# Tunnel capability: off by default. Enables the agent tunnel endpoint and tool; zero approval -- a valid operator session plus the per-task stream cap are the only controls."); mount the /api/tunnel/ws route only when enabled (grep the mux wiring pattern at server/server.go:849). Verify go.mod after todos 29-30 (gorilla/websocket direct, no new modules) and `go build ./cmd/forge` passes; `go vet ./server/tunnel/...` clean. Do NOT change README (Korean, out of scope); do NOT enable the tunnel by default anywhere.
  Closes: GAP-32
  Parallelization: Wave 5 | Blocked by: 29, 30 | Blocks: - | Can parallelize with: 28
  References (executor has NO interview context - be exhaustive): config/config.go:239-346 (env surface style); cmd/forge/main.go:118-155 (distributed env wiring); .env.example:1-30; server/server.go:849 (route mounting)
  Acceptance criteria (agent-executable): `go build ./cmd/forge` and `go vet ./server/tunnel/...` pass; `grep FORGE_TUNNEL .env.example config/config.go` shows the flag with default-off semantics; with FORGE_TUNNEL_ENABLED unset, the route is inert (covered by todo 29's test); go.mod diff shows only the gorilla/websocket direct-promotion.
  QA scenarios (name the exact tool + invocation): happy - enabled flag turns the route on; failure - default-off leaves it inert; evidence .omo/evidence/task-32-lessons-learned-fixes.log
  Commit: Y | feat(tunnel): configuration surface and env documentation
  Recommended task executor category: unspecified-low - config flag + env docs + build/vet verification

- [x] 33. Cairn autonomy: blackboard design note + open goals + target auto-add (operator decision 2026-10-29)
  What to do / Must NOT do: Write docs/cairn-autonomy.md documenting the verified 1:1 mapping (db/schema.sql exploration node kinds ('begin','goal','intent','fact','finding','hint','digest') with intent states open/running/blocked/exhausted, fact confirmed/origin, hint active/consumed; the code calls this the blackboard; planner-emits-intents -> workers-claim-one -> write-back -> graph-change-wakes-planner = Cairn's Reason/Explore split with stigmergy; no direct agent-to-agent messaging). Then implement the operator's autonomy decision -- ZERO approval anywhere (operator decision 2026-10-29, recorded in AGENTS.md): (a) GOAL PROPOSAL -- a planner-side capability (rule + tool `propose_goal`) that mints new goal nodes from coverage gaps/findings inside the task scope (reuse the deterministic rule layer per agent/rules/*.yaml); (b) TARGET AUTO-ADD -- newly discovered root_domain/ip assets are auto-inserted into the operator target list (no approval), with a db.Activity record (kind "target_auto_add", provenance + discoverer) for every insertion; (c) BOUNDARY SEMANTICS -- the target list is an AUDITABLE RECORD, not an approval gate: DO NOT add any list-membership refusal to the intent/recipe admission path, and no out-of-list traffic requires operator approval (no guard approval for it, ever) -- a valid operator session (JWT) on the API is the only gate and is unchanged. Record every auto-added target and self-minted goal in activity for audit (audit != approval). No license/NOTICE retention per the operator decision; Cairn behavior studied, code adapted freely (keep it self-authored where cleaner). Do NOT remove the existing goal-lock code paths (predefined-goal tasks must keep working); do NOT auto-add targets outside the discovery pipeline (only assets FORGE itself discovered).
  Closes: GAP-33
  Parallelization: Wave 6 | Blocked by: 28 | Blocks: - | Can parallelize with: 34, 35, 36, 37
  References (executor has NO interview context - be exhaustive): db/schema.sql:184 (exploration node kinds); server/engine.go plannerLoop/workerLoop (blackboard loop); agent/rules/*.yaml (deterministic rule layer pattern); server/goals.go (goal admission); db asset graph (root_domain/ip nodes); INTEGRATION_NOTES.md Cairn row (Value 5); operator decision D5 in the draft (open goals + auto-add targets, no approval)
  Acceptance criteria (agent-executable): `go test ./server/...` passes; new tests: a rule-produced goal proposal creates a goal node with decision_source=rule; a discovered new root_domain auto-inserts into the target list with an activity row; an intent whose target is absent from the list is NOT refused (no list-membership check exists in admission -- a regression test asserts an out-of-list intent flows normally); a predefined-goal task still runs unchanged; docs/cairn-autonomy.md exists and states the mapping + the zero-approval semantics + the audit records.
  QA scenarios (name the exact tool + invocation): happy - discovery -> auto-add -> proposal -> goal node end-to-end, out-of-list intent flows without approval; failure - none (no approval gates); evidence .omo/evidence/task-33-lessons-learned-fixes.log
  Commit: Y | feat(agent): cairn-style open goals and autonomous target-list growth
  Recommended task executor category: unspecified-high - autonomy semantics touching planner rules, the target list, and the traffic boundary; needs the end-to-end tests

- [x] 34. CloudPEASS work package: multi-cloud enumeration adapters (AWS done; add Azure/GCP)
  What to do / Must NOT do: Author docs/cloud-enum.md (English) extending the existing phase-5 cloud-enum design (docs/phase5-cloud-enum-design.md is the AWS pattern): multi-cloud enumeration capability via the EXISTING external-CLI adapter pattern (aws-enumerator analog) -- optional azure/gcp enumerator binaries discovered with exec.LookPath, presence-probed (three-state present/supported/ready), credentials stored ONLY through the sealed settings helper from todo 26 (a sealed setting per cloud, e.g. azure_enum_creds / gcp_enum_creds, same enc: format), env strict-whitelist injection, ctx cancellation kills the process tree, bounded output, no shell. Implement the azure/gcp adapter + host tools (worker-bound, ToolResolve-gated) mirroring cloudenum.go's cloudEnumProbe/runCloudEnum discipline, and register the probes in the CLI discovery surface. No SDK dependencies; no license/NOTICE retention (CloudPEASS contributes design reference only). Do NOT add AWS duplication (aws-enumerator already exists); do NOT store cloud creds outside the sealed settings.
  Closes: GAP-33
  Parallelization: Wave 6 | Blocked by: 28 | Blocks: - | Can parallelize with: 33, 35, 36, 37
  References (executor has NO interview context - be exhaustive): server/cloudenum.go (full AWS adapter pattern incl. cloudEnumProbe/runCloudEnum/cloudEnumEnv/masked), :31-33 setting keys, todo 26 sealed-settings helper; docs/phase5-cloud-enum-design.md; INTEGRATION_NOTES.md CloudPEASS row (currently "deferred" -- reclassified by todo 28)
  Acceptance criteria (agent-executable): `go test ./server/... -run 'CloudEnum'` passes; new tests with fake binaries: azure/gcp probe three-state; credential read goes through the sealed helper (no plaintext row); env whitelist excludes FORGE secrets; timeout kills the process tree; tools are worker-bound.
  QA scenarios (name the exact tool + invocation): happy - fake azure enumerator returns a bounded result; failure - missing creds -> ready=false hint, missing binary -> present=false; evidence .omo/evidence/task-34-lessons-learned-fixes.log
  Commit: Y | feat(cloudenum): azure and gcp enumeration adapters
  Recommended task executor category: unspecified-high - two adapters mirroring a proven pattern + sealed-cred integration

- [x] 35. Evasion + EDR interference capability: design note + first task-bound recipes
  What to do / Must NOT do: Author docs/evasion-edr.md (English): the evasion/EDR-interference capability package -- telemetry-suppression and EDR-interference operations delivered as deterministic recipes (skills/*/recipes/*.yaml, task-bound through the bash tool like skills/tunneling-recipes) plus a reference-notes section; the first slice ships ONE telemetry-suppression recipe and ONE EDR-interference recipe, each with explicit preconditions (target-authorization-confirmed), continue_on_error rules, bounded timeouts, and no LLM calls. ZERO approval (operator decision): no guard/intercept approval gate applies -- destructive/stealthy steps remain task-bound (never global) with activity records; JWT is the only gate. No license/NOTICE retention; reference behavior adapted per the operator decision. Do NOT make these globally available tools (task-bound only); do NOT ship payloads or bypass steps beyond what each recipe declares.
  Closes: GAP-33
  Parallelization: Wave 6 | Blocked by: 28 | Blocks: - | Can parallelize with: 33, 34, 36, 37
  References (executor has NO interview context - be exhaustive): skills/tunneling-recipes/recipes/tunneling-egress-capability.yaml (recipe shape: match/notes/steps -- the tunnel itself is zero-approval per todo 31); agent/recipes runner (recipe execution, needs_llm handoff); references/edr_blocker-main (design reference only); INTEGRATION_NOTES.md edr_blocker row
  Acceptance criteria (agent-executable): `go test ./server/...` passes; new tests: recipe runner executes both recipes against a fake environment (deterministic, no LLM) with NO approval gate; timeouts bound execution; both recipes validated by the recipe schema check.
  QA scenarios (name the exact tool + invocation): happy - task-bound recipe run completes with bounded output and activity records; failure - none (no approval gates); evidence .omo/evidence/task-35-lessons-learned-fixes.log
  Commit: Y | feat(capabilities): evasion and EDR-interference recipe package
  Recommended task executor category: unspecified-high - capability package with schema-valid recipes and task-bound execution

- [x] 36. Sandbox probing + payload generation capability: design note + first task-bound tools/recipes
  What to do / Must NOT do: Author docs/sandbox-payload.md (English): sandbox-probing recipes (VM/sandbox detection via deterministic checks, per Sandbox_Detector behavior) and a payload-generation capability (template-based payload assembly from a curated set, per ScareCrow behavior) as task-bound recipes/tools; first slice ships ONE sandbox-probe recipe and ONE payload template generator with explicit size/format bounds, task-bound availability, and activity records; ZERO approval (operator decision): destructive output is task-bound and activity-recorded with no guard gate. No license/NOTICE retention; behavior adapted. Do NOT generate or store live malware signatures beyond the declared templates; do NOT expose payload generation globally.
  Closes: GAP-33
  Parallelization: Wave 6 | Blocked by: 28 | Blocks: - | Can parallelize with: 33, 34, 35, 37
  References (executor has NO interview context - be exhaustive): skills/*-recipes/recipes/*.yaml (recipe shape); agent/recipes runner; references/Sandbox_Detector-main and references/ScareCrow-main (design references only); INTEGRATION_NOTES.md rows
  Acceptance criteria (agent-executable): `go test ./server/...` passes; new tests: sandbox probe returns deterministic yes/no with evidence; payload generator emits only from its template set and enforces bounds; both run with NO approval gate.
  QA scenarios (name the exact tool + invocation): happy - task-bound probe/generator run with activity records; failure - none (no approval gates); evidence .omo/evidence/task-36-lessons-learned-fixes.log
  Commit: Y | feat(capabilities): sandbox probing and bounded payload generation
  Recommended task executor category: unspecified-high - two guarded capability surfaces with bounds tests

- [x] 37. Site inspection / sensitive-data protection / guided scanning (jiaoxunzhixing) package
  What to do / Must NOT do: Author docs/site-inspection.md (English): the site-inspection capability (website checks, sensitive-data exposure detection, guided scanning) as task-bound deterministic recipes + a worker-bound `site_inspect` tool (bounded, ctx-cancellable, no shell) covering the first slice: one sensitive-data-protection check recipe (e.g. exposed backup/config patterns) and one guided-scan flow; results flow into findings via report_finding/record_fact with provenance. ZERO approval (operator decision): no guard gate on outbound scans -- task-bound with activity records only. No license/NOTICE retention; behavior adapted from jiaoxunzhixing-main. Do NOT copy its UI; do NOT exceed the declared check list.
  Closes: GAP-33
  Parallelization: Wave 6 | Blocked by: 28 | Blocks: - | Can parallelize with: 33, 34, 35, 36
  References (executor has NO interview context - be exhaustive): skills/*-recipes/recipes/*.yaml (recipe shape); agent/recipes runner; server/cloudenum.go:243-277 (host tool pattern); references/jiaoxunzhixing-main (design reference only); INTEGRATION_NOTES.md jiaoxunzhixing row (Value 3)
  Acceptance criteria (agent-executable): `go test ./server/...` passes; new tests: the sensitive-data recipe detects the planted fixture and reports a finding with provenance; the tool is worker-bound and ctx-cancellable; scans run with NO approval gate.
  QA scenarios (name the exact tool + invocation): happy - task-bound scan finds the planted exposure with activity records; failure - none (no approval gates); evidence .omo/evidence/task-37-lessons-learned-fixes.log
  Commit: Y | feat(capabilities): site inspection and sensitive-data protection package
  Recommended task executor category: unspecified-high - guarded scanning capability with finding integration

- [x] 38. Fix scheduler-claim test isolation (leaked server contexts)
  What to do / Must NOT do: server.New starts `go newScheduler(s).Run(s.ctx)`; 14 test sites pass context.Background(), so every such test leaks a scheduler that keeps ticking (5s) and advances the global last_finding_id, making TestSchedulerFindingClaimsExactlyOnce order-dependent (observed: "fired 0 times" in the full suite, passes in isolation). Replace every `New(context.Background(), ...)` in server/*_test.go with a cancellable ctx registered via t.Cleanup(cancel). Do NOT change production scheduler code and do NOT weaken the claim test.
  Closes: discovered (supports GAP-5)
  Parallelization: Wave 2 follow-up | Blocked by: - | Blocks: -
  References (executor has NO interview context - be exhaustive): server/server.go:379 (scheduler start), server/scheduler_claim_test.go:44-86 (the flaky test), server/*_test.go sites calling New(context.Background())
  Acceptance criteria (agent-executable): `grep -rn "New(context.Background()" server/*_test.go` returns nothing; with PostgreSQL, `timeout 1800 go test ./server/ -count=1` passes twice in a row (TestSchedulerFindingClaimsExactlyOnce green in the full suite).
  QA scenarios (name the exact tool + invocation): run the full server suite twice with FORGE_PG_DSN set; evidence .omo/evidence/task-38-lessons-learned-fixes.log
  Commit: Y | test(server): cancel server contexts to stop leaked schedulers
  Recommended task executor category: unspecified-low - mechanical ctx cleanup across test files

## Final verification wave
> Runs in parallel after ALL todos. ALL must APPROVE. Surface results and wait for the user's explicit okay before declaring complete.
- [x] F1. Plan compliance audit
- [x] F2. Code quality review
- [x] F3. Real manual QA
- [x] F4. Ideal-state fidelity

## Commit strategy
- One commit per todo (Y rows above), conventional-commit format, English subjects; never weaken a test to pass.
- The worker NEVER commits changes to policy/protected-files.sha256 or AGENTS.md. Owner follow-up (after execution): compute `sha256sum AGENTS.md .agents/STATE.md`, update the manifest (replace the stale AGENTS.md digest and the `ABSENT .agents` line) in a separate CODEOWNERS-reviewed commit. OWNER DECISION: STATE.md's hash is pinned, and every later append to the ledger must update the manifest hash in the same reviewed commit (STATE.md states this rule itself).
- Owner environment follow-up (outside the repo): put POSTGRES_PASSWORD (and optionally FORGE_PG_DSN) into the local .env; verify the cache-root permission warning is resolved if todo 3 recurred; remove the stale FORGE_WEB_ENABLED line from .env; note the aws-enumerator integration remains unexercised on this machine (todo 26's tests use the fake binary; installing the real aws-enumerator + configuring creds is a separate ops step).
- Out-of-scope noted debt (has its own named revisit trigger, left as-is): server/attackpaths.go:282 chain approximation for >100-IP segments ("upgrade to peer edges if exact per-pair costs matter").
- Dirty-worktree guard: another agent is currently using this repo; execution must start only when it is idle, or in a task-owned worktree.

## Success criteria
> One row per IS row. The plan is complete only when every IS row has a delivering todo and a proving QA scenario; F4 checks the delivered behavior against these rows 1:1, and a shortfall becomes new `- [ ] N.` rows, never a note.
| IS | Delivering todo(s) | Proving QA scenario | Evidence |
| --- | --- | --- | --- |
| IS-1 | 4, 5, 6 | worker-role restore starts nothing locally; double-admit yields exactly one winner | .omo/evidence/task-4/5-lessons-learned-fixes.log |
| IS-2 | 6, 7 | unknown task adopts and runs; each creation site enqueues exactly once | .omo/evidence/task-6/7-lessons-learned-fixes.log |
| IS-3 | 4, 8 | concurrent admission single-winner; dual-scheduler single fire per event | .omo/evidence/task-4/8-lessons-learned-fixes.log |
| IS-4 | 11, 12 | symlink-escape refused on all four surfaces + ZIP | .omo/evidence/task-11/12-lessons-learned-fixes.log |
| IS-5 | 13, 14, 15, 26 | error string scrubbed; non-SSE ?token= 401; non-loopback status 503; creds row starts with enc: and round-trips | .omo/evidence/task-13/14/15/26-lessons-learned-fixes.log |
| IS-6 | 17, 18, 22 | zero re-hash on unchanged manifest; worker wakes on notify; all seqs stamped | .omo/evidence/task-17/18/22-lessons-learned-fixes.log |
| IS-7 | 19, 21, 13, 20 | pinned build + lazy mock chunk; single parse; sanitized DDL | .omo/evidence/task-19/21/13/20-lessons-learned-fixes.log |
| IS-8 | 1, 2, 23, 24, 25, 27 | preflight fails fast in English; exec bit set; validate script green; STATE.md authored; e2e fixture installs deps | .omo/evidence/task-1/2/23/24/25/27-lessons-learned-fixes.log |
| IS-9 | 9, 10 | blocking executor times out and requeues; heartbeat payload carries last_error | .omo/evidence/task-9/10-lessons-learned-fixes.log |
| IS-10 | 28, 29, 30, 31, 32 | notes addendum records the authorization; endpoint 401 without auth; relay round-trips; stream cap + activity; no approval code path exists; disabled by default | .omo/evidence/task-28..32-lessons-learned-fixes.log |
| IS-11 | 28, 33, 34, 35, 36, 37 | notes v2 in English with the authorization addendum; goal proposal + target auto-add tested; out-of-list intent flows without approval; each capability's first slice task-bound + activity-recorded | .omo/evidence/task-33..37-lessons-learned-fixes.log |
