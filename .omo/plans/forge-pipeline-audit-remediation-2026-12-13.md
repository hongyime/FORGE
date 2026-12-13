# FORGE pipeline audit — remediation plan

- Date: 2026-12-13 (Asia/Singapore)
- Status: **DRAFT — implementation must not start until this plan is approved**
- Audited base: `5cc80d30` (`docs(qa): pipeline-audit final verification and deployment evidence`)
- Source: `.omo/plans/forge-pipeline-audit-fixes-2026-12-13.md` and the
  follow-up review of commits `8cee37cd..5cc80d30`.

## Problem and goal

The preceding audit fixes leave two proven correctness failures and two
acceptance gaps:

1. the supported Compose wrapper reads a chosen directory but does not make
   Compose use it;
2. a failed `created -> running` lifecycle commit can strand a feed campaign
   lease for 24 hours;
3. DNS-negative cache hooks are mutable package globals, so two `Server`
   instances can use each other's database; and
4. SSH/RDP enrollment and service-sliced outcomes have not been proved by the
   database-backed tests required by T-14. The current evidence query also uses
   `payload->>'kind'`, although a foothold fact stores its protocol in
   `payload->>'proto'`.

The goal is a small repair set whose tests fail on the current tree and prove
these exact properties after the change. It does not re-open unrelated
pipeline-audit tickets.

## Non-goals and hard boundaries

- Do not change NordVPN, Docker firewall/routing, Tailscale, target feeds,
  credentials, spray thread/delay limits, or host services.
- Do not run O-02 or fabricate a live credential-flow result. D-01 retention
  policy was selected by the operator on 2026-12-13; its separate implementation
  remains outside this repair set.
- Do not add a queue, scheduler, database table, dependency, public endpoint,
  or public health field.
- Do not weaken the VPN/egress gate, task authorization checks, timeout-clock
  semantics, or `first_run_at` contract.
- Do not emit targets, credentials, raw tool output, raw SQL errors, or VPN
  output in any new outcome aggregation.

## Cross-ticket invariants

1. `FORGE_COMPOSE_DIR` selects both the `.env` read by the wrapper and the
   Compose project directory used by Docker.
2. A failed running-state commit starts no phase or engine loop. A live,
   never-started feed task is left durably queued and its campaign slot is
   `pending`, not `leased`; a terminal/running task is never revived or
   overwritten by recovery.
3. A DNS-negative check/write uses the same `*db.DB` that owns the caller's
   claim operation. No process-global mutable cache callback remains.
4. Enrollment tests use only disposable PostgreSQL data and fake executables or
   in-process recipe invokers. They make zero network requests and zero model
   calls.
5. A service outcome row names only a normalized service key and a stable
   outcome. It contains no target or credential material.

## Execution and review rules

1. Work from a clean tree and run `go run ./cmd/forge-work resume` before each
   ticket. Read the named source and test files before editing.
2. First add the ticket's regression test or a deterministic test harness;
   demonstrate that it fails against `5cc80d30` for the intended reason.
3. Keep each ticket in one commit. Update `.agents/STATE.md`, append the
   required dated `.agents/JOURNAL.md` line, and update
   `policy/protected-files.sha256` in that same commit.
4. A reviewer must check the final diff against this file, not merely accept
   green broad tests. O-02 is reported as operator-blocked. D-01 is reported
   as selected with its implementation still pending under the separate
   retention plan.

## Dependency graph

```text
R-01 Compose project directory ─────────────────────────── independent
R-02 Running-state failure recovery ─────────────────────── independent
R-03 Instance-owned DNS-negative operations ─────────────── independent
R-04 Deterministic SSH/RDP enrollment and aggregation ───── independent
R-05 Final verification ── after R-01..R-04
```

The first four tickets touch different production seams and can be reviewed in
parallel only if each worker uses a separate worktree. They must land serially
on the shared branch.

---

## R-01 — Bind the Compose wrapper to its selected project directory

- Depends on: none.
- Files:
  - `scripts/forge-compose.sh`
  - `scripts/test-forge-compose.sh`
  - `README.md` only if the invocation wording becomes inaccurate
- Do not touch: `docker-compose.yml`, deploy workflow semantics, any `.env`,
  host Docker state.

### Triage before editing

1. Read `forge_compose_dir` and `forge_compose_main` in
   `scripts/forge-compose.sh`, then read every assertion in
   `scripts/test-forge-compose.sh`.
2. Confirm the current wrapper executes `docker compose "$@"` with no
   `--project-directory`; do not use a real Docker daemon for this proof.
3. Extend the fake Docker script to record one argument per line and its
   working directory. This is the regression harness, not the production fix.

### Change

1. Preserve gid precedence and literal `.env` parsing exactly as they are.
2. In the one `exec` path, invoke Docker as:

   ```sh
   exec docker compose --project-directory "$forge_compose_dir" "$@"
   ```

   `--project-directory` is a Docker Compose global option, so it must appear
   after `compose` and before the caller's subcommand/options.
3. Do not add `-f`, change the caller's arguments, source `.env`, or change
   `scripts/deploy-compose.sh`. That script already supplies its explicit file
   and independently exports the resolved gid.

### Tests and acceptance

Add a shell case that:

1. creates `$tmp/compose/.env` with a bare decimal gid and `$tmp/unrelated`;
2. runs the wrapper from `$tmp/unrelated` with
   `FORGE_COMPOSE_DIR=$tmp/compose` and fake `docker`/`getent` in `PATH`;
3. asserts exactly these leading fake-Docker arguments: `compose`,
   `--project-directory`, `$tmp/compose`, `config`;
4. asserts the fake Docker's CWD is `$tmp/unrelated`, proving the result came
   from the argument rather than an incidental `cd`; and
5. preserves all existing precedence, malformed-value, and no-Docker-on-fail
   assertions.

Pass criteria:

```sh
bash scripts/test-forge-compose.sh
NORDVPN_GID=985 scripts/forge-compose.sh config -q  # only where Docker is available
git diff --check
```

The real-Docker command is optional local confirmation, not a reason to bypass
the deterministic fake-Docker test.

---

## R-02 — Recover a campaign reservation when `running` persistence fails

- Depends on: none.
- Files:
  - `server/goals.go`
  - `server/campaign_scheduler.go` and/or `server/manager.go` for one shared
    durable recovery helper
  - `server/task_admission_test.go`
  - `server/campaign_work_items_test.go` only if its existing fixture is reused
- Do not touch: task timeout handling, `first_run_at`, intake error accounting,
  schema, or the campaign capacity settings.

### Triage before editing

1. Follow this sequence in the current code:
   `startAdmittedTask` → `campaignActivateTarget` → `markTaskRunning`.
   Record that the campaign item becomes `leased` for 24 hours before the
   `ApplyTaskAdmission(..., "running", ...)` compare-and-set.
2. Read `reapExpiredCampaignWork`. Its early recovery predicate requires
   `task.status='created' AND task.queued=true`; the current failure path leaves
   `queued=false`, so it cannot recover until lease expiry.
3. Build a database-backed failure injection before changing production code:
   on a disposable test database, install a temporary trigger that rejects only
   an update setting `tasks.status='running'`. It must allow the earlier
   `created -> created` admission update and campaign activation. Drop the
   trigger/function in `t.Cleanup`.
4. Use a feed-admission task with a pending campaign item and a cancelled test
   server context or a recording starter. This proves no phase/engine work can
   start while avoiding real provider or network work.

### Required recovery design

Add one private/shared recovery path called by every `markTaskRunning` failure
branch (bootstrap, typed goal, and ordinary resume). Do not copy three slightly
different cleanups.

For a feed task whose durable task row is still a non-terminal never-started
task, the helper must, in one database transaction:

1. acquire the same campaign admission serialization used by activation;
2. re-read and lock the task row and matching campaign row;
3. change the task to its pre-start lifecycle (`created`, `queued=true`,
   correct bootstrap/resume queue mode, no owner); and
4. revert only that target's matching `campaign_work_items` row from `leased`
   to `pending`, clearing owner and lease time without incrementing attempts or
   inventing `last_error`.

After commit, synchronize the in-memory lifecycle and leave the Engine paused
so normal FIFO reconciliation owns the next start. The helper must not call an
engine/ladder start itself.

Conflict handling is part of the contract:

- If the durable task was deleted or terminal, do not revive it; release only a
  stale reservation if no live runner owns it.
- If it is already `running`, another winner may own execution; do not queue it
  or clear its active lease.
- If the recovery transaction itself fails, retain the Engine pause, log a
  sanitized operational error, and rely on the existing lease reaper. Do not
  resume/run a task whose lifecycle could not be persisted.

The implementation may place the transaction in `Manager` so it can update the
database and the in-memory task under its existing lifecycle lock. It must not
add a second scheduler or convert a failed lifecycle commit into a terminal
campaign attempt.

### Tests and acceptance

Add `TestFeedCampaignRunningPersistenceFailureRequeuesAndReleasesSlot` (or an
equivalently precise name) that uses the trigger injection and asserts all of:

- the start call returns without invoking the recording starter/typed phase;
- database task state is `status='created'`, `queued=true`, `queue_mode='bootstrap'`,
  `first_run_at IS NULL`, and owner is empty;
- in-memory state matches durable state and the Engine is paused;
- campaign row is `status='pending'`, has no owner/lease time, and its
  `attempts`/`last_error` values did not change; and
- after dropping the trigger, ordinary reconciliation can admit the task once;
  it is not permanently stranded.

Add a separate conflict test that changes the durable task to a terminal state
before the running compare-and-set and asserts the recovery does not resurrect
or queue it. If the implementation distinguishes an already-running conflict,
test that the active lease is retained.

Pass criteria:

```sh
./scripts/test-with-pg.sh ./server -run 'Test(FeedCampaignRunningPersistenceFailure|TaskAdmission|CampaignLeaseReaper)'
go test ./server -run 'Test(MarkTaskRunning|TaskAdmission|Campaign)' -count=1
go build ./cmd/forge
```

---

## R-03 — Make DNS-negative operations instance-owned

- Depends on: none.
- Files:
  - `server/feed.go`
  - `server/server.go`
  - `server/feed_class.go`
  - `server/rediscovery.go`
  - `server/feed_test.go`
  - `server/feed_sink_test.go`
  - `server/rediscovery_test.go` only if its call signature changes
- Do not touch: `db/target_leases.go` semantics, 24-hour expiry, lease retry
  policy, or database schema.

### Triage before editing

1. List all `enqueueFeedTargets` and `enqueueFeedTargetsConsumed` callers.
   Current owners are direct discovery, manager discovery, traffic discovery,
   finding evidence, feed classification, seed ingestion, and rediscovery.
2. Confirm the only mutable DNS callbacks are package globals in `feed.go` and
   are assigned in `New`. A unit test that creates two servers today would let
   the last constructor select the DB for both.
3. Preserve `DB.ClaimTargetLease` as the final database-level negative-cache
   guard. The refactor only removes the pre-resolver global lookup/write.

### Change

1. Replace the two globals with a private value passed through the enqueue
   helpers, for example a small `feedLeaseOps` value containing:
   `claim`, `dnsNegativeActive`, and `markDNSNegative` functions.
2. Construct this value from the caller's `m.pg`; pass the zero value only in
   pure file tests that deliberately have no database. Do not retain `*db.DB`
   or callbacks in package scope.
3. Thread the same value through `enqueueFeedTargets`,
   `enqueueFeedTargetsConsumed`, and `seedFeedFromSources`; update every
   production caller in the list above. A single helper constructor is enough;
   do not create a provider abstraction.
4. Keep the current behavior exactly: a marker-check error is logged and does
   not falsely reject a resolvable target; a marker-write error is logged and an
   unresolvable target is still not admitted; expiry still allows a fresh
   resolver attempt.
5. Remove the assignments from `New` and delete the globals.

### Tests and acceptance

Add a database-backed two-owner regression test using two separately opened
test databases (or two isolated schemas if the test harness supplies them):

1. construct `Server A` with DB A and `Server B` with DB B;
2. arrange an unresolvable target through A's enqueue path; assert only DB A
   receives the `dns_negative` row;
3. make the same target resolvable through B's enqueue path; assert B is not
   blocked by A's marker and claims/appends once; and
4. assert both callback sets are independent after B is constructed.

If isolated databases are not available in the standard test runner, test the
private operations value with two marker functions that count calls, plus retain
one existing DB test proving the marker blocks a second producer. Do not make a
test depend on package-global reset order.

Pass criteria:

```sh
./scripts/test-with-pg.sh ./server -run 'Test.*(DNSNegative|FeedEnqueue|EnqueueDiscovered|Rediscovery)'
go test -race ./server -run 'Test.*(DNSNegative|FeedEnqueue)' -count=1
go test ./db -run 'TestDNSNegativeMarkerBlocksAllKindsUntilExpiry' -count=1
```

---

## R-04 — Prove SSH/RDP deterministic enrollment and service-safe outcomes

- Depends on: none.
- Files:
  - `server/credential_flow.go`
  - `server/foothold_flows.go`
  - `server/foothold_flows_test.go`
  - `server/credential_flow_test.go` (new only if no adjacent fixture fits)
  - `server/service_dispatch_test.go`
  - `.omo/qa/pipeline-audit/service-enrollment.md`
- Do not touch: recipe YAML, credentials, hydra limits, target authorization,
  live targets, or an external service.

### Triage before editing

1. Establish the actual two paths from code, not comments:
   - SSH/RDP ports select `flowCredential` through `selectFootholdFlows` and
     `credentialFlowService`; and
   - RDP port 3389 also matches the `service-dispatch-rdp` goal rule.
2. Confirm a successful foothold fact stores `{kind:"credential"|"session",
   proto:<service>, produces:"foothold"}`. Therefore the prior evidence query
   grouping `payload->>'kind'` cannot identify SSH or RDP.
3. Decide the sole aggregation source before editing. The chosen source is the
   existing `foothold_flow` activity row because it records both failed attempts
   (`executed`) and successes (`foothold`), unlike foothold facts which only
   record success.

### Change

1. Extend only the private `foothold_flow` activity metadata with a normalized
   `service` key. For credential flow it is the selected service name (`ssh` or
   `rdp`); config/code flows may omit it. Preserve the existing `flow` and
   stable `status` fields.
2. Add one read-only, internal aggregation query/helper over activity metadata
   that groups `service,status,count(*)`, ignores blank/unknown services, and
   returns no task goal, target, credential, command, or raw tool output. Do
   not create an HTTP endpoint for this ticket.
3. Correct `service-enrollment.md` to show the real aggregation query and name
   the deterministic tests. It must say O-02 remains blocked; it must not claim
   a live result.

### Tests and acceptance

Use database-backed `typedGoalFixture`-style tasks and a temporary fake `hydra`
executable in `PATH`; the fake writes its arguments to a test-private file and
returns a synthetic no-credential result. It must never open a socket.

For each table row (`ssh`, port 22) and (`rdp`, port 3389):

1. create/attach the synthetic service asset through the normal task asset
   store, seed only the required typed recon evidence, and grant the existing
   target authorization in the test database;
2. run the deterministic credential-flow selection/execution path with the
   fake executable;
3. assert exactly one fake executable invocation, correct service selection,
   zero LLM calls, no foothold fact on the synthetic negative output, and one
   persisted `foothold_flow` activity with `flow=credential`,
   `service=<ssh|rdp>`, and `status=executed`; and
4. query the aggregation helper and assert separate SSH and RDP attempted
   counts. Add a positive synthetic activity/fact fixture to assert a
   `foothold` count remains distinguishable from `executed` without exposing a
   target or credential.

Retain/extend the rule test so port 3389 matches `service-dispatch-rdp`; it is
evidence of the RDP dispatch branch, not a substitute for the activity/DB test.

Pass criteria:

```sh
./scripts/test-with-pg.sh ./server -run 'Test.*(CredentialFlow|Foothold|ServiceDispatch)'
go test ./server -run 'Test.*(CredentialFlow|Foothold|ServiceDispatch)' -count=1
go build ./cmd/forge
```

---

## R-05 — Final verification and honest closeout

- Depends on: R-01, R-02, R-03, R-04.
- Files: changed files only; `.omo/qa/pipeline-audit/remediation-final.md`
  for command evidence; `.agents/STATE.md`, `.agents/JOURNAL.md`, and
  `policy/protected-files.sha256` only in the final implementation commit.
- Do not touch: O-01/O-02 operator state, target feeds, host networking, or
  the separate D-01 retention implementation.

1. Confirm each regression test fails before its ticket and passes after it.
   Record the commands, exit codes, and the exact invariant each test covers.
2. Run `gofmt -w` only on changed Go files, then:

   ```sh
   git diff --check
   go vet ./server ./db
   go build ./cmd/forge
   ./scripts/test-clean-env.sh ./server ./db
   ./scripts/test-with-pg.sh ./server ./db
   ```

   If a suite is blocked by the already-diagnosed host-to-bridge issue, record
   the precise failed prerequisite and rerun the narrow test with the reachable
   test database. Do not call a timeout a pass.
3. Re-run `bash scripts/test-forge-compose.sh` and
   `bash scripts/test-ops-pipeline-probe.sh`.
4. Review final diff for the non-goals: no networking commands, target changes,
   public telemetry, secret-bearing evidence, or new dependencies.
5. Report O-02 as the outstanding operator gate and D-01 as selected but not
   implemented. The repair plan is complete only when R-01..R-04 are green;
   it must not say the full original audit is complete while either remains
   unproven.

## Plan-audit checklist

- [x] Every repair has a root cause, bounded files, a deterministic failing
  harness, and a post-fix acceptance command.
- [x] The graph is acyclic and all four repair tickets are independently
  startable.
- [x] Recovery behavior distinguishes retryable never-started work from
  terminal/already-running conflicts.
- [x] The service aggregation corrects the `kind`/`proto` evidence mismatch.
- [x] Operator-only work remains explicitly out of scope.
