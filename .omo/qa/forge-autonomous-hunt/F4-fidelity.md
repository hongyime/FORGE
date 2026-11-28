# F4 -- Ideal-state fidelity audit (`forge-autonomous-hunt`)

- Auditor: F4 (independent)
- Date: 2026-11-01
- Repo: `/home/bryan/Projects/forge`, `main` = `9c8ba5b6`; `origin/main` = `bb249e30`
- Method: read the plan, every cited source file, and every cited QA artifact; then independently re-ran the canonical suite, focused DB-backed tests on a throwaway database, git ref checks, and a call-site audit of the cleanup path. No product code or plan edits.

## Independent verification performed

1. Clean-env full suite: `env -u FORGE_PG_DSN -u FORGE_CONFIG -u POSTGRES_* go test -p 1 ./...` -> **exit 0**, 30 packages `ok`, no `FAIL` (log `/tmp/f4-fullsuite.txt`).
2. Focused DB-backed tests on a throwaway `forge_f4audit` PostgreSQL database (dropped afterwards):
   - `TestEgressGate*|TestCampaignScheduler*|TestRediscovery*|TestCloudDiscovery*|TestTypedVuln*|TestScopePhase*|TestTaskTerminationReleases*|TestFailureCounter*` -> `ok forge/server 29.762s`
   - `TestTelemetry*|TestMetrics*|TestFeedClass*|TestThreatIntel*|TestUrlscan*|TestRSSIngest*|TestNucleiTemplate*|TestMegaDomain*|TestCampaignStartJitter*|TestProviderBreaker*|TestCampaignKillSwitch*|TestCampaignReenable*` -> `ok forge/server 16.715s`
3. Git: `git show-ref | grep -i english` -> no matching refs; `git merge-base --is-ancestor 9f426f9f main` -> YES; `git merge-base --is-ancestor c366def6 main` -> YES; `git branch` -> only `* main`; `git status --short` empty; `git rev-list --left-right --count origin/main...main` -> `0 46`.
4. Cleanup call-site audit: `grep -rn "runTypedPostCleanup" --include=*.go .` -> only the definition/comment in `server/typed_post.go`; `grep -rn "runCleanupForTask" --include=*.go server/` -> only `server/engine.go:984,1038` (objective/goal met) plus a test.
5. Final-wave artifacts: `ls .omo/qa/forge-autonomous-hunt/F*` -> **no F1/F2/F3 files exist yet**.

## Per-IS results

| IS | Claim | Concrete evidence (file + quoted line) | Verdict | Follow-up |
|---|---|---|---|---|
| IS-1 | All 7 phases real, `llm_calls=0` | `server/typed_goal.go:120-150` dispatches scope/recon/enumerate/vuln/exploit/post/report to `scopeRunner`, `runTypedRecon`/`runTypedURLRecon`, `runTypedEnumerate`/`runTypedURLEnumerate`, `runTypedVuln`/`runTypedURLVuln`, `runTypedExploit`, `runTypedPost`, `runTypedReport`. Tests: `2-scope.txt` `scope evidence=[roe recorded target-authorization-confirmed] approvals=1 activity_rows=1 llm_calls=0`; `3-vuln.txt` `nuclei_calls=2 findings=1 llm_calls=0`; `4-exploit.txt` `sqlmap_calls=1 intents=1 llm_calls=0`; `5-post.txt` `bash_calls=[echo persist=example.com] llm_calls=0`; `6-url.txt` `endpoints=... llm_calls=0`; `7-report.txt` `report findings=2 findings_report=2 llm_calls=0`. Live: `31-live-7phase.json` all 7 phases `status:"done", decision_source:"recipe"`; 7 tool-step rows `"llm_calls": 0` (recon `http-fingerprint`, enumerate `ffuf-content-discovery` + `http-wellknown-harvest`, vuln `nuclei-exposure-pack`, exploit `api-idor-bola` x3); `terminal_decision ... "llm_calls": 0` with both report artifacts hashed. | **PASS** (with two evidence caveats) | Row 45 (31 per-phase counts) |
| IS-2 | Hunt forever: feed, re-discovery, 6 sources, cloud, leases, limits | `server/feed.go:83` `ticker := time.NewTicker(2 * time.Second)`; `server/feed_sources.go:60-97` six runners `nvd, kev, epss, rss, urlscan, nuclei-templates`; `server/server.go:478-482` `go s.feedLoop(s.ctx)`, `go s.rediscoveryLoop(s.ctx)`, `go s.cloudDiscoveryLoop(s.ctx)`, `go s.feedSourcesLoop(s.ctx)`; `server/rediscovery.go:51`; `server/cloud_discovery.go:33`; `server/campaign_scheduler.go:142` `campaignAdmitTarget`; `server/target_leases.go:45` `releaseTerminalTargets`, called from `server/manager.go:1514,1547` on terminal status. Evidence: `12-resume.txt` `first_phases=[scope recon] resumed_calls=[enumerate vuln exploit post report] rows=7 ... llm_calls=0`; `13-lease.txt` `reclaimed=true`; `16-rediscovery.txt` `scanned=1 feed=[new.rediscover-...] cursor=...`; `18-feeds.txt` `PASS: TestNVDFetchPaginatesAllPages`; `19-sources.txt` `PASS: TestRSSIngestClassifiesObservation`, `TestUrlscanPromotionViaAssetLink`, `TestNucleiTemplateMetadataNeverBecomesTarget`; `20-cloud.txt` `PASS: TestCloudDiscoveryAddsConfirmedAccount`; `21-mega.txt` `PASS: TestMegaDomainSkipOldLarge`; `23-scheduler.txt` `PASS: TestCampaignSchedulerNeverExceedsLimits`; `24-jitter.txt` `PASS: TestNoWorkWindowBlocking`; `25-breaker.txt` `PASS: TestProviderBreakerPausesAfterThree429s`; `26-telemetry.txt` `PASS: TestCampaignTelemetryRowWrittenOnStart`; `14-feed.txt` `PASS: TestProcessFeedOnceChunksLargeFeed`. Independent focused DB runs also pass. | **PASS** | -- |
| IS-3 | One source of truth on `main`; stale feature branch merged + deleted | `1-merge.txt` `* main`; `- [deleted] feat/english-console-deterministic-front`; `$ git push origin main ... Everything up-to-date`. Current state: `git show-ref | grep -i english` -> no refs; `git merge-base --is-ancestor 9f426f9f main` -> YES; `git branch` -> only `* main`; `git status --short` empty. | **PASS** | -- (see risk note) |
| IS-4 | Safety invariants + egress gate | `server/phase_evidence.go:13-23` shared gate constants (`EvidenceExploitationSucceeded`, `EvidenceTargetAuthorizationConfirmed`, `SkipEvidencePrefix`); `server/typed_phase_gate.go:16-104` `phaseGate`/`gateVuln`/`gateExploit`/`gatePost`; `server/recipe_invoker.go:77` canary refusal (test `httprealism_test.go:167 TestRecipeInvokerRefusesCanaryBashCommand`); `server/recipe_layer.go:167` `e.recordRecipeTripwire(...)`; `5-post.txt` `post persist-gated refused gate=allow_log_tampering ... bash_calls=[]`; `27-egress.txt` all five `PASS: TestEgressGate...` plus the wiring fix; `32-live-nollm.txt` run 2 records `kind=egress_warn ... ip_hash=...` and the documented shortfall/Fix verdict (`TestEgressGateEnforceRefusalHasRemediation` now passes); `17-feedclass.txt`/`22-metrics.txt` hashed-key tests pass. | **PASS** (gates/egress), **blocking gap on cleanup** | Row 44 |
| IS-5 | Machine-checked proof | `34-selfcheck.txt` `structural verdict: PASS with one documentation drift`; `33-fullsuite.txt` summary claims `go test -p 1 ./...` (canonical clean env) exit 0. But the file's only recorded full-suite command exits 1: `--- FAIL: TestPostgresDSNErrorLocalized`, `FAIL forge/config`, `exit_code=1` (lines 14-21, 60). I independently reran a clean-env `go test -p 1 ./...` -> exit 0 (see above). F1/F2/F3 artifacts do not exist yet. | **PASS** on todo 33/34 + independent rerun; **wave incomplete** until F1-F3 exist and approve | Row 46; F1-F3 wave gate |

## Success-criteria table check

Each IS row maps to at least one delivered todo and one QA scenario, but the table has traceability omissions:

- **IS-1** lists todos 2,3,4,5,6,7,10,11 + 35-38, QA 3-7/31/35-38. It omits todo 8 (serve the deterministic report) and todo 9 (no-LLM terminal). Todo 9 is material to the plan's headline no-LLM path.
- **IS-2** lists todos 13,14,15,16,18,19,20,21,23,24,25, QA 13-26 + 32. It omits todo 12 (the only "resume unfinished tasks" proof) and todo 9 (no-LLM terminal), even though IS-2's own text promises "restart resumes unfinished tasks". Todo 17/22/26 are covered only by the QA range, not the delivered-by list.
- **IS-3** maps to todo 1; **IS-4** maps to 5,10,17,22,27,28 + 27 QA/F3; **IS-5** maps to 33,34 + F1-F4. These are adequate.
- Plan-text drift: todo 1 QA happy says `git branch -a` lists only `main` + `origin/main`; the plan's own out-of-scope clause keeps the other stale branches, and the current `git branch -a` still shows `origin/codex/*`, `origin/dependabot/*`, `origin/fix/*`. The QA wording should be corrected (not a product issue).
- Todo 34's own QA count is stale after checkboxes were marked (already reported in `34-selfcheck.txt`).

## Blocking shortfall S-1 -- post cleanup is not wired on terminal paths

The plan's Must-have #1 and TL;DR promise post-phase cleanup, and todo 5 acceptance (line 102) is explicit: "cleanup pack runs only when `objective_met` or task termination is reached (todo 7 wires the call site)".

The code does not meet that acceptance:

- `server/typed_post.go:24-25` says "Cleanup is not part of the ladder step: it runs only from the terminal path through `runTypedPostCleanup`."
- `server/typed_post.go:67-70` defines `runTypedPostCleanup` -- and `grep -rn "runTypedPostCleanup" --include=*.go .` finds **only those definition/comment lines; there is no caller and no test**.
- The no-LLM terminal path `server/typed_goal.go:247` calls `markTypedLadderTerminal`; `server/typed_goal.go:283` only emits a decision and calls `SetTaskStatusGuarded("done")`. No cleanup.
- The planner-error terminal path likewise calls `markTypedLadderTerminal` without cleanup.
- The only cleanup production call sites are `server/engine.go:984` and `:1038`, both on **objective/goal met** via `runCleanupForTask` (`server/cleanup.go:85`). Cancellation/failure terminal transitions go through the manager and only release leases (`server/manager.go:1514,1547`).

Consequence: a task that produced a foothold (post ran persistence/privesc/lateral/credential/exfil) and then terminates through the plan's headline no-LLM path, or through cancellation/failure, leaves its residual state in place. This is exactly the "cleanup on termination" behavior the plan promised, and it is untested. The cleanup pack (`skills/cleanup-recipes/recipes/cleanup-undo.yaml`) and rule (`agent/rules/objectives-met-cleanup.yaml`) exist, so the gap is wiring, not missing assets.

## Known gaps judged against what the plan explicitly permits

- **Local-only live run (todos 31/32).** `31-live-7phase.json` says: `"environment": "local-only: NordVPN tunnel DISCONNECTED, feed/targets empty; target is a benign local HTTP server on 127.0.0.1:19090. No external/pentest target was contacted."` Todo 31 references require "operator target list ... VPN must be up", and the verification strategy says F3 runs only against operator-list targets with the tunnel up. The local run is therefore a legitimate **pre-check** and it does prove 7 tool steps / 5 distinct recipes / `llm_calls=0`, but it is **not** the plan's final live proof. F3 must run the external authorized target with the tunnel up; do not treat `31-live` as F3.
- **NO-GO research outcomes.** Explicitly permitted: `35-research.md` "Verdict: NO-GO" with `TestSourceAuditMemoRecordsNoGo` passing; `42-research.md` "Decision: **NO-GO** for this wave"; `43-research.md` "Decision: **keep the gap for now**". No shortfall.
- **F1/F2/F3 artifacts absent.** IS-5's "F1-F4 all approve" cannot be finally satisfied until those three files exist and approve. F4's own evidence (todo 33/34 + independent clean-env rerun) is present.
- **31 per-phase counts.** `.omo/qa/forge-autonomous-hunt/31-live-7phase.json` has **14** `"llm_calls": null` phase entries and only 8 `"llm_calls": 0` values (7 tool steps + terminal decision). Todo 31 acceptance requires per-phase `llm_calls=0` counts; the phase rows are null. The zero is still proven by the tool-step rows and the unit tests, but the artifact does not meet its own acceptance as written.
- **Tool-step count.** The JSON has 1 vuln + 3 exploit = 4 tool-step entries in the vuln/exploit phases (7 total, 5 distinct recipe IDs). Todo 31 QA happy says ">=5 distinct tool executions across vuln/exploit phases"; if read strictly as those two phases, the live pre-check is short. The unit tests are unaffected.
- **33 evidence artifact.** `33-fullsuite.txt` records only failing full-suite attempts (`FAIL forge/config`, `exit_code=1`) and then asserts a clean-env pass in prose. The clean-env pass is real (independently reproduced), but the artifact lacks the machine output; the DB-backed supplement output is likewise only asserted. This is an evidence-integrity miss against todo 33's "with command outputs" acceptance.

## Proposed follow-up rows (orchestrator appends; F4 does not edit the plan)

- [ ] 44. Wire post cleanup into every terminal path: `server/typed_post.go:70` `runTypedPostCleanup` has zero callers; the no-LLM terminal (`server/typed_goal.go:247 markTypedLadderTerminal`) and planner-error terminal set the task `done` without cleanup, and cancel/fail only release leases. Call `runTypedPostCleanup` (or `runCleanupForTask`) before the terminal status when a foothold exists, and add a test proving the cleanup pack step is recorded with `llm_calls=0` on a foothold + no-LLM terminal run. Acceptance: `TestTypedPostCleanupRunsOnNoLLMTerminal` (foothold fact -> cleanup recipe step + residual activity), plus a cancel/failure-path test.
- [ ] 45. Re-capture `.omo/qa/forge-autonomous-hunt/31-live-7phase.json` with per-phase `llm_calls: 0` (currently 14 x `null`), sourced from the decision rows; also record at least 5 distinct tool executions in the vuln/exploit phases (or explicitly re-word the todo 31 QA criterion). Acceptance: every phase entry has a numeric `llm_calls`; the JSON's tool-step evidence satisfies the stated count.
- [ ] 46. Append the canonical clean-env `go test -p 1 ./...` output (exit 0) and the DB-backed supplement output to `.omo/qa/forge-autonomous-hunt/33-fullsuite.txt`; the file today records only `exit_code=1` runs plus a prose rerun claim. Acceptance: the file contains the commands, the `ok`/`FAIL` lines, and `exit_code=0`.
- [ ] 47. Correct the plan text: add todo 12 (resume) and todo 9 (no-LLM terminal) to IS-2's "Delivered by", add todo 9 (and optionally 8) to IS-1, and fix todo 1's QA line that claims `git branch -a` lists only `main` + `origin/main` (the plan itself keeps other stale branches out of scope). Acceptance: the Success criteria table's delivered-by lists cover the behaviors each IS promises; no QA text contradicts the plan's own scope note.

## Non-blocking observations / unrelated defects

- **`runTypedPostCleanup` dead code** is the mechanism behind S-1; row 44 covers it. If it is intentionally superseded by `runCleanupForTask`, delete the dead function and its misleading comment.
- **`origin/main` is 46 commits behind local `main`.** The plan only required the post-merge push (todo 1 acceptance) and todo 1's evidence shows `Everything up-to-date` at `bb249e30`; it never required pushing every subsequent todo. So this is a delivery risk, not an IS-3 violation -- but if the remote is meant to be the source of truth, push `main`.
- **`go build ./cmd/forge` fails on this host** with `build output "forge" already exists and is a directory` because an untracked, gitignored `forge/` directory shadows the default output name. `1-merge.txt` documents this pre-existing, environment-only failure and proves compilation with `go build -o /tmp/forge-build-check ./cmd/forge` (exit 0). AGENTS.md's literal build command therefore fails on this machine; report separately, not as a plan regression.
- **`gofmt -l .`** lists only `references/` files (read-only corpus); zero non-reference files. Fine.
- **Todo 1's `git branch -a` QA line** and **todo 34's stale checkbox count** are plan-text drifts, not product defects (row 47 and `34-selfcheck.txt`).

## Verdict

VERDICT: REJECT

Blocking items:

1. **Row 44** -- post cleanup is not wired to terminal paths; `runTypedPostCleanup` has zero callers and the no-LLM/planner-error/cancel/fail paths terminate without running the cleanup pack. This is a plan acceptance miss (todo 5; Must-have #1; TL;DR) and a residual-state risk.
2. **Row 45** -- `31-live-7phase.json` does not contain the per-phase `llm_calls=0` counts todo 31 requires (14 x `null`), and the strict vuln/exploit tool-step count is 4, not the stated >=5.
3. **Row 46** -- `33-fullsuite.txt`'s only recorded `go test -p 1 ./...` exits 1; the clean-env pass is a prose claim, not recorded machine output.
4. **Row 47** -- the Success criteria table omits todo 12 and todo 9 from IS-2 (and todo 8/9 from IS-1), and todo 1's QA text contradicts the plan's own out-of-scope note.
5. **Wave gates** -- F1, F2, and F3 artifacts do not exist yet; F3 must perform the operator-list target run with the VPN tunnel up (the local 31/32 runs are pre-checks, not F3).

No IS-1..IS-5 claim is refuted by the code or the cited evidence; the rejection is for the unimplemented cleanup terminal wiring and the evidence/plan-text shortfalls that the plan's own "ALL must approve" rule requires to be closed before approval.

---

## Post-fix verdict -- 2026-11-02 (commits 848b1cb3, aae3f81d)

- **S-1 / row 44 closed.** Terminal paths now invoke cleanup. `Manager.AddTerminalHook`
  collects hooks; `SetTaskStatusGuarded` fires them only on the winning terminal write and
  `SetTaskStatus` fires only when it moves a task from non-terminal to terminal. The hook
  registered in `server.New` loads the task, requires a typed-ladder goal and a foothold
  (`typedPostFoothold`), claims `cleanup:done:<taskID>` in `scheduler_state`, runs
  `runTypedPostCleanup` asynchronously under a 90s bound, and records a `cleanup` activity
  row with `llm_calls=0`. The planner path `runCleanupForTask` is unchanged.
  Evidence: `TestTypedPostCleanupRunsOnTermination`, `TestTypedPostCleanupIdempotent`,
  `TestTypedPostCleanupSkippedWithoutFoothold`.
- **F1 BLK-2 (todo 22 metrics) closed.** Production feed admission/drop paths now write
  discovery metrics, `feedSourcesPass` writes per-source counters, and the telemetry
  endpoint includes additive `discovery_conversion` for a 7-day window.
  Evidence: `TestDiscoveryMetricsRecordedFromRealFeedAdmission`,
  `TestTelemetryIncludesDiscoveryConversion`.
- Non-English comments at `db/findings.go:27`, `server/server.go` (`putSettings` feed/campaign
  fields) and `web/src/lib/types.ts` were replaced; `python3 -I scripts/check-web-cjk.py`
  reports 0 leaked Han characters (exit 0); `npm run check` green.

Remaining unrelated failures reproduced at HEAD `ef04ac21` with these changes stashed:
`TestFindingWorkflowMigrationPreservesUserConfiguration` (shared-DB migration flag not reset
by the test) and two `TestTypedExploit*` service-only tests whose seeded service fact does
not pass `gateExploit` (which requires vuln candidates or a web URL). These are reported
separately and are not caused by this change set.

---

## Post-fix re-audit -- 2026-11-02 (HEAD `4343d9a3`, branch `main`)

Scope: only the five blockers of the prior REJECT plus the new evidence (rows 44-48). Re-verified
code paths, named tests, plan text, and evidence artifacts. Focused tests ran against throwaway DB
`forge_f4rea` on `forge-postgres-1`; the DB was dropped afterwards. No plan edits.

### 1. Prior blockers -- status

**Row 44 / S-1 (cleanup on terminal paths) -- FIXED.**
- Hook plumbing: `server/manager.go:1498` `AddTerminalHook`; `:1522-1553` `SetTaskStatusGuarded`
  fires hooks only after a *won* terminal write and after releasing `taskStateMu`/`mu`;
  `:1556-1601` `SetTaskStatus` fires only on a non-terminal->terminal transition (previous status
  is read before the write).
- Registration in production: `server/server.go:311` `m.AddTerminalHook(s.typedCleanupTerminalHook)`.
- Hook body: `server/typed_post.go:103-123` requires a typed-ladder goal and `typedPostFoothold`;
  `:125-157` claims `cleanup:done:<taskID>` with `CompareAndSwapSchedState` (so one run per task),
  runs `runTypedPostCleanup` in a goroutine under `typedCleanupTimeout = 90s`, and records a
  `cleanup` activity row with `llm_calls: 0` and the terminal status.
- All terminal writers route through those two methods: `server/typed_goal.go:307` (no-LLM ladder
  terminal), `server/engine.go:935` (ladder-stop terminal), `server/engine_timeout.go:218`
  (timeout/cancel/fail status), `server/engine.go:985,1039` (planner objective-met via
  `SetTaskStatus`). No direct `pg.SetTerminalStatusGuarded`/`pg.SetStatus` caller exists outside
  the manager (`grep` shows only `server/manager.go:1535,1577`).
- Tests: `server/typed_cleanup_hook_test.go:64` `TestTypedPostCleanupRunsOnTermination`
  (one cleanup bash call, `llm_calls=0`, cleanup activity row), `:98` `TestTypedPostCleanupIdempotent`,
  `:115` `TestTypedPostCleanupSkippedWithoutFoothold`. Independently: `go test ./server -run
  'TestTypedPostCleanup...'` -> `ok forge/server 15.230s`.
- Non-blocking observations: (a) the three tests exercise `"done"`; the hook is status-agnostic, so
  cancel/fail/timeout go through the same path but are not directly asserted; (b) on the planner
  objective-met path `runCleanupForTask` (`server/engine.go:989`) runs first and the typed hook then
  runs its own `cleanup-recipes` pass -- two different cleanup skills, each idempotent on its own key.

**Row 45 (discovery metrics on real paths) -- FIXED.**
- `server/feed.go:177,217,258,299` record dropped/promoted metrics from `processFeedOnce` (hashed
  target, real task id); `server/feed_sources.go:97` records per-source counters after each runner;
  `server/campaign_telemetry.go:59,82` adds `discovery_conversion` to the telemetry payload.
- Tests `server/discovery_metrics_test.go:84` `TestDiscoveryMetricsRecordedFromRealFeedAdmission`
  (real feed tick -> metric row, hashed key, asserts the raw target is absent) and `:119`
  `TestTelemetryIncludesDiscoveryConversion` pass in the focused run.

**Row 46 (unusable recipes / missing binaries) -- FIXED.**
- `agent/recipes/recipes.go:152` `Recipe.MissingVars`; `server/typed_exploit.go:154` skips a recipe
  with unresolved vars and continues; `agent/recipes/run.go:240-281` converts a masked
  `command not found`/`exit 127` success into a `binary_missing: <name>` error;
  `server/typed_vuln.go:100` and `server/typed_enumerate.go:102,153,209` surface it as
  `status=skipped/error` with `binary_missing`, never `ok`.
- All five named tests exist (`agent/recipes/run_test.go:120`, `server/typed_exploit_test.go:178,250`,
  `server/typed_vuln_test.go:186`, `server/typed_enumerate_test.go:273`) and pass.
  `TestTypedExploitServiceOnlyDoesNotBlock` now seeds a vuln-candidate fact (`4343d9a3`), matching
  `gateExploit` instead of bypassing it.

**Row 47 (refreshed live + suite evidence) -- FIXED in substance; one plan-text drift.**
- `31-live-7phase.json`: all 7 phase entries carry numeric `llm_calls: 0`; all 7 tool-step rows and
  the terminal decision also carry `0`. Missing scanners are honest:
  `{"status":"error","is_error":true,"binary_missing":"ffuf"|"nuclei"}` with
  `first_line: "bash: line 1: ... command not found"`. `shortfalls[0]` records
  `observed: 4, target: 5` with the one-port URL explanation. `environment` states
  `LOCAL-ONLY: NordVPN tunnel DISCONNECTED`.
- `31-live.txt` repeats the same facts (including "Target >=5: NOT reached") and a cleanup receipt;
  no external-traffic claim.
- Drift: row 47's `Commit:` field names `test: refresh live 7-phase and full-suite evidence`, but no
  such commit exists (`git log --all --grep` empty). `31-live.txt` discloses "Commit: skipped (no
  tracked file changes)" because `.omo/` is gitignored (`.gitignore:127`). The evidence is truthful;
  the plan's commit field is aspirational. Non-blocking.

**Row 48 (plan text) -- FIXED.**
- `IS-2` now maps todos 9 and 12 (`forge-autonomous-hunt.md:463`); `IS-4` maps 44 (`:465`); `IS-5`
  maps 47/48 (`:466`); rows 44-48 exist (`:411-445`).
- Todo 1 QA (`:70`) now reads "`git branch -a` lists `main` + `origin/main` plus only the explicitly
  out-of-scope stale remote branches", consistent with the plan's scope note.
- Residual doc drift: `IS-1` still does not list todos 8/9 (row 48's acceptance did not require it),
  and `34-selfcheck.txt` still reports "43" numeric rows while the plan now has 48 -- a stale count,
  not a behavioural claim.

**Row 46 / `33-fullsuite.txt` evidence -- FIXED.**
- `33-fullsuite.txt:777-780` has a dated heading (`## Canonical clean-env run -- 2026-11-01T16:35:31Z
  (todo 47 refresh)`), the command `go test -p 1 ./...`, the clean-env description, and
  `exit_code: 0`, followed by the `ok` package lines through `:827`.
- Independent reproduction: `env -u FORGE_PG_DSN -u FORGE_CONFIG ... go test -p 1 ./...` ->
  `EXIT=0`, 30 `ok` lines, zero `FAIL` (`/tmp/f4rea-fullsuite.txt`).

### 2. Success-criteria table -- updated rows

| IS | Delivered by (plan) | Proving evidence re-checked (file:line) | Re-score |
|---|---|---|---|
| IS-1 all 7 phases real, `llm_calls=0` | 2,3,4,5,6,7,10,11 + 46 + 35-38 | `server/typed_goal.go:120-150` dispatches all seven phases; `31-live-7phase.json` phases[0..6] `status=done`, `llm_calls=0`; tool steps 7 with `llm_calls=0`; `3-vuln.txt`/`4-exploit.txt`/`5-post.txt`/`7-report.txt`; `31-live.txt` discloses the 4-vs-5 vuln/exploit step shortfall | **PASS** |
| IS-2 hunt forever | 9,12,13,14,15,16,18,19,20,21,23,24,25,45 | `server/feed.go:83` ticker; `server/feed_sources.go:60-88` six runners (nvd/kev/epss/rss/urlscan/nuclei-templates); `server/server.go:479-483` four loops; `13-lease.txt`, `16-rediscovery.txt`, `18-feeds.txt`, `19-sources.txt`, `20-cloud.txt`, `21-mega.txt`, `23-scheduler.txt`; todo 9/12 now in the map | **PASS** |
| IS-3 main single source | 1 | HEAD `4343d9a3` on `main`, `git status --short` empty, `git show-ref \| grep -ci english` = 0, `1-merge.txt`; `origin/main` is 50 commits behind local (delivery risk, unchanged) | **PASS** |
| IS-4 safety + egress + terminal cleanup | 5,10,17,22,27,28,44 | `server/phase_evidence.go:13-23`, `server/typed_phase_gate.go:16-104`, `server/recipe_invoker.go:77`; `27-egress.txt:9-32` five egress tests PASS; `32-live-nollm.txt:24-36` warn/enforce + remediation fix; new cleanup chain `server/manager.go:1498-1601` + `server/typed_post.go:103-157` | **PASS** |
| IS-5 machine-checked proof | 33,34,47,48 + F1-F4 | `33-fullsuite.txt:777-827` dated clean-env `exit_code: 0`; independent rerun exit 0; `34-selfcheck.txt` structural PASS (row count now stale); rows 47/48 verified above; F1/F2/F3 post-fix sections resolve their blockers | **PASS** (cross-wave bookkeeping noted below) |

### 3. Known gaps and residual notes

1. **Local-only live run (environment).** `31-live-7phase.json` and `31-live.txt` are explicit:
   NordVPN disconnected, target list empty, loopback fixture only. These are pre-checks, not the
   plan's external authorized-target proof. Nothing claims otherwise. This is the disclosed
   environment gap; it is not fabricated and does not indicate a code defect.
2. **Cross-wave verdict lines (bookkeeping, not fidelity).** `F1-compliance.md`, `F2-quality.txt`
   and `F3-manual.txt` each still contain their pre-fix top-level `VERDICT: REJECT`, even though
   their appended post-fix sections mark every blocker resolved; `F3`'s remaining item is the
   disclosed VPN/target environment gap (B2). For IS-5's literal "F1-F4 all approve" the
   orchestrator must have those three files emit updated verdict lines (accepting F3's env gap) --
   no product or evidence change is needed.
3. `origin/main` remains 50 commits behind `main` (was 46); delivery risk only, not an IS-3
   violation (todo 1 required the post-merge push, not per-todo pushes).
4. `34-selfcheck.txt`'s "43 numeric rows" predates rows 44-48 (now 48). Structural verdict unaffected.

### 4. Verdict

All five prior blocking items are closed in code/evidence: cleanup is wired to every terminal path
with an idempotent, bounded, `llm_calls=0` activity row and passing tests; discovery metrics are
recorded on real feed/source paths; exploit recipes skip unusable vars and missing binaries are never
`ok`; the live JSON now carries numeric per-phase `llm_calls=0`, honest missing-binary statuses, and
an explicit 4-vs-5 shortfall; `33-fullsuite.txt` contains the dated canonical clean-env `exit_code: 0`
output (independently reproduced); and rows 44-48 exist with truthful named tests/commits (except
row 47's unused commit field, disclosed in the evidence). The only substantive gap left is the
disclosed local-only live run forced by the environment (VPN down, empty authorized-target list).

VERDICT: APPROVE

Known gap carried forward (not a blocker): no external authorized-target live run (VPN disconnected,
target list empty) -- disclosed in `31-live-7phase.json`/`31-live.txt`, not claimed as F3. Non-blocking
bookkeeping: F1/F2/F3 must rewrite their top-level verdict lines to reflect their resolved post-fix
sections, and row 47's commit field does not correspond to a real commit (`.omo/` is gitignored).
