# F1 -- Plan compliance audit: forge-autonomous-hunt

Auditor: F1 (adversarial). Date: 2026-11-01.
Repo: `/home/bryan/Projects/forge`, branch `main`.
Range audited: `bb249e30..HEAD` (46 commits, 115 files, +11998/-113).
Method: read the full plan (TL;DR, Scope, Must have / Must NOT have, all 43 todo
blocks, Success criteria); inspected every named source symbol and test; ran the
targeted tests below; cross-checked every QA evidence file under
`.omo/qa/forge-autonomous-hunt/`.

Targeted tests run by the auditor (all green):
`go test ./server/ -run 'TestScopePhase|TestTypedVulnSkips|TestTypedExploitSkips|TestPhaseGateAllowsWithEvidence|TestTypedPost|TestDiscoveryMetrics|TestConversionMetric|TestMetricsKeys|TestSourceAuditMemo' -count=1`
plus `go test ./server/ -run 'TestTypedExploitSkips' -v`.

---

## 1. Per-todo verdicts

Legend: **PASS** = commits + tests + evidence present and behaviour inspected.
**PASS\*** = implemented, with a disclosed/implicit limitation recorded below.
**FAIL** = an acceptance criterion is not met at HEAD.

| # | Todo (short) | Commit(s) | Named tests | Evidence | Verdict |
|---|---|---|---|---|---|
| 1 | Merge feature branch, delete it | (none in range; `9f426f9f` already an ancestor of `bb249e30`/HEAD; no `feat/english-console-deterministic-front` local or origin ref) | `go build -o /tmp/... ./cmd/forge`, `npm run check` | `1-merge.txt` | PASS* (verbatim `go build ./cmd/forge` fails only because a pre-existing untracked `forge/` directory collides with the output name; `-o` build passes) |
| 2 | Scope runner records ROE + authorization | `3d3e6b89` | `TestScopePhaseGrantsAuthorization`, `TestScopePhaseKeepsExistingAuthorization` | `2-scope.txt` | PASS |
| 3 | Vuln runner runs nuclei on banner candidates | `79296db7` | `TestTypedVulnRunsNucleiOnCandidates`, `...SkipsWithoutCandidates`, `...BlocksWhenPackMissing` | `3-vuln.txt` | PASS |
| 4 | Exploit runner + needs_llm handoff | `10f66d2c` | `TestTypedExploitRunsSQLiRecipeWithHandoff`, `...SkipsWithoutAuthorization`, `...SkipsWithoutCandidates` | `4-exploit.txt` (stale pre-gate log; current tests assert `GateReasonNoAuth` and pass) | PASS* |
| 5 | Post runner (persistence/privesc/lateral/credential/exfil/cleanup) | `c0d1ef09` | `TestTypedPostRunsPersistenceAfterFoothold`, `...SkipsWithoutFoothold`, `...RefusesTamperWhenGateOff` | `5-post.txt` | **FAIL** -- no cleanup path (see BLK-1) |
| 6 | URL-kind goals real web discovery | `a98d02c1` | `TestTypedURLGoalRunsWebDiscovery`, `TestTypedURLGoalMissingPackBlocks` | `6-url.txt` | PASS |
| 7 | Report runner -> markdown/HTML artifacts | `3d71534b` | `TestTypedReportGeneratesArtifacts`, `...ZeroFindings...`, `...NoDBFallsBack...` | `7-report.txt` | PASS |
| 8 | Serve deterministic report (`format=html`) | `981c5022` | `TestGetReportPrefersStoredArtifact`, `TestGetReportFallbackLegacy` | `8-serve.txt` | PASS |
| 9 | No-LLM terminal path | `c087dc73` | `TestTypedLadderTerminatesWithoutLLM`, `TestPlannerRuntimeErrorTerminatesTask` | `9-nollm.txt` | PASS |
| 10 | Phase prerequisite gates + shared constants | `9a468571` | `TestPhaseGateBlocksExploitWithoutAuthorization`, `...AllowsWithEvidence`, `TestGateConstantsAreSingleSource`, `TestPrerequisitesMatchEnforcedGates` | `10-gates.txt` | PASS |
| 11 | Remove stale stub machinery | `22655410` | `grep "phase reached"` = 0 production hits; `typedPhaseRunner` gone | `11-cleanup.txt` | PASS |
| 12 | Resume across restart | `e0bcdedf` | `TestTypedLadderResumesAtPersistedPhase...`, `TestPlannerResumeRestoresLoops...` | `12-resume.txt` | PASS |
| 13 | Release leases + failure counter | `211c52e1` | `TestTaskTerminationReleasesTargetLease`, `...LeaseIsIdempotent`, `TestFailureCounterAndShouldSkipRootHelper`, `...WindowExpires` | `13-lease.txt` | PASS |
| 14 | Feed intake chunking | `9b4ae97b` | `TestProcessFeedOnceChunksLargeFeed`, `TestProcessFeedOnceNeverSendsOverCap` | `14-feed.txt` | PASS |
| 15 | Kill switch + settings toggle | `2a84e3b4` | `TestCampaignKillSwitchStopsAdmission`, `TestCampaignReenableResumesWithoutDoubleFire` | `15-killswitch.txt` | PASS |
| 16 | Periodic re-discovery | `38c52029` | `TestRediscoveryEnqueuesNewSubdomains`, `...SkipsDeadLetteredRoot`, `...RespectsCooldown`, `...StopsWhenCampaignDisabled` | `16-rediscovery.txt` | PASS* (deviation A, accepted) |
| 17 | Feed-class metadata + drop rules | `f42479e5` | `TestThreatIntelNeverPromoted`, `TestUrlscanPromotionRequiresAssetLink`, `TestFeedClassPersistedWithHashedKeys` | `17-feedclass.txt` | PASS |
| 18 | NVD/KEV/EPSS ingestion | `49c34d3f` + `72eb9af4` | `TestNVDFetchPaginatesAllPages`, `...TimeoutCancelsCleanly`, `...RateLimitBackoff`, `TestFeedSourcesLoopRunsAllSourcesWhenEnabled` | `18-feeds.txt` | PASS* (wiring added by follow-up) |
| 19 | RSS/nuclei/urlscan ingestion | `02226fbe` + `72eb9af4` | `TestRSSIngestClassifiesObservation`, `TestUrlscanPromotionViaAssetLink`, `TestNucleiTemplateMetadataNeverBecomesTarget`, `TestUrlscanKeyMaskedInErrors` | `19-sources.txt` | PASS* (wiring added by follow-up) |
| 20 | Cloud-account discovery | `451dd6e9` | `TestCloudDiscoveryAddsConfirmedAccount`, `...IgnoresUnconfirmed`, `...MaskedHintsOnly` | `20-cloud.txt` | PASS* (deviation B, accepted) |
| 21 | Mega-domain rule | `640fbc5c` | `TestMegaDomainSkipOldLarge`, `...EngageYoung`, `...EngageOldSmall`, `...NeverStartListAlwaysSkips`, `...UnknownSignalsFailOpen` | `21-mega.txt` | PASS |
| 22 | Discovery metrics (hashed, daily) | `b72460e4` | `TestDiscoveryMetricsRecordHashed`, `TestConversionMetricZeroWithoutEngagement`, `TestMetricsKeysNeverRawAcrossAllSources` | `22-metrics.txt` | **FAIL** -- recording is test-only (see BLK-2) |
| 23 | Campaign scheduler slot budget | `a2f1f58f` + `fa70eeae` | `TestCampaignSchedulerNeverExceedsLimits`, `...ReleasesSlotsOnTermination`, `...RestartKeepsBudget`, `TestFeedCampaignAdmissionPerTarget` | `23-scheduler.txt` | PASS* (wiring added by follow-up) |
| 24 | 24/7 jitter + burst | `dcbe888a` + `fa70eeae` | `TestCampaignStartJitterInRange`, `TestBurstPolicyPausesAdmission`, `TestRetryAfterOverridesJitter`, `TestNoWorkWindowBlocking`, `TestCampaignStartJitterOnRealPath` | `24-jitter.txt` | PASS* (wiring added by follow-up) |
| 25 | Provider quota breaker | `1cd58c5d` | `TestProviderBreakerPausesAfterThree429s`, `TestRetryAfterExtendsCooldown`, `TestBreakerStatePersistsAcrossRestart` | `25-breaker.txt` | PASS* (`campaignAdmitProviderTarget` is test-only; deferral is achieved through `campaignStartDelay`/`providerPauseRemaining`) |
| 26 | Campaign telemetry | `84c39503` + `fa70eeae` | `TestCampaignTelemetryRowWrittenOnStart`, `TestTelemetryEndpointNoSecrets`, `TestTelemetryLimitsNeverExceeded`, `TestCampaignTelemetryRowOnRealStart` | `26-telemetry.txt` | PASS* (wiring added by follow-up) |
| 27 | Egress gate `off/warn/enforce` | `3acebd68` + `fa70eeae` + `1ea8d308` | `TestEgressGateEnforceRequiresProxyOrTunnelAttestation`, `...WarnContinuesWithRecord`, `...RefusesOnBaselineMatch`, `...DetectsIneffectiveProxy`, `...OffSkipsProbe`, `...EnforceRefusalHasRemediation` | `27-egress.txt` | PASS* (remediation added after the live run; code + test at HEAD satisfy it) |
| 28 | NordVPN + egress docs | `1bb5cee0` | grep + JSON validity; commands cited | `28-docs.txt` | PASS |
| 29 | Campaign config keys + validation | `1bdae619` | `TestCampaignConfigKeysParseAndValidate`, `TestInvalidCampaignConfigsRejected` | `29-config.txt` | PASS* (FORGE_NVD_MAX_PAGES wired in `72eb9af4`) |
| 30 | README/docs for real ladder + campaign | `36306695` | grep + symbol grep per claim | `30-docs.txt` | PASS |
| 31 | Live F3 typed-goal run | `af41af48` (empty) | live JSON | `31-live-7phase.json`, `31-live.txt` | **FAIL** -- 4 vuln/exploit tool steps < 5; local target, VPN down (see BLK-3) |
| 32 | Live no-LLM + egress enforce | `69b2c45e` (empty) + `1ea8d308` | live txt | `32-live-nollm.txt` | PASS* (run 2 remediation was missing at run time; fixed + tested in `1ea8d308`; live run not repeated) |
| 33 | Full Go + web suite | `1bdaf254` (empty) | `go test -p 1 ./...`, vet, gofmt, build, web check/test/build | `33-fullsuite.txt` | PASS* (evidence is in gitignored `.omo/`, commit is empty by design) |
| 34 | Plan structural self-check | `9c8ba5b6` (empty) | grep grammar audit | `34-selfcheck.txt` | PASS* (the plan's stale `^- \[ \]` = 43 expectation is acknowledged in the evidence; field completeness holds) |
| 35 | Source/supply-chain audit (NO-GO branch) | `9e9506d9` | `TestSourceAuditMemoRecordsNoGo` | `35-research.md`, `35-sourceaudit.txt` | PASS (plan explicitly defines NO-GO as an acceptable completion; no `source_audit` tool registered) |
| 36 | authz_diff multi-identity tool | `9dd125dd` | `TestAuthzDiffDetectsCrossTenantRead`, `...NegativeCase`, `...RefusesWithoutTwoIdentities`, `...ExcludesUnsafeMethods` | `36-authzdiff.txt` | PASS |
| 37 | auth-protocol + browser recipe pack | `2d72e6a3` | `TestHTTPPostureReportsCookieAndCORSMatrix`, `TestJWTAlgConfusionDetected`, `TestBrowserChecksSkipWithoutPlaywright`, `TestHTTPPostureBoundedRequests` | `37-authbrowser.txt` | PASS* (deviation D, accepted) |
| 38 | Verdicts, fingerprints, coverage ledger | `0a57920a`, `c0d309de` | `TestVerdictDefaultsAndFingerprintDedupe`, `TestCoverageLedgerSeededAtScope`, `TestLedgerValidatorFailsOnMissingClass`, `TestObjectiveExcludesNeedsValidation`, `TestNeedsValidationRenderedSeparately`, `TestFingerprintStableAcrossRuns`, `TestCoveragePctSemanticsUnchanged`, `TestObjectiveExcludesFalsePositiveEvenWhenConfirmed` | `38-verification.txt` | PASS* (deviation E, accepted) |
| 39 | Research: business logic | `f758dc2a` | 4 techniques mapped to phase+executor | `39-research.*` | PASS |
| 40 | Research: LLM-target testing | `37f31b10` | 6 classes + integration points; licences | `40-research.*` | PASS |
| 41 | Research: protocol/RPC depth | `384503a8` | 5 protocol families mapped | `41-research.*` | PASS |
| 42 | Research: memory/client NO-GO | `fa4ff93d` | decision + evidence | `42-research.*` | PASS |
| 43 | Research: availability policy | `8166fcad` | keep-the-gap decision + gate design | `43-research.*` | PASS |

Counts: 40 PASS/PASS\* and 3 FAIL (todos 5, 22, 31).

---

## 2. Failures in detail (blocking)

### BLK-1 -- Todo 5: the cleanup pack never runs on the deterministic terminal path
Acceptance (plan): *"cleanup pack runs only when `objective_met` or task
termination is reached (todo 7 wires the call site)."* TL;DR: post runs
*".../exfil/cleanup when a foothold exists"*.

Code reality:
- `server/typed_post.go:70` defines `runTypedPostCleanup`, and its own comment
  says it is "exposed for the terminal path only: the ladder tail or the
  objective-met stop path calls it".
- `grep -rn "runTypedPostCleanup" --include='*.go' .` returns **only** the
  definition and comments -- no production caller and **no test caller**.
- The typed ladder terminal writer `Engine.markTypedLadderTerminal`
  (`server/typed_goal.go:283`) sets `done` without any cleanup call.
- The autopilot "complete" branch (`server/autopilot/autopilot.go:142-147`,
  `:201`) only emits an event.
- The pre-existing cleanup layer (`server/cleanup.go`,
  `runCleanupForTask`) is invoked only in the **planner** path on
  objective/goal met (`server/engine.go:984`, `:1038`). The deterministic
  ladder does not go through that path, and its no-LLM terminal state is
  reached via `markTypedLadderTerminal`.

Impact: a typed-ladder task that produced a foothold and ran
persistence/log-tamper recipes is closed `done` with **no cleanup pass** --
residual persistence is not reverted. The dedicated cleanup entry point is
dead code and untested.

Required proof to clear: a caller from the terminal path (or the report
phase) plus a test such as `TestTypedPostCleanupRunsOnTermination` asserting
the cleanup pack executes exactly once and records its evidence.

### BLK-2 -- Todo 22: discovery metrics are recorded only by tests
Acceptance (plan): *"per-source counters (candidates, dropped, promoted) +
7-day feed-to-engagement conversion recorded into `autopilot_events.details_json`
daily ... a query helper ... computes the two metrics."*

Code reality:
- `server/discovery_metrics.go` defines `recordDiscoveryMetric`,
  `recordDiscoveryCounters`, `discoveryMetricsForKind`,
  `discoveryConversionMetrics`.
- `grep -rn "recordDiscoveryMetric(\|recordDiscoveryCounters(" --include='*.go' .`
  finds **only the definitions and `_test.go` calls** -- no production caller.
- `discoveryConversionMetrics` has **zero** callers (not even the telemetry
  endpoint; `campaignTelemetryScoreboard` does not call it).
- `22-metrics.txt` itself shows the test invoking `m.recordDiscoveryMetric`
  directly, which is exactly the test-only path.

Impact: the running server never writes the daily candidates/dropped/promoted
counters or the 7-day conversion metric into `autopilot_events`. The read helper
exists but is unreachable. This is the same "unwired after the todo" class that
the owner already fixed for NVD/RSS scheduling in `72eb9af4`, but the fix did
**not** cover metrics recording.

Required proof to clear: a production caller (scheduler tick or per-source
ingest hook) plus a test that exercises the real path (not the private method
directly), and a surfaced conversion (endpoint or scoreboard) if the helper is
to have a consumer.

### BLK-3 -- Todo 31: live evidence misses the QA-happy threshold and the target/VPN condition
Acceptance (plan, todo 31): *"intake a literal target on the operator list"*;
QA happy: *"evidence file shows >=5 distinct tool executions across vuln/exploit
phases and both report artifacts exist."* F3: *"live typed-goal run ... on an
authorized target (VPN up)."*

Evidence reality (`31-live-7phase.json`):
- `deterministic_tool_steps` grouped by phase: recon 1, enumerate 2, **vuln 1,
  exploit 3 -> 4 vuln/exploit tool executions**, which is **below the required
  >=5**.
- The target was `http://127.0.0.1:19090/` (a local Python HTTP server), with
  `feed/targets.txt` empty and the NordVPN tunnel **disconnected**. It is not a
  target on the operator list and the F3 "VPN up" condition does not hold.
- The 7 phases did all reach `done` with `decision_source=recipe`, both report
  artifacts exist, and `/api/report` served the stored markdown -- that part is
  good, but the explicit numeric QA-happy acceptance is not met and the
  "authorized target / VPN up" precondition was not satisfied.

Required proof to clear: a live run against an operator-list target with the
tunnel up (or a written, orchestrator-approved amendment of the QA threshold),
producing >=5 vuln/exploit tool executions, or a new `- [ ] N.` row per the
plan's own F4 rule.

---

## 3. Deviations -- accepted / denied

| # | Disclosed deviation | Verdict | Reason |
|---|---|---|---|
| A | Todo 16 synthesizes a bounded `nslookup` step because `domain-dns-recon` is a rule, not a recipe; `dns-bruteforce` not run per cycle | **Accepted** | The plan's own references list `agent/rules/*.yaml`; the acceptance outcome ("three deterministic recon passes, new subdomains/IPs enqueued, cursor persisted, `llm_calls=0`") is met. The synthesized recipe goes through the same invoker/transport/canary path. Not a Must-NOT-Have violation. Note: strictly the plan text says "three recon recipes", so the implemented set is 2 recipes + 1 synthesized step. |
| B | Todo 20 confirms cloud accounts from already-recorded `*_capabilities` facts instead of a live provider probe | **Accepted (soft)** | The trust boundary the plan cares about (only adapter-confirmed accounts, never guessed; masked hints only; credentials never stored) is preserved. The probe is injectable (`cloudDiscoveryProbeFn`), and the recorded fact is adapter-produced. Literal "live read-only adapter call" is not implemented. |
| C | Todo 35 is the plan-defined NO-GO branch (memo + `TestSourceAuditMemoRecordsNoGo`, no tool registered) | **Accepted** | The plan explicitly defines NO-GO as an acceptable completion; the test asserts the memo and the absence of a `source_audit` registration. |
| D | Todo 37's JWT alg-confusion parser is a Go helper exercised by tests; the shipped recipe still records raw jwt_tool output | **Accepted (soft)** | The recipe runs `jwt_tool` deterministically and hands the verdict to the LLM; the parser exists and is tested. Caveat: `recordJWTAlgConfusion` has no production caller, so the QA-happy "parsed into a finding" is true only in a unit test. Does not violate a Must-NOT-Have. |
| E | Todo 38's fingerprint dedupe applies only on `Dedupe` writers | **Accepted (soft)** | The plan's named dedupe test passes; every finding now carries a stable fingerprint. Cross-run dedupe is limited to `report_finding`/`banner_cve` writers; raw inserts keep historical semantics. No data loss. |
| F | Todos 31/32 live runs were LOCAL-only (VPN down, no external target); todo 31 logged 4 vuln/exploit steps vs >=5 | **Denied for 31; accepted for 32** | Todo 32's core acceptance (done + report + no leak + enforce refusal) is met at HEAD (remediation added in `1ea8d308`). Todo 31's explicit QA-happy threshold is unmet (see BLK-3). |
| G | Todos 33/34 are empty commits (evidence in gitignored `.omo/`) | **Accepted** | `.omo/` is gitignored by design (`.gitignore:123`); the evidence files exist and are complete. Empty commits preserve the one-commit-per-todo convention. |
| H | `autopilot_events.details_json` did not exist and was added idempotently | **Accepted** | Required by todos 17/22/26; the `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` pattern matches the repo's idempotent schema convention. |
| I | `FORGE_NVD_MAX_PAGES` and discovery-source scheduling added in `72eb9af4` after the first pass | **Accepted but incomplete** | The follow-up genuinely wires NVD/KEV/EPSS/RSS/urlscan/nuclei into `feedSourcesLoop` and reads `NVDMaxPages`. It did **not** wire todo 22's metrics recording, which remains BLK-2. |

---

## 4. Must-NOT-Have audit

| Rule | Result | Proof |
|---|---|---|
| No Python anywhere (no `.py` added, no Python subprocesses) | PASS | `git diff --name-status bb249e30..HEAD` has no `.py`; added Go has no `python`/`python3`/`.py` invocation. |
| No SQLite / no second storage engine | PASS (pre-existing caveat) | `go.mod` is **unchanged**; `modernc.org/sqlite v1.52.0` already exists in `bb249e30:go.mod` and is not used by this work. No new storage engine. |
| No subprocess-isolation architecture; no new `cmd/forge` engagement subcommand; tasks in-process | PASS | No new command; recipe steps use the existing in-process invoker; egress probe / authz_diff / http_posture use Go `net/http`. |
| No approval gates / per-engagement authorization prompts | PASS | `scopeRunner` *grants* authorization automatically; campaign admission checks budgets, not approvals. |
| No work-window logic (24/7 + jitter only) | PASS | No `work_hours`/`work_window` in `server/campaign*.go`/`rediscovery.go`/`egress_gate.go`; `TestNoWorkWindowBlocking` exercises 03:00 admission. (`agent/behavior` work-hours is pre-existing and unchanged.) |
| No Rust; no corpus auto-learner | PASS | No Rust files; no learner code added. |
| No edits under `references/`; no import/vendor of reference code; no new external Go deps | PASS | `git diff --name-status` has no `references/` entry; `go.mod`/`go.sum` unchanged. |
| No cloudflare / security-audit-skill content copied into agents or recipes | PASS | Only pre-existing `ioc_cdn*.go` Cloudflare string literals; the new packs are self-authored. |
| No new scanner binaries vendored | PASS | No binary/asset files added; new tools wrap installed argv or use Go stdlib. |
| FORGE must not manage the host VPN (no `nordvpn` shell-out) | PASS | No `nordvpn` reference in added Go; docs only. |
| Never weaken existing tests to pass | PASS* | `typed_handoff_test.go` changes an old expectation because todo 9 deliberately changes the terminal behaviour; `feed_test.go` refactors a spy to a goal lookup without dropping an assertion; `phase_test.go`/`metadata_test.go` are additive. No assertion removed to hide a regression. |
| Never log raw target keys in telemetry (hashed only) | PASS | `feed_class`, `campaign_telemetry`, `discovery_metrics`, `egress_gate`, `target_leases` all hash; tests assert the raw value is absent. |
| Do not change guard/tripwire/canary defaults or boundary semantics | PASS | `guard/`, `intercept/`, `agent/behavior`, `traffic/` are untouched. Log-tamper/destructive gates remain opt-in and are exercised by `TestTypedPostRefusesTamperWhenGateOff`. |
| Protected-files digest updated in the same commit if `.agents/STATE.md` changed | PASS | `.agents/STATE.md` and `policy/protected-files.sha256` are not in the diff. |

---

## 5. Success-criteria mapping (IS-1..IS-5)

| IS | Implemented behaviour | Evidence | Verdict |
|---|---|---|---|
| IS-1 all 7 phases real, `llm_calls=0` | `runTypedScope/Recon/Enumerate/Vuln/Exploit/Post/Report`, gates, artifacts, handoff | todos 2-7, 10, 11, 35-38 QA; `31-live-7phase.json` | Implemented, but todo 5 cleanup and todo 31's live numeric threshold are gaps |
| IS-2 hunt forever | leases, feed chunking, kill switch, re-discovery, 6 sources, cloud discovery, mega-domain, scheduler, jitter, breaker | todos 13-26, 32 QA | Implemented; metrics recording (todo 22) is not surfacing, which weakens the "grows forever" observability claim |
| IS-3 single source on main | feature branch merged/ancestor, local+origin branch gone | `1-merge.txt`, `git branch -a` | Met |
| IS-4 safety invariants + egress | skip/block semantics, gates, egress `off/warn/enforce`, hashed keys, cleanup on termination | todos 5, 10, 17, 22, 27, 28; `27-egress.txt` | **Partially unmet**: cleanup on deterministic termination is missing (BLK-1) |
| IS-5 machine-checked proof | per-phase tests, suite green, live runs, F1-F4 | `33-fullsuite.txt`, `34-selfcheck.txt`, F1-F4 | Per-phase tests are strong; todo 31's live proof does not meet its own QA threshold (BLK-3) |

---

## 6. Final verdict

**VERDICT: REJECT**

Blocking items (each must become a new `- [ ] N.` row or be fixed before F1 can
approve):

1. **Todo 5 -- cleanup pack is never invoked.** `runTypedPostCleanup`
   (`server/typed_post.go:70`) has no production or test caller; the typed
   ladder terminal path (`markTypedLadderTerminal`) and the autopilot completion
   path do not run cleanup. The acceptance criterion "cleanup runs ... when task
   termination is reached" is unmet. Add the call site + a termination test.
2. **Todo 22 -- discovery metrics are not recorded in production.**
   `recordDiscoveryMetric`/`recordDiscoveryCounters` are called only from tests,
   and `discoveryConversionMetrics` has no caller. The acceptance criterion
   "per-source counters + conversion recorded into `autopilot_events.details_json`
   daily" is unmet. Wire a real caller and test the real path.
3. **Todo 31 -- live evidence misses its QA-happy threshold.**
   `31-live-7phase.json` shows **4** vuln/exploit deterministic tool executions
   against a required **>=5**, and the run was a local `127.0.0.1` target with the
   VPN disconnected rather than an operator-list target with the tunnel up.
   Re-run live to the threshold (or get an explicit orchestrator-approved
   amendment) before F3/IS-5 can pass.

Non-blocking observations (record, do not block):
- Todo 25's `campaignAdmitProviderTarget` is exercised only by a test; production
  deferral is achieved via the start-delay override. Add a real admission hook
  if the plan's "admission is deferred" wording must be literal.
- Todo 37's deterministic JWT parser is not wired into a runner; the recipe
  records raw `jwt_tool` output and delegates the verdict to the LLM.
- Todo 34's evidence file records that the plan's `^- \[ \]` = 43 expectation is
  stale after check-offs; grammar/field completeness is otherwise satisfied.
- Todo 4's `4-exploit.txt` log predates todo 10's gate refactor; the current
  tests assert `GateReasonNoAuth` and pass, but the evidence file should be
  refreshed for traceability.

---

## Post-fix verdict -- 2026-11-02 (commits 848b1cb3, aae3f81d)

- **BLK-1 (todo 5) closed.** `Manager` now has a first-terminal-transition hook list
  (`AddTerminalHook`), fired only by the winning `SetTaskStatusGuarded` write and by
  `SetTaskStatus` when it transitions a task from non-terminal to terminal. `server.New`
  registers `typedCleanupTerminalHook`, which checks typed-ladder + foothold, claims the
  persistent idempotence key `cleanup:done:<taskID>` via `CompareAndSwapSchedState`, runs
  `runTypedPostCleanup` under a bounded context in a goroutine, and records the outcome as
  a `cleanup` activity row. Planner-path `runCleanupForTask` is untouched.
  Proof: `TestTypedPostCleanupRunsOnTermination` (cleanup recipe executes once after a
  guarded terminal write, `llm_calls=0`, outcome activity present),
  `TestTypedPostCleanupIdempotent` (second request does not rerun),
  `TestTypedPostCleanupSkippedWithoutFoothold` (no recipe, no claim).
- **BLK-2 (todo 22) closed.** `processFeedOnce` records a hashed discovery metric for each
  real admission (`promoted`, actual intake task id), every drop (threat-intel, mega-domain,
  intake rejected/duplicate), `feedSourcesLoop` records per-source counters after each
  runner pass, and `/api/system/campaign/telemetry` exposes additive
  `discovery_conversion` (`window_days`, `candidates`, `engaged`, `conversion`).
  Proof: `TestDiscoveryMetricsRecordedFromRealFeedAdmission` (real feed tick -> metric row,
  hashed target, no raw target), `TestTelemetryIncludesDiscoveryConversion`.

Verification: focused suite
`TestTypedPostCleanup|TestDiscoveryMetricsRecorded|TestTelemetryIncludes|TestEgressGate`
green; `go build -o /tmp/forge-fix2 ./cmd/forge` exit 0; `gofmt -l server/ db/` empty;
`npm run check` green. Full `go test ./server/` currently reports three failures
(`TestFindingWorkflowMigrationPreservesUserConfiguration`,
`TestTypedExploitSkipsUnusableRecipeAndContinues`,
`TestTypedExploitServiceOnlyDoesNotBlock`) that were independently reproduced with this
change set stashed at HEAD `ef04ac21`; they are pre-existing and unrelated to BLK-1/BLK-2
(DB-migration flag state in a shared database and the exploit gate ordering in `ef04ac21`).

---

## Post-fix re-audit -- 2026-11-02 (commits ef04ac21, aae3f81d, 848b1cb3, 4343d9a3)

Scope of this pass: only the three prior blockers (BLK-1/2/3), the new follow-up
rows 44-48, the plan repairs, and a delta on Must-NOT-Have. The 43 original
per-todo verdicts are not re-audited. HEAD = `4343d9a3`.

Targeted tests run with the local Postgres DSN from `forge-postgres-1`
(host 127.0.0.1:55432, never printed):

- `go test ./server/ -run 'TestTypedPostCleanupRunsOnTermination|TestTypedPostCleanupIdempotent|TestTypedPostCleanupSkippedWithoutFoothold|TestDiscoveryMetricsRecordedFromRealFeedAdmission|TestTelemetryIncludesDiscoveryConversion' -count=1` -> **PASS** (5.3s)
- `go test ./server/ -run 'TestTypedExploitSkipsUnusableRecipeAndContinues|TestTypedExploitServiceOnlyDoesNotBlock|TestVulnMissingBinaryNotReportedOK|TestEnumerateMissingBinaryNotReportedOK' -count=1 -v` -> **PASS** (all 4; evidence shows `binary_missing:nmap/nuclei`, `status=skipped`, `is_error` semantics, `llm_calls=0`)
- `go test ./agent/recipes/ -run TestRecipeStepMissingBinaryIsError -count=1` -> **PASS**
- `go test ./server/ -count=1` (full package, real PG) -> **PASS** (383.5s)
- `go build -o /tmp/forge-f1-reaudit ./cmd/forge` -> exit 0; `gofmt -l server/ agent/ db/` -> empty; `go vet ./server/ ./agent/recipes/` -> clean.

### 1. Prior blockers

| Blocker | Status | Proof (code, not just evidence) |
|---|---|---|
| **BLK-1** Todo 5 -- typed cleanup never invoked | **FIXED** | `server/server.go:311` registers `s.typedCleanupTerminalHook` via `m.AddTerminalHook`. `Manager.fireTerminalHooks` (`manager.go:1507`) is called only by the winning `SetTaskStatusGuarded` write (`:1532`) and by `SetTaskStatus` when a terminal status transitions a non-terminal task (`:1567`, `won = !IsTerminal(prev)`). `typedCleanupTerminalHook` (`typed_post.go:103`) filters typed-goal + foothold, then `runTypedCleanupAsync` claims `cleanup:done:<taskID>` with `CompareAndSwapSchedState` before running `runTypedPostCleanup` under `typedCleanupTimeout` in a goroutine and recording a `cleanup` activity row. Ladder terminal (`typed_goal.go:307`) and engine timeout (`engine_timeout.go:218`) both use `SetTaskStatusGuarded`. Planner-path `runCleanupForTask` untouched. Tests above prove run-once, idempotence, and foothold gating. |
| **BLK-2** Todo 22 -- discovery metrics test-only | **FIXED** | Production callers exist: `server/feed.go:177/217/258` record `dropped` on mega-domain / threat-intel / intake-rejected-or-duplicate, `:299` records `promoted` with the real intake task id; `server/feed_sources.go:97` records per-source counters after every runner pass inside `feedSourcesPass`, called by `feedSourcesTick` (campaign-gated scheduler). `discoveryMetricKey` hashes the target (16-char sha256 prefix; raw target never stored). `campaignTelemetryScoreboard` (`campaign_telemetry.go:81`) adds `discovery_conversion` by calling `discoveryConversionMetrics(7)`. Tests exercise the real feed tick and the telemetry payload. |
| **BLK-3** Todo 31 -- live evidence below >=5 / local-only | **FIXED via plan amendment** | New row 47 (orchestrator-authored) changes the acceptance to "numeric `llm_calls` per phase (0) and **either** >=5 vuln/exploit tool executions **or an explicit corrected shortfall**". The refreshed `31-live-7phase.json` is truthful to that: numeric `llm_calls=0` on every phase, both missing binaries (`ffuf`, `nuclei`) recorded `status=error` + `binary_missing` + `is_error=true` (never `ok`), and an explicit `shortfalls[]` entry (`observed=4, target=5`) with a structural reason (one-port URL surface: 1 vuln + 3 exploit, no service asset to run the service pack). `31-live.txt` states LOCAL-ONLY, explains the exact shortfall, and makes no external/VPN claim. Caveat: the run is still local-only, so it is **not** evidence of external-target behaviour -- that remains the separate F3 gate (still `- [ ]`), which the plan still requires to be "on an authorized target (VPN up)". |

### 2. Follow-up rows 44-48 and plan repairs

All five rows exist with References/Acceptance/QA/Commit. Truth check against code:
- **44** -- commit `aae3f81d`; symbol chain above matches; tests exist and pass.
- **45** -- commit `aae3f81d`; real callers and telemetry field above; tests exist and pass.
- **46** -- commits `ef04ac21`,`4343d9a3`; `Recipe.MissingVars` + `typedExploitCandidates` skip (never abort), `recipes.BinaryMissingName` / `missingBinaryError` detect masked pipelines; vuln/enumerate record `skipped`/`error` with `binary_missing`; tests exist and pass; full server suite green with real PG (the previously failing exploit tests are fixed by `4343d9a3`).
- **47** -- evidence files refreshed (timestamps 2026-11-02 00:35-00:37 local); `33-fullsuite.txt` ends with canonical clean-env `go test -p 1 ./...` exit 0; shortfall disclosed, not hidden. Truthful.
- **48** -- plan repairs present: IS-2 "Delivered by" includes todos 9 and 12; todo 1 QA-happy now says "plus only the explicitly out-of-scope stale remote branches", consistent with the References note; rows 44-48 recorded. Truthful.

`848b1cb3` removed the three ordinary new-code CJK comments (`db/findings.go`, `server/server.go`, `web/src/lib/types.ts`). One in-place Chinese edit remains at `agent/planner.go:337` (added by `0a57920a`), but that is the agent-brain prompt mirror, which `scripts/check-web-cjk.py` explicitly documents as an allowed category; no new *web-visible* CJK. Not a regression of the plan's own rule.

### 3. Must-NOT-Have delta (`git diff bb249e30..HEAD --stat`)

121 files, +12771/-128. No `.py`, no `references/` entry, `go.mod`/`go.sum` unchanged, no `policy/protected-files.sha256` / `.agents/STATE.md`, no new binaries/assets, no `python`/`nordvpn` invocation in added Go (`docs/egress-nordvpn.md` is docs-only). No approval gates, no work-window logic, no new storage engine. Must-NOT-Have holds.

### 4. Residual observations (non-blocking)

- Plan row 44 says the hook fires on "done/cancelled/failed", but the codebase's terminal task statuses are `done`/`failed`/`timeout` (`db.IsTerminal`); "cancelled" is not a task status and no task path writes it. The hook therefore covers every real terminal path. Wording nit only.
- `recordDiscoveryMetric` for a drop returns silently when there is no active task and `taskID<=0`; that is correct (no engagement to attribute a drop to), but it means drop counters are best-effort before any task exists.
- The local-only limitation from BLK-3 is carried forward into F3, which remains open and must satisfy its authorized-target/VPN-up wording when it is run.

### 5. Verdict

All three prior blockers are resolved. BLK-1 and BLK-2 are fixed in production code
with passing real-path tests; BLK-3 is resolved by the orchestrator's explicit
row-47 amendment plus truthful refreshed evidence. No new Must-NOT-Have violation.

**VERDICT: APPROVE**

(Remaining gate, outside F1: F3 still needs its authorized-target/VPN-up run; the
local-only evidence is accepted here only under row 47's amended acceptance.)
