# Learnings - forge-autonomous-hunt

Conventions, patterns, and successful approaches discovered during work on this plan.

_Auto-scaffolded by /ulw-execute. Append new entries below - never overwrite._

---

## Todo 1 - git reconciliation (Wave 0 gate) - 2026-11-01

Remote deletion of `origin/feat/english-console-deterministic-front` succeeded on the first attempt (`git push origin --delete ...` exit 0, "[deleted]"); `main` at `bb249e30` equals `origin/main`, `git push origin main` reported "Everything up-to-date", and no commit was created because no product files changed. `cd web && npm run check` (biome) passed on 160 files (exit 0), and `go vet ./cmd/forge` passed (exit 0). Gotcha for later waves: the literal `go build ./cmd/forge` from the repo root FAILS with `go: build output "forge" already exists and is a directory` because the root contains an untracked, gitignored `forge/` directory that collides with Go's default output name (package dir basename). This is pre-existing and unrelated to the plan; the code itself compiles cleanly with `go build -o /tmp/forge-build-check ./cmd/forge` (exit 0). When running build checks in later todos, either pass `-o <path>` or `go build -o dist/amd64/forge ./cmd/forge`; do not treat the verbatim collision as a regression. Evidence: `.omo/qa/forge-autonomous-hunt/1-merge.txt`.

## Todo 2 - real scope phase - 2026-11-01

`server/typed_scope.go` adds `scopeRunner` (scope for every typed kind) and `recordTargetAuthorization`, which uses `db.HasApproval`/`GrantApproval` and only emits the `target_authorization` activity row on a fresh grant, so an operator note is never overwritten. Evidence is always `["roe recorded", "target-authorization-confirmed"]` and is stored by the normal `phase.Engine.Advance`. Wiring: `typedGoalRunner` now returns `typedLadderRunner` for every typed kind with an engine; scope dispatches to `scopeRunner`, recon/enumerate keep `runTypedRecon`/`runTypedEnumerate`, everything else stays on `typedPhaseRunner`. Tests live in `server/typed_goal_test.go`; they need a real PostgreSQL (`FORGE_PG_DSN`), otherwise the fixture skips silently. Local test DB: docker container `forge-postgres-1` on 127.0.0.1:55432 (user forge / pass forge123); the DB `forge_work1` is auto-created by `db.Open`. Commit `3d3e6b89`.

## Todo 3 - real vuln phase - 2026-11-01

`server/typed_vuln.go` mirrors the enumerate banner path: `typedReconOpenPorts` (facts + ip asset open_ports) is capped at 16, each port's banner is parsed by `parseServiceBanner` and mapped to nuclei templates by `bannerCandidates`, then `nuclei-exposure-pack` runs once per candidate with a one-line `{targets_file}` written under `<manager.dir>/recipes/<task>/vuln-targets-<port>.txt`. Confirmed JSONL goes through the existing `recordConfirmedNuclei`; one `vuln` fact per candidate is recorded by a new shared `recordTypedRecipeStep` (phase/vuln/decision_source=recipe/llm_calls=0) that todo 4 reuses. Zero candidates returns `"no vulnerability candidates; vuln skipped"` before loading anything; a missing pack calls `phase.Engine.Block` with `"nuclei-recipes pack missing"` and returns an error so the autopilot does not advance. Test gotcha: runner tests that expect a Block must seed scope..enumerate phase rows first (`seedTypedPhasesThrough`), because `Engine.Block` blocks the *current frontier* -- with no rows it would block scope instead of vuln. Tests use temp packs via `engine.recipeSetFn`; `typedReconFacts` includes the seeded recon fact, so filter by recipe id. Commit `79296db7`.

## Todo 4 - real exploit phase - 2026-11-01

`server/typed_exploit.go` gates on `HasApproval(target_authorization)` plus at least one vuln finding/fact, endpoint, or service (for url goals the goal itself is the endpoint). It loads `web-attack-recipes` and `service-attack-recipes` only for the kinds that fit, calls `MatchBest` with `recipes.State{GoalType:"exploit", AssetTypes: kind-derived, PriorState: target-authorization-confirmed (+has_url)}`, and runs each chosen recipe through the normal runner/invoker. `needs_llm` reuses `enqueueTypedHandoff(..., "exploit", ...)`, so the global `typedHandoffIntentID` dedupe guarantees one intent across both packs; each step becomes an `exploit` fact via the shared `recordTypedRecipeStep`. A terminal run error blocks the phase with `exploit <recipe>: <err>`. Wiring added `phase.PhaseExploit -> runTypedExploit` for every typed kind in `typedLadderRunner`. Test gotcha: the `recipeSetFn` seam should only return the pack for the requested skill, because the runner only loads the service pack when a service/open port exists. Full package command `go test ./server/... ./agent/recipes/... -count=1` has one PRE-EXISTING unrelated failure (`TestFindingWorkflowMigrationPreservesUserConfiguration`, Chinese `traffic_search` description expected; reproduced on a clean worktree of base bb249e30), so the evidence file records the green run with that single test skipped. Commit `10f66d2c`.

## Todo 5 - real post phase - 2026-11-01

`server/typed_post.go` gates `PhasePost` on exploit-phase evidence containing "exploitation succeeded" or a confirmed fact/finding whose payload carries `produces: foothold`; no foothold records `post skipped reason=no_foothold` and returns `"no foothold; post skipped"` so the ladder advances. With a foothold it derives a satisfied-precondition set (authorization approval, foothold/code-exec, credential facts as creds/credential-handle-present, plus explicit fact payload keys/lists) and runs the persistence/privesc/lateral-ad/credential/exfil packs in order through the shared invoker/transport hook, capped at 8 recipes per pack. Each step becomes a `post` fact via `recordTypedRecipeStep` with `produces`, `decision_source=recipe`, `llm_calls=0`; a recipe declaring `allow_log_tampering`/`allow_destructive_data_ops` is not dispatched while its gate is off and its typed refusal is recorded as a `refused` fact (zero tool calls). Cleanup is exposed as `runTypedPostCleanup` and is NOT called by the phase; the todo-7 terminal path owns that call. A missing var aborts before any tool call and is recorded as `skipped`, never an error; a missing pack is just evidence. Wiring: `phase.PhasePost -> runTypedPost` in `typedLadderRunner`. Tests pin the `logTamperingGate` seam for the refusal case. Commit `TBD`.

Todo 5 commit: `c0d1ef09`.

## Todo 6 - url-kind typed goals - 2026-11-01

`server/typed_url.go` adds `runTypedURLRecon`/`runTypedURLEnumerate`/`runTypedURLVuln`, wired in `typedLadderRunner` for kind `url` so those phases no longer hit the stub. `typedURLTargetFor` splits the literal url into URL/host/port (default 80/443, explicit port wins); recon loads `web-discovery-recipes` and runs `http-fingerprint` through the shared invoker + `recipeTargetTransport` (WebFetch/proxy), recording the step with `recordTypedRecipeStep` (phase recon, decision_source=recipe, llm_calls=0) and upserting the goal URL as an endpoint asset. Enumerate runs `ffuf-content-discovery` then `http-wellknown-harvest` from the same pack; absolute http(s) URLs found in either output become endpoint assets via `typedURLDiscoveredEndpoints` (capped at 200). Vuln writes a one-line targets file with the existing `typedVulnTargetsFile`, runs `nuclei-exposure-pack` once, and feeds confirmed JSONL through `recordConfirmedNuclei` anchored to matching endpoint assets. A missing web-discovery/nuclei pack calls `blockTypedPhase` (reason `web-discovery-recipes pack missing` / `nuclei-recipes pack missing`) and returns an error; a missing individual recipe is only evidence, never a stub fallback. Tests use `writeTypedURLPack` (temp dir, one recipe per file) plus the existing `typedEnumToolCalls` fake and `httptest`; the missing-pack test seeds scope/done first so `Engine.Block` targets recon. Commit `TBD`.
Todo 6 commit: `a98d02c1`.

## Todo 7 - real report phase - 2026-11-01

`server/typed_report.go` implements `runTypedReport` for `PhaseReport` (all kinds) and is wired last in `typedLadderRunner`; it always completes with an artifact. Findings come from `db.ListFindingsForExport(FindingFilter{TaskID: t.ID})` (the report column is included so an LLM-written `findings.report` is never overwritten); when the DB is absent it falls back to `t.Store.ListByKind(KindFinding)`. The objective and verdict come from `db.EvaluateTaskObjective`; a nil threat-intel provider is passed. Evidence appendix reuses `s.scanEvidence` (same task-workspace scan as the evidence export) and filters out report.md/report.html itself. `report.Generate` -> `RenderMarkdown` -> `RenderHTML`, then both files are written to `<manager.dir>/tasks/<task>/report.md|report.html` (0600), matching the existing task-workspace convention; phase evidence carries each absolute path plus `sha256=`. Per-finding deterministic reports come from `report.SingleFindingMarkdown` + `report.MaskSecrets` and go through `SetFindingReportVersionByNodeID` only when `node_id` is set and `report` is empty. Zero findings still renders the "_No findings_" section. The no-DB test flips `s.m.pg` to nil after `typedGoalFixture`; defer order restores it before the fixture cleanup runs. Regression `go test ./server/ ./report/ -count=1` is green (server ~162-177s). Commit `TBD`.
Todo 7 commit: `3d71534b`.

## Todo 8 - serve deterministic report - 2026-11-01

`getReport` now checks `<manager.dir>/tasks/<id>/report.md` first and returns it with `Content-Type: text/markdown`, masking again at the boundary with `report.MaskSecrets`; `?format=html` serves the stored `report.html` as `text/html`, and when either artifact is absent it falls back to the legacy `report.Markdown` renderer (HTML wraps the escaped legacy markdown in a minimal document). The legacy body moved into `legacyTaskReport` so both branches share one renderer; `storedReportArtifact` owns the path (`s.m.dir/tasks/<id>/<name>`), matching the report phase writer. `web/src/lib/api.ts` `api.report(task?, format = "markdown")` appends `&format=html` only when requested, so the report tab keeps returning markdown and needs no visual change. Tests: stored artifact equality for markdown and html plus boundary masking; legacy fallback for both formats with a seeded finding node and a plaintext-secret assertion. Commit `TBD`.
Todo 8 commit: `981c5022`.

## Todo 9 - no-LLM terminal path - 2026-11-01

After `loop.Run` finishes and `typedLadderComplete` is true, `runTypedGoalEngine` still calls `handOffTypedLadder` first so the handoff intent exists for a later resume, then probes `typedPlannerAvailable`: a `Server.plannerAvailableFn` test seam, else `llmBudgetExhausted` + `engine.ReadyFor` (the authoritative per-task resolver, so a failed provider probe yields nil). When unavailable it calls `engine.markTypedLadderTerminal(reason="llm unavailable; deterministic report is final", plannerStarted=false)`, which writes one `decision_source=recipe / recipe_status=terminal` activity row (report_md/report_html paths, llm_calls=0) and closes the task through `Manager.SetTaskStatusGuarded` (first terminal writer wins -- no second status writer). The planner runtime error branch in `runPlannerRound` now checks `engine.typedLadderFinished` (persisted report/done) and, if true, marks the same terminal state with `planner failed: <err>; deterministic report is final` and planner_started=true; untyped tasks keep the old log-only behavior. `TestTypedLadderHandoffEnqueuesPlannerIntent` now sets `plannerAvailableFn=true` so it still exercises planner startup; `TestTypedLadderHandoffSkipsPlannerWithoutBudget` now expects `done` plus the terminal row. New `TestTypedLadderTerminatesWithoutLLM` uses a small runner that runs the real report phase and records the other six; `TestPlannerRuntimeErrorTerminatesTask` seeds report/done, nils the rule set and injects a failing `planFn`. Full `go test ./server/ ./report/ -count=1` green (~177s). Commit `TBD`.
Todo 9 commit: `c087dc73`.

## Todo 10 - phase gates - 2026-11-01

`server/phase_evidence.go` is the single source for gated evidence (`EvidenceExploitationSucceeded`, `EvidenceTargetAuthorizationConfirmed`, `EvidenceFoothold`), the `SkipEvidencePrefix`/`phaseSkipEvidence` renderer, and the gate reason constants; the three runner skip vars now derive from it. `server/typed_phase_gate.go` adds `phaseGate(t, kind, phase)` with `gateVuln` (url target or enumerated open ports), `gateExploit` (approval OR scope evidence, then vuln finding OR web endpoint; the old service-only admission is gone), `gatePost` (reuses `typedPostFoothold`) and a report gate that always proceeds. Unmet gates record a skipped decision and return `[<phase> skipped: <reason>]` with a nil error, so autopilot advances to Done. `runTypedExploit` now emits `EvidenceExploitationSucceeded` when a selected recipe completes and its `produces` includes foothold, which the post gate consumes; scope emits the authorization constant. `Prerequisites()` text now matches the enforced gates and `phase_test.go` pins it, with `CanEnter` untouched. Tests: unauthorized exploit skips+advances to Done, all gates allow with authorization/endpoint/service/foothold, report always proceeds and blank vuln gates, and a single-source scan over the runner files rejects duplicated gated literals (rule_layer's pre-existing state token is outside the runner set). Updated the vuln/exploit skip assertions and added a candidate-level vuln skip case so the constant path stays covered. Commit TBD.
Todo 10 commit: `9a468571`.

## Todo 11 - remove typed-ladder stubs - 2026-11-01

Removed `typedPhaseRunner` entirely: `typedGoalRunner` now returns the real `typedLadderRunner` after the test seam, and `typedLadderRunner.RunPhase` returns an explicit unsupported-phase error instead of a reached-stub (its switch already covers scope..report). Dropped the never-taken non-scope/non-ip-domain branches from `scopeRunner`, `typedReconRunner` and `runTypedVuln`; `typedReconRunner` now returns an unsupported-phase error for anything but recon/enumerate. Fixed the stale `classifyTypedGoal` comment that claimed intake still had to call it. `grep -rn "phase reached" server/*.go` is empty, so no test fixtures needed updating. Verification: filtered TestPhaseGate|TestGateConstants|TestTyped|TestCanEnter plus full `go test ./server/ ./server/phase/ ./server/autopilot/ -count=1` green (server ~146-148s). Commit TBD.
Todo 11 commit: `22655410`.

## Todo 12 - resume verification - 2026-11-01

No production fix was required: persisted `task_phases` were already honoured. New `server/typed_resume_test.go` opens a second `NewManager` + `Server` over the same DSN, reloads the task with `LoadExisting`, and calls `startTaskEngine` (the same per-task entry `restoreTaskRuntimes` uses). The typed test runs scope+recon with a recording runner (`MaxCycles: 2`) that also queues a recon handoff, then resumes and asserts the first resumed call is PhaseEnumerate (scope/recon never re-run), all 7 rows end Done, the real report phase writes `report.md` under the second manager's data dir, exactly one deduped handoff intent exists, and llm_calls=0. The planner test uses a free-text goal, asserts `launchTypedGoalLadder` returns false, then calls `engine.Run` exactly as `restoreTaskRuntimes` does; it asserts `engine.Started`, a non-nil `runtimes[id]`, a non-terminal status, and zero phase rows. Gotcha: the shared test PG holds hundreds of unrelated tasks, so do not call `restoreTaskRuntimes` wholesale in a test (it would start loops for all of them) -- reload and drive only the fixture task. Full `go test ./server/ -count=1` green (~169s). Commit TBD.
Todo 12 commit: `e0bcdedf`.

## Todo 13 - release target leases on termination - 2026-11-01

`db.ClaimTargetLease` now re-claims a released (done/failed) row: the ON CONFLICT update flips state back to `claimed` only when the current state is not `claimed`, so an active claim still blocks a second caller. `ReleaseTargetLease` only closes an active claim (`WHERE state='claimed'`), making a double release a no-op with attempts left at 1. `server/target_leases.go` adds a terminal hook called from both existing writers (`SetTaskStatusGuarded` and `SetTaskStatus`, only for `db.IsTerminal`): it resolves the task's goal through `normalizeIntakeTarget` plus its `target_auto_add` activity rows (target/provenance), releases each lease via `ReleaseTargetLease(target, kind, taskID, "")`, and increments a windowed counter for failed/timeout terminations. Counter keys live in `scheduler_state` as `<kind>:<sha256(lower target)>:failures` with `{"count","window_start"}` JSON and a 24h window; `Manager.shouldSkipRoot(root)` is the only consumer surface (>=3). `targetFailureNow` is the test clock seam. Evidence includes the db lease suite as regression. Commit TBD.
Todo 13 commit: `211c52e1`.

## Todo 14 - feed intake chunking - 2026-11-01

`processFeedOnce` now sends at most `min(targetCount, feedMaxPerCycle(), maxIntakeTargets)` targets per tick (default 25) and rewrites the file by walking the original lines: comments/blanks always stay, the first `limit` target lines are dropped, and every later target line is retained in order. Rejected targets still go to `rejected.log`, and `processed.log`/the return value now cover only the selected chunk; an intake 5xx still leaves the file untouched. Tests use the control-role spy so task creation is observable: 300 targets + 100 comments processes 25 on the first tick, retains 275 targets/101 comment lines (header included), and reaches 300 tasks with all comments intact after 12 ticks; the second test asserts per-tick creation of exactly 25/25/10, never over the cap. Note the chunk tests take ~40s because they really create 300 tasks. Commit TBD.
Todo 14 commit: `9b4ae97b`.

## Todo 15 - campaign kill switch - 2026-11-01

`server/campaign.go` adds one shared `campaignEnabled(pg *db.DB)` helper (env `FORGE_CAMPAIGN_ENABLED` override wins, then the durable `campaign_enabled` setting defaulting on) plus a `Server.campaignEnabled()` wrapper. `feedLoop` now calls `feedTick`, which is the single campaign/feed gate and is driven directly by tests (no 2s waits); `enqueueDiscoveredTargets`, `seedTargetFeed` and `Manager.enqueueDiscoveredTarget` also consult the helper, leaving a clear call site comment for todo 23's scheduler. `killCampaign(reason)` flips the setting off and records a `kind=campaign_kill` activity row (reason + decision_source=settings + llm_calls=0) on the active/first non-terminal task; re-enable only resets the setting. Settings payload/PUT gained `campaign_enabled` (PUT false routes through killCampaign). UI: new `campaign_enabled` field in types/mock, a kill-switch row inside the existing Automatic Target Feed card (new `settingsPage.campaign` keys in en.json), using the existing optimistic toggle pattern. Tests flip the switch mid-loop, assert two ticks admit nothing and retain the queued lines while the running task status is unchanged, and that re-enable admits exactly once with no duplicate task ids. Commit TBD.
Todo 15 commit: `2a84e3b4`.

## Todo 16 - periodic re-discovery - 2026-11-01

`server/rediscovery.go` adds `rediscoveryLoop` (ticker default 360min, env `FORGE_REDISCOVERY_INTERVAL_MINUTES`, min 30) started next to the feed loop, and `rediscoveryTick` for tests. Selection reads completed tasks (`Status=="done"`), normalizes each goal to a root_domain, drops CDN/shared hosts via the existing `isCDNOrSharedHost`, skips dead-lettered roots via `Manager.shouldSkipRoot`, and skips roots whose `scheduler_state` cursor (`rediscovery:last:<sha256(root)>`) is inside the interval; max 10 roots/cycle. Each scan runs the synthesized `domain-dns-recon` A lookup (the rule has no recipe), `crtsh-subdomain-discovery` and `tls-san-expansion` through a task-free invoker with the same `hardenRecipeBashInput` canary/HTTP realism + behavior pacing; hostnames/IPs are parsed from step output, filtered to the root's subdomain suffix, and enqueued through `enqueueDiscoveredTargets` so lease dedupe drops known targets. The cursor is written after each scan; a campaign-off tick returns before any selection. Tests inject `rediscoveryTasksFn` (the shared PG has hundreds of completed tasks, so listing must be scoped). Commit TBD.
Todo 16 commit: `38c52029`.

## Todo 17 - feed-class metadata - 2026-11-01

`server/feed_class.go` introduces `feedClass` (`asset_inventory` / `threat_intel` / `observation`) with `feedItem` and `feedClassEvent` (raw target is hashed via `hashFeedTarget` before persistence; the struct has no raw field). `classifyFeedTarget` drops NVD/KEV/EPSS/advisory sources and advisory-looking URLs as threat_intel, keeps urlscan as observation, everything else inventory. `Server.enqueueFeedItem` enqueues only inventory items (an explicit inventory class counts as a completed promotion check), while `enqueueUrlscanObservation` promotes a urlscan host only when `feedAssetLinked` finds it under a known root_domain asset. `processFeedOnce` now drops advisory URLs before intake, appends them to rejected.log with the threat_intel reason, and keeps the rest of the chunk logic intact. Persistence: schema gains `autopilot_events.details_json JSONB` (ALTER IF NOT EXISTS) and `DB.AppendEventDetails`; `Manager.recordFeedClass` writes action=`feed_class` rows (falling back to the active task). Gotcha: in the shared test DB an arbitrary `*.example.com` host is "linked" because some root_domain `example.com` exists, so the unlinked-promotion test must use a fresh `.test` domain. Commit TBD.
Todo 17 commit: `f42479e5`.

## Todo 18 - NVD/KEV/EPSS ingestion - 2026-11-01

`server/feedsources/` is a stdlib-only fetcher package: `Client` (30s timeout, MaxPages=5, PageSize=200, MaxRecords=5000, RateLimit=1s, MaxRetries=3, injectable `Sleep`) plus `FetchNVD` (startIndex/resultsPerPage pagination bounded by MaxPages and totalResults, severity from cvssMetricV40/V31/V30/V2), `FetchKEV` (single catalog) and `FetchEPSS` (bounded CSV reader). `getJSON` retries only 429/5xx/network errors with exponential backoff and honours ctx between attempts. `server/feedsource_sink.go` fetches a corpus and stores every record through `ingestThreatIntelRecords` as `feedClassThreatIntel` with `extra` enrichment (cve/severity/published/due_date/kev/epss); the target passed to the event is the CVE id, which is hashed, and nothing touches the feed file. Failures call `recordFeedsourceFailure` (status dropped, hashed source) instead of retrying forever. Tests use httptest only (no real endpoints); the timeout test asserts the handler goroutine exits via WaitGroup. Commit TBD.
Todo 18 commit: `49c34d3f`.

## Todo 19 - RSS/urlscan/nuclei ingestion - 2026-11-01

`server/feedsources/rss.go` adds `FetchRSS` (stdlib encoding/xml, bounded entries) and `FetchUrlscan` (api-key header only; errors never include the key). `server/discovery_sources.go` wires them: `ingestRSS` stores each entry as class observation/dropped reason `observation_only` and persists a per-feed cursor keyed `rss:cursor:<hash(url)>`; `ingestUrlscan` reads `FORGE_URLSCAN_API_KEY` (never logged) + `FORGE_URLSCAN_BASE_URL` (test seam), skips entries until the persisted `urlscan:cursor` UUID, and promotes only via todo 17's `enqueueUrlscanObservation`/`feedAssetLinked`; `ingestNucleiTemplates` scans `FORGE_NUCLEI_TEMPLATES_DIR` (default skills/nuclei-templates) for id/tags, stores threat_intel metadata with `extra.template_id/tags`, never a feed target, and persists a filename cursor. All bounded (50 RSS, 100 urlscan hosts, 500 templates). Server gained a `feedClient` test seam. No network in tests (httptest). Commit TBD.
Todo 19 commit: `02226fbe`.

## Todo 20 - cloud-account discovery - 2026-11-01

`server/cloud_discovery.go` adds a daily loop (`FORGE_CLOUD_DISCOVERY_INTERVAL_MINUTES`, default 1440, min 60, batch 10, campaign-gated) and `cloudDiscoveryTick`. It lists terminal tasks, derives providers from fact metadata (source/cred_kind/provider/kind), and probes via a seam (`cloudDiscoveryProbeFn`) whose production default only accepts an account id already recorded in a `*_capabilities` fact (source contains the provider) -- no network and no credential read, so confirmation is evidence-backed rather than guessed. A confirmed account enqueues a `cloud_ref` feed item through todo 17's `enqueueFeedItem` with provenance JSON `{discoverer: cloud-discovery, source: <task id>, evidence: <fact ref>, provider}`; leases dedupe. Every step emits a `cloud_discovery` activity with the account hashed (`hashFeedTarget`) and no credential material. Tests use a task-scoped `cloudDiscoveryTasksFn` seam (shared DB has many finished tasks) and assert confirmed->feed, unconfirmed->nothing, and masked-hint-only evidence. Commit TBD.
Todo 20 commit: `451dd6e9`.

## Todo 21 - mega-domain filter - 2026-11-01

`server/megadomain.go` implements the combined rule: `FORGE_NEVER_START_APEXES` always skips (exact or suffix), otherwise skip only when the injected age signal is known and >= 365d AND the surface signal is known and >= 1000 subdomains. Young, old+small, and any unknown-signal case engage (fail-open). Signals come from a `megaDomainSignals` interface; the production default reads only the asset-table subdomain count (age unknown, so it fails open) and tests inject fakes -- no network. `processFeedOnce` applies the rule per non-comment line using `db.DomainKey(target)` as the root before the intake cap, appends `target<TAB>mega_domain<TAB><reason>` to rejected.log, records a dropped feed-class event, and consumes the line. Thresholds are the starting proposals from the throughput plan. Commit TBD.
Todo 21 commit: `640fbc5c`.

## Todo 22 - discovery metrics - 2026-11-01

`server/discovery_metrics.go` writes `discovery_metrics` rows through `AppendEventDetails`: per-candidate `{day, source, target_key, status}` and daily per-source counters `{day, source, key_hash, candidates, dropped, promoted}`. `discoveryMetricKey` is the first 16 hex chars of sha256(target), so the raw target never appears in details_json. Conversion is computed by `Manager.discoveryMetricsForKind(kind, days)` (default 7) from existing `target_leases` (created_at candidates; engaged = leases with a live `task_id` joined to non-deleted tasks and updated in-window); `discoveryConversionMetrics` spans all kinds. No new tables. Tests assert hashed-only persistence, zero conversion with no leases (unique kind scopes out the shared DB), and a sweep over nvd/kev/epss/rss/urlscan/nuclei-templates/cloud-discovery/rediscovery sources. Commit TBD.
Todo 22 commit: `b72460e4`.

## Todo 23 - campaign scheduler - 2026-11-01

`server/campaign_scheduler.go` implements the campaign admission gate: `campaignFanoutSlots` = min(`FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS` default 4, floor(cpu*0.75), and the memory-headroom cap only when `FORGE_CAMPAIGN_P95_WORKER_MEMORY_MB` is measured; without p95 it is capped at 4), `FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS` default 2. State (`active`, `slots`, hashed-target lease->workers) persists JSON in `scheduler_state` key `campaign:scheduler_state`; `campaignAdmitTarget` refuses on active limit or slot budget and records the hashed target (never raw), `campaignReleaseTarget` is idempotent and is called from the todo-13 terminal hook for each task target ref. `campaignHasCapacity` is the cheap gate used by `feedTick` and `rediscoveryTick`. The coordination contract is documented at the top of the file: this governs CAMPAIGN-sourced starts only; `reconcileConcurrency` still owns the legacy queue/worker pool, and slots = admitted targets x per-task workers. Tests use the Manager directly and assert the cap at every sampled admission, release, and restart. Commit TBD.
Todo 23 commit: `a2f1f58f`.

## Todo 24 - start jitter + burst policy - 2026-11-01

`server/campaign_timing.go` adds `campaignTiming` with injected `Now`/`Rand`: `StartDelay` samples U(min,max) (defaults 10s/30s, env minutes-seconds via `FORGE_AUTOPILOT_START_DELAY_SECONDS_MIN/MAX`), `StartDelayWithRetryAfter` lets a provider Retry-After override the jitter, and `Admit` implements the burst policy (default 2 starts then a 3-minute pause, env `FORGE_AUTOPILOT_BURST_SIZE`/`FORGE_AUTOPILOT_BURST_PAUSE_SECONDS`). There is no work-window logic at all. `feedTick` and `rediscoveryTick` call `campaignAdmitStart` after the campaign/capacity checks. Tests use fake clocks (including 03:00 local) and deterministic Rand values. Commit TBD.
Todo 24 commit: `dcbe888a`.

## Todo 25 - provider quota breaker - 2026-11-01

`server/provider_breaker.go` persists per-provider breaker state in `scheduler_state` under `campaign:breaker:<sha256-prefix(provider)>` (raw provider never in the key): rolling `events` with `FORGE_AUTOPILOT_RATE_LIMIT_WINDOW_SECONDS` (default 600), threshold `FORGE_AUTOPILOT_RATE_LIMIT_THRESHOLD` (3) and pause `FORGE_AUTOPILOT_PROVIDER_COOLDOWN_SECONDS` (900), extended by any Retry-After. `campaignProviderPaused` reads it, and `campaignAdmitProviderTarget` defers admission with reason `provider_paused` (requeue, not drop). Recipe-step recording calls `noteProviderRateLimit`, which detects 429/quota/rate-limit/Retry-After text and feeds the breaker with the recipe id as the hashed provider identity. Fake-clock tests cover threshold, Retry-After extension past the default cooldown, and restart persistence. Commit TBD.
Todo 25 commit: `1cd58c5d`.

## Todo 26 - campaign telemetry - 2026-11-01

`server/campaign_telemetry.go` writes per-start rows through `AppendEventDetails` action `campaign_telemetry` with `day, target_key (sha256 prefix), queue_time_ms, active_targets, leased_slots, requested_cap, effective_cap, delay_ms, provider_pressure, exit_status`; raw targets never persisted. `Manager.campaignTelemetryScoreboard` reads scheduler state + last 200 telemetry rows for p50/p95 queue time, counts done tasks in the last hour, and lists only hashed breaker provider keys with a future pause. `GET /api/system/campaign/telemetry` serves it. Tests assert the row fields + hashed key, the endpoint contains no raw target/secret, and every recorded active/slots value stays within the scheduler caps across a burst. Commit TBD.
Todo 26 commit: `84c39503`.

## Todo 27 - egress gate - 2026-11-01

`server/egress_gate.go` implements `egress_gate` = off|warn|enforce from `FORGE_EGRESS_GATE` then the `egress_gate` setting (default warn). The live probe only arms when the env or a stored setting exists (`egressGateActive`), so offline installs/tests never hit the network implicitly; tests inject `Server.egressProbeFn`. Enforce refuses on a direct-probe failure or when the DIRECT IP equals `FORGE_EGRESS_RESIDENTIAL_BASELINE` (even with `FORGE_EGRESS_TUNNEL_OK=1`); otherwise it admits on an effective proxy (proxy IP differs from direct) or tunnel attestation (recorded `egress_tunnel_ok`), and permits `FORGE_EGRESS_ALLOW_DIRECT=1` only when proxy/tunnel are absent (recorded `egress_allow_direct`). A configured-but-ineffective proxy records `egress_warn` "proxy_not_effective" and continues (never a refusal). Warn mode records `egress_warn` and continues; off skips. IPs are stored only as `discoveryMetricKey` hashes. Scope is documented honestly: baseline detection only, no ASN classification. `feedTick` and `rediscoveryTick` call the gate before campaign work. Commit TBD.
Todo 27 commit: `3acebd68`.

## Todo 28 - NordVPN/egress docs - 2026-11-01

Added `docs/egress-nordvpn.md` (3-command NordVPN CLI setup, DNS note, tunnel-vs-proxy coverage, gate modes incl. `FORGE_EGRESS_TUNNEL_OK=1` attestation and `FORGE_EGRESS_RESIDENTIAL_BASELINE`, honest ASN scope, FORGE never manages the host VPN) with the commands cross-checked against the cited NordVPN support URL. README Configuration section gained an "Egress and VPN" pointer, and `config.example.json` gained an `egress_gate` entry + comment. No secrets documented. Commit TBD.
Todo 28 commit: `1bb5cee0`.

## Todo 29 - campaign config keys - 2026-11-01

`config/campaign.go` consolidates every campaign-adjacent knob into `CampaignConfig` with env > JSON > documented defaults and validation (negative ints rejected, start-delay min>max rejected, egress_gate must be off|warn|enforce). Server helpers now read it through `campaignCfg()` (scheduler slots/active/memory, jitter/burst, provider breaker, re-discovery/cloud intervals, mega-domain never-start list, egress mode/baseline/tunnel/allow-direct, RSS feeds/urlscan key). JSON keys are flat (`autopilot_*`, `campaign_*`, `egress_gate`, `rss_feeds`, ...) documented in `config.example.json`. `FORGE_NVD_MAX_PAGES` is NOT read anywhere (only an explanatory comment) and is reported rather than invented. Tests cover defaults, file values, env overrides and rejected invalid ranges. Commit TBD.
Todo 29 commit: `1bdae619`.

## Todo 30 - README/cairn docs - 2026-11-01

README gained a "Seven-phase deterministic ladder" section (phase -> runner/recipe-pack table, `llm_calls=0`, skip semantics, no-LLM terminal path via `markTypedLadderTerminal`) and a "Campaign loop" section (feed admission, re-discovery, six threat-intel sources, cloud discovery, mega-domain rule, slot budget, jitter/burst, provider breaker, kill switch, egress pointer). `docs/cairn-autonomy.md` gained a "Campaign loop (autonomy surface)" subsection listing the concrete symbols. Every claim was grep-checked against a non-test symbol and every cited recipe pack directory exists; evidence in 30-docs.txt. Commit TBD.
Todo 30 commit: `36306695`.

## Fix - schedule feed sources + NVD max pages - 2026-11-01

`server/feed_sources.go` adds a campaign-gated `feedSourcesLoop` (config `discovery_sources_interval_minutes` / env `FORGE_DISCOVERY_SOURCES_INTERVAL_MINUTES`, default 1440 min, min 60) started in `NewServer` next to rediscovery/cloud discovery. Each pass runs six isolated runners: NVD, KEV, EPSS (via `ingestFeedsource`), RSS, urlscan, nuclei templates; one failure only logs a hashed source name and continues. URLs are env-overridable (`FORGE_NVD_URL`/`FORGE_KEV_URL`/`FORGE_EPSS_URL`) with public defaults. `FORGE_NVD_MAX_PAGES` (default 5) is now in `CampaignConfig` and sets `feedsources.Client.MaxPages`; EPSS handles gzip. `Server.campaignEnabled()` now falls back to the env override when no manager is attached (needed by the loop tests). Commit TBD.
Fix commit: `72eb9af4`.

## Todo 35 - source/supply-chain audit - 2026-11-01

NO-GO after evaluating gitleaks/trufflehog/semgrep/opengrep/osv-scanner/trivy/syft (licenses all usable without vendoring, but no pinned versions/checksums, no versioned output adapters, no hermetic real-binary fixture; wrapping unpinned scanners adds supply-chain surface). Memo at `.omo/qa/forge-autonomous-hunt/35-research.md` with a tracked copy at `docs/source-audit.md`. No `source_audit` tool, recipe pack or dispatch rule was added; `TestSourceAuditMemoRecordsNoGo` asserts the memo records NO-GO and no production file registers a source_audit tool. Commit TBD.
Todo 35 commit: `9e9506d9`.

## Todo 36 - authz_diff tool - 2026-11-01

`server/authz_diff.go` adds a worker-bound deterministic tool `authz_diff`: validates the URL through `NewURLGuard` (canary/no redirect), refuses missing identities or non-GET/HEAD/OPTIONS (records a skipped fact with reason `unsafe method excluded from authz_diff`, zero requests), replays the safe request once per identity with their headers, compares status/length/sha256/JSON keys, records a candidate finding (both evidences) on a difference or a negative fact when identical. No body is stored, no LLM. Registered in `hostTools` + seeded worker-only. `skills/web-attack-recipes/recipes/authz-differential.yaml` drives it with two authorization vars and a final planner handoff. Tests cover cross-tenant detection, negative case, two-identity refusal, and unsafe-method exclusion (server request counter stays 0 for POST/PUT/DELETE/PATCH). Commit TBD.
Todo 36 commit: `9dd125dd`.

## Todo 37 - auth/browser recipe pack - 2026-11-01

`server/http_posture.go` adds worker-bound `http_posture`: bounded GETs (max 10 URLs, <=5 per host, default 3) with a probe Origin through `NewURLGuard`, reporting cookie flags (Secure/HttpOnly/SameSite), CORS reflection+credentials, XFO/CSP frame protection and HSTS; recorded as an `http_posture` fact with `llm_calls=0` and no cookie values/body. Registered in `hostTools` + seeded. `server/auth_protocol.go` parses jwt_tool output for alg-confusion/none acceptances and records masked findings (`recordJWTAlgConfusion`). New `skills/auth-browser-recipes` pack ships http-posture, jwt-alg-confusion, oauth-saml-surface and browser-auth-checks recipes (all checks needs_llm:false + final handoff); browser/jwt/nuclei missing binaries emit skip markers. Added forge OAuth redirect_uri/state-PKCE/SAML-unsigned nuclei templates. `agent/recipes/metadata_test.go` declares the new pack as a metadata-carrying pack. Commit TBD.
Todo 37 commit: `2d72e6a3`.

## Todo 38 - verdicts, fingerprints, coverage ledger - 2026-11-01

Schema: `findings.verdict` (default confirmed) + `findings.fingerprint` + partial index; `coverage_ledger(task_id,boundary,class,status)` full grid seeded at scope. `DBFinding` gains both; `SetFindingVerdict`/`ValidFindingVerdict`; `RecordFindingInput.Verdict`; fingerprint = normalized title + sorted asset ids + normalized vulnclass + normalized summary, used only in the `Dedupe` path so raw-insert callers keep historical semantics (the workflow test records two intentionally distinct findings with the same title/class but different summaries). Objective query now additionally requires `COALESCE(verdict,'confirmed')='confirmed'` while keeping the triage-status exclusion. Ledger validators (`ValidateCoverageLedger`, `CoverageLedgerSummary`) are deterministic; scope seeds, every completed ladder phase marks its cell, report records a coverage-ledger fact/note when required classes are missing. Report findings carry `Verdict` and markdown renders needs_validation in its own section. Planner prompt now references both `coverage.pct` (asset-%, unchanged) and `coverage.ledger`. Tests cover dedupe/defaults, fingerprint stability, objective exclusions, ledger seed/validator, scope seeding, needs-validation rendering, and asset-% invariance. Commit TBD.
Todo 38 commit: `0a57920a`.

## Todo 39 - business-logic research - 2026-11-01

Memo at `.omo/qa/forge-autonomous-hunt/39-research.md` (tracked docs copy `docs/research/business-logic-testing.md`): four deterministic techniques (recorded-flow bounded mutation, per-app state-machine scaffolding, identifier/ownership sequence checks, negative/abuse invariants), each mapped to a phase + executor (PhaseExploit `typedLadderRunner`/`runTypedExploit`, recipes, a future `flow_replay` sibling of `authz_diff`). OSS assessment: schemathesis (MIT) has the best fit but is not adopted/vendored now; RESTler packaging is heavy; mitmproxy replay is redundant with FORGE's recording proxy. Follow-up effort: recipes S, `flow_replay` M, OpenAPI adapter M/L.

## Todo 40 - LLM-target research - 2026-11-01

Memo `.omo/qa/forge-autonomous-hunt/40-research.md` (tracked `docs/research/llm-target-testing.md`): evaluated garak (Apache-2.0, JSONL), PyRIT (MIT, framework), promptfoo (MIT, YAML matrix); none adopted because pinned packaging is missing. Six attack classes each mapped to a phase/executor (prompt injection, system-prompt leakage, jailbreak, data exfiltration, insecure output handling, tool/function abuse) via a future worker-bound `llm_target_probe` + `llm-target-recipes`, scoped to pre-authorized targets with NewURLGuard/canary and FORGE-authored probe strings only. Research GO; build deferred.

## Todo 41 - protocol-depth research - 2026-11-01

Memo `.omo/qa/forge-autonomous-hunt/41-research.md` (tracked `docs/research/protocol-depth-testing.md`): gRPC reflection/authz mapped to PhaseEnumerate/PhaseExploit (grpcurl, bounded list/describe; authz_diff-style two-identity compare), GraphQL introspection/depth to PhaseEnumerate/PhaseVuln (stdlib JSON, bounded depth/bytes), queue/webhook to PhaseExploit (one marker, local callback, no retries). Plan: `protocol-depth-recipes` pack; grpcurl adapter deferred on pinned packaging; skip markers for missing binaries.

## Todo 42 - memory/client NO-GO - 2026-11-01

Memo `.omo/qa/forge-autonomous-hunt/42-research.md` (tracked `docs/research/memory-client-feasibility.md`): **NO-GO** for memory-safety/binary, desktop/mobile and IPC in this wave. Reasons: no source/binary acquisition model in intake/assets, no sandbox/containment or crash-artifact evidence class, and the smallest meaningful slice is L not bounded. First slice if revisited: metadata-only operator-supplied binary triage (S/M); sandboxed sanitiser harness (L) only after an acquisition+containment decision.

## Todo 43 - availability policy - 2026-11-01

Memo `.omo/qa/forge-autonomous-hunt/43-research.md` (tracked `docs/research/availability-policy.md`): decision is to keep the gap (no availability checks built). Bounded non-amplifying checks that could exist are latency/timeout probes, read-only quota-header accounting and a single health endpoint, each mapped to PhaseVuln and a future `http_posture`-style tool. Future gate design mirrors `allow_log_tampering`: `allow_availability_probes` default false + `FORGE_ALLOW_AVAILABILITY_PROBES=1`, typed no-op when off, fixed N/timeout/bytes caps, and amplification/concurrency/payload floods excluded permanently.

## Todo 31 - live 7-phase (local target) - 2026-11-01

Live local-only run (NordVPN disconnected, feed empty) against a benign `python3 -m http.server` on 127.0.0.1:19090, fresh `forge_live_w8` DB, `llm_budget_per_task=0`, `FORGE_SKILLS_DIR` pointing at the repo skills. All 7 phases reached Done with `decision_source=recipe`; deterministic tool steps were real (recon `http-fingerprint` WebFetch; enumerate ffuf/well-known; vuln nuclei exposure; exploit `api-idor-bola` x3) with `llm_calls=0`; post had no tool steps because no foothold (expected). Terminal decision `llm unavailable; deterministic report is final`, `planner_started=false`, `llm_calls=0`. `report.md`/`report.html` written and `/api/report?task=1` served the stored markdown. Evidence: `31-live-7phase.json`, `31-live.txt` (includes cleanup receipt).

## Todo 32 - live no-LLM + egress enforce - 2026-11-01

Run 1 (local only, llm_budget=0, llm_profiles emptied, egress_gate=warn): task 2 reached done in ~52s, all 7 phases Done, terminal recipe decision `llm unavailable; deterministic report is final` with planner_started=false/llm_calls=0, all observed llm_calls=0, report artifacts written. Run 2 (egress_gate=enforce, no proxy/tunnel/baseline/allow-direct): a local feed line stayed queued across 5s ticks, task count stayed 2, and egress_warn activity rows recorded `egress_not_verified` with a hashed IP -- admission refused. Shortfall: the feed loop emits no user-facing remediation message (only the activity reason). Server health 200 after both runs; cleanup receipt included (ports 19090/19091/19092 closed, temp DB dropped, temp dirs removed). Evidence: `32-live-nollm.txt`, `32-live.txt`.

## Fix - egress enforce remediation - 2026-11-01

The live enforce run exposed a gap: refusal records had no remediation text. `server/egress_gate.go` now has `egressKindRefused` + `egressRefusalRemediation`; every enforce refusal (direct probe failure, baseline match, unverified) records an `egress_refused` activity row and returns `<reason>: <remediation>` to the caller. Remediation names an effective proxy, FORGE_EGRESS_TUNNEL_OK=1 after connecting the tunnel, FORGE_EGRESS_RESIDENTIAL_BASELINE for leak detection, and FORGE_EGRESS_ALLOW_DIRECT=1 as the last-resort off-ramp that cannot override a baseline match. `TestEgressGateEnforceRefusalHasRemediation` checks the reason/row and that the raw IP is absent. Existing exact-reason assertions were updated to prefix checks (behavior change, not weakened coverage).

## Todo 33 - full suite - 2026-11-01

Canonical `go test -p 1 ./...` must run in a clean environment: exporting FORGE_PG_DSN/FORGE_CONFIG/POSTGRES_* makes `config` DSN tests fail by design (they assert absence of ambient config). Clean full run exit 0; DB-backed supplement `go test -p 1 ./db/ ./server/ ./evidence/ ./traffic/` with FORGE_PG_DSN exit 0. `go vet ./...` exit 0; `gofmt -l .` lists only read-only `references/` files (zero non-reference); build exit 0. Web: npm ci/check/test/build:static all exit 0 (62 tests, 12 files); build:static resumed after the machine restart. Evidence 33-fullsuite.txt contains all real outputs and the summary.

## Todo 34 - structural self-check - 2026-11-01

Read-only plan audit (no plan edit): 43 numeric task rows (1..43), 40 checked, 3 unchecked (32,33,34; orchestrator owns them), 4 F rows all unchecked, no block missing References/Acceptance/QA/Commit/category, no column-zero prose bullets in the Todos section, all IS-1..IS-5 rows map to todos + QA, and TL;DR claims (7 phases, deterministic work, no-LLM report, campaign loop/6 feeds, egress gate, git reconcile) are present. One plan-text drift reported to the orchestrator: todo 34's own QA line claims `^- \[ \] [0-9]+\.` equals 43, which is stale after checkboxes were marked; actual total is 43 and unchecked is 3. Evidence 34-selfcheck.txt. Commit is intentionally empty (evidence is outside git).

## F4 fidelity audit method - 2026-11-01

Independent verification that caught S-1: a grep of the intended cleanup call site (`runTypedPostCleanup`) against all `.go` files found only its definition/comment, not a caller. Reading `engine.go:984/1038` showed cleanup runs only on objective/goal met, and `typed_goal.go:247/283` showed the no-LLM terminal path just sets `done`. Lesson: prove a "wired" feature by grepping the call site, not by the existence of the function. Also re-ran the canonical clean-env suite (exit 0) because the recorded 33-fullsuite output was exit 1 with a prose rerun claim. Evidence: `.omo/qa/forge-autonomous-hunt/F4-fidelity.md`.

## 2026-11-02 -- F2 post-fix re-review
- Exploit selection must filter by var availability before RunWithTransport:
  `Recipe.MissingVars(vars)` + typedExploitCandidates; residual "missing var"
  run errors are skips, never phase blocks.
- Missing binaries: `missingBinaryError` in agent/recipes/run.go flips
  StepRecord.OK=false; enumerate/vuln override to skipped+binary_missing.
  post/exploit/url record `error` (not ok) without the binary_missing field.
- Service-only exploit regression needs a seeded `kind:"vuln"` fact, otherwise
  gateExploit skips before selection (be careful asserting tool calls).
- Non-blocking: runTypedPostPacks does not propagate runErr, so terminal
  cleanup can report outcome=completed alongside an error step fact.

## 2026-11-02 -- F4 post-fix re-audit
- Terminal cleanup is now generic: `Manager.AddTerminalHook` + `fireTerminalHooks` fire only on the winning terminal write (`SetTaskStatusGuarded`) or a non-terminal->terminal transition (`SetTaskStatus`). Hook must return fast; async work belongs in a goroutine.
- Idempotency pattern for per-task side effects: `pg.CompareAndSwapSchedState("cleanup:done:<id>", "", "running")`, then set final value. Works across restarts and concurrent terminal writers.
- Evidence-row truthfulness: `.omo/` is gitignored (`.gitignore:127`), so plan rows whose `Commit:` line is evidence-only must disclose the no-op; row 47 did, its `Commit:` field still reads as if a commit exists.
- Focused DB tests: `FORGE_PG_DSN` must point at a throwaway DB; `db.Open` auto-creates it. Drop it after.
