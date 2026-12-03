# FORGE Autopilot Throughput Plan (Baked)

> STOP. Historical plan, not a work queue. The Python autopilot loop this file describes is retired. Live admission is the Go campaign scheduler (`server/campaign_scheduler.go`) and `task_concurrency_limit`. Do not start or restart that loop. Unchecked rows below are not active tasks. Rust parity stays parked.

**Status:** SUPERSEDED 2026-12-03. Nothing in the body should be implemented from this file.
**Repo:** `~/Projects/forge` on 3410, branch `main`.
**Loop:** STOPPED. Cycle 6 is HELD. Do NOT start/restart the loop service.
**Rust migration:** PARKED. Do not touch `native/` or `docs/rust-parity-*`.

## Bryan's decisions (baked into this plan)

- **No scope gate.** No need to adhere to scope. The plan's original scope-auth step is DROPPED.
- **ROE `*`.** Everything is in scope. Third-party domains in feeds are FAIR GAME.
- **Mega-domain rule (combined, approved):** skip well-known apex domains as starting points (waste of time/resources); obscure subdomains are fair game. The line is drawn by THREE signals together:
  - **Age / first-seen:** CT first-seen or WHOIS creation date. Old = likely well-known.
  - **Surface size:** estimated subdomain/host count. Large = well-known.
  - **Never-start list:** small curated list of obvious mega apexes (google.com, github.com, etc.) as a fast path.
  - **Combined rule:** skip if OLD + LARGE (genuinely well-known). Engage if OLD + SMALL (obscure old domain). Engage if YOUNG. Age alone is NOT sufficient (many old domains are obscure tiny sites).
- **Priority:** engaging faster through existing targets. Grow the feed SLOWLY while engagement catches up.
- **New sources:** cloud-account discovery FIRST (find cloud accounts as targets, then engagement points at them).
- **Parallelism:** go bigger, test what CPU/memory can handle. Targets run as contained SUBPROCESSES (child `forge kill-chain`), NOT containers. Docker was removed. Resource limits are host-level, not per-target container quotas.
- **Human pacing:** run 24/7. Human-like = jitter + random dynamic delays. NO work windows.
- **Feed:** currently ~9,139 cumulative entries (domain 7,512; url 450; phone 481; ipv4 278; cloud_ref 229; email 188; username 1).

## Current state (verified from code)

- Autopilot is split into 2 paths: **Discovery** (phases 1-4: feed_fetch, connected_services_scan, feed_build, auto_scope) adds targets to the feed; **Engagement** (phases 5-8: import_targets, resume_candidates, monitoring, dashboard) engages targets.
- **Discovery gap:** 6 public feeds (NVD, KEV, EPSS, RSS, nuclei, urlscan) are fetched but NOT ingested by the target-feed builder. Builder uses db / reports / cti / connectors / supabase only.
- **Engagement bottleneck:** Phase 5 engages ONE target at a time (synchronous `for` loop, waits for each child subprocess). `start_limit=20` caps successful runs per pass, NOT concurrency. `max_parallel=2` applies to Phase 6 resume only, NOT Phase 5.
- **Fanout:** per-target adaptive caps exist (baseline table by surface x ROE strictness, ceiling 8, floor 1, default 6). Import path hardcodes `roe_strictness="standard"` (typical domain capped at 4, small-surface at 2). In-run adaptation uses success/error only; rate-limit/backoff wiring is in flight (separate worker).
- **No jitter / human-like pacing** at autopilot level today. No inter-target jitter, no work windows, no burst/pause policy. Fixed 30-min loop cooldown (default).
- **No shared cross-target budget.** No global concurrency governor, no org-wide provider quota, no shared request budget in autopilot.
- **Host sample (one observation, re-measure):** 8 logical CPUs, ~32 GiB total memory, ~14.2 GiB MemAvailable. No container CPU/memory quota (no cgroup quota established).

---

## Phase 1 -- Discovery: slow growth + cloud-account discovery

**Goal:** Grow the feed slowly with high-quality targets. Cloud-account discovery first.
**Acceptance:** Cloud accounts are discovered as targets; feed grows slowly (no flood); per-source metrics recorded; mega-domain rule filters apexes.

- [ ] **1.1 Cloud-account discovery.** Build discovery that finds cloud accounts (AWS / Azure / GCP) as targets and adds them to the feed. Accounts are targets to be discovered, NOT pre-configured inventory to point at. Engagement then points at discovered accounts.
  - [ ] Define what counts as a "found account" (account ID, cloud_ref, evidence of existence).
  - [ ] Add discovered accounts to the feed with provenance (how found, when, evidence).
  - [ ] Tests: a discovered account lands in the feed; duplicates deduped; fake/uncertain accounts not added.
- [ ] **1.2 Mega-domain filter (combined rule).** Implement the approved combined rule in feed build / import:
  - [ ] Never-start list: small curated list of obvious mega apexes (fast path skip).
  - [ ] Age signal: CT first-seen or WHOIS creation date per domain. Old = likely well-known.
  - [ ] Surface signal: estimated subdomain/host count per domain. Large = well-known.
  - [ ] Combined decision: skip if OLD + LARGE; engage if OLD + SMALL; engage if YOUNG.
  - [ ] Tests: mega apex skipped; obscure old subdomain engaged; young domain engaged; never-start list respected.
- [ ] **1.3 Separate asset evidence from threat intel.** CVEs, KEV, EPSS, advisory links, template metadata are ENRICHMENT, not targets. Do NOT promote vendor/article URLs into live targets. Promote urlscan observations only when a separate check connects them to an approved asset.
  - [ ] Add explicit feed class metadata (e.g. `asset_inventory`, `threat_intel`, `observation`).
  - [ ] Tests: advisory/CVE URLs never become live targets; urlscan observations without asset linkage never become live targets.
- [ ] **1.4 Fix NVD pagination.** NVD fetch currently takes one page of 2,000 (`startIndex=0`), missing records beyond that (upstream 3,511 at last snapshot). Use `totalResults` + bounded page requests. Add bounded page-size / page-count setting.
  - [ ] Tests: pagination fetches all pages up to the bound; bound respected.
- [ ] **1.5 Discovery metrics.** Record per-source candidate + drop counts + 7-day feed-to-engagement conversion. Store per-source counts + decisions in `autopilot_cycle_events.details_json` (writer already supports `details_json`). Log HASHED target keys + source IDs, never raw values.
  - [ ] Metric 1: 7-day feed-to-engagement conversion = distinct new target keys with a completed run within 7 days / distinct new target keys in that feed cohort.
  - [ ] Metric 2: verified feed precision = distinct new keys confirmed owned + in scope / distinct new keys reviewed, by source family + target type. Keep a reviewed sample of non-engaged candidates too (else precision is biased toward what happened to be scanned).
  - [ ] Acceptance targets (not current measurements): >=95% verified precision for account-bound cloud inventory; >=80% human-validated precision for in-root CT names; zero direct starts from advisory/article-only data.
  - [ ] Tests: metrics recorded; hashed keys only (no raw values in logs).

## Phase 2 -- Engagement: speed + parallelism + jitter

**Goal:** Engage faster through existing targets. Go bigger on parallelism, measured against real CPU/memory. 24/7 with jitter + random dynamic delays.
**Acceptance:** Multiple targets engage concurrently within a measured global budget; jitter applied; no increase in 429s/timeouts/resource-breaker trips; completed engagements/hour up.

- [ ] **2.1 Measure the host first.** Before raising parallelism, measure: p95 child memory per worker, CPU headroom, sustained MemAvailable. Record `FORGE_AUTOPILOT_P95_WORKER_MEMORY_MB` (must be measured, not guessed). Do NOT raise the global slot budget above 4 until p95 memory is measured.
  - [ ] Checklist: p95 worker memory measured; effective CPU count confirmed; memory reserve chosen (proposed 4 GiB); CPU quota / cgroup limits confirmed or noted as absent.
- [ ] **2.2 Shared scheduler + global worker budget.** Replace the synchronous one-target-at-a-time Phase 5 loop with a scheduler that leases global fanout slots. Start CONSERVATIVE, then go bigger from telemetry (Bryan: go bigger, test limits).
  - [ ] Shared lease table (SQLite, in existing data dir): transactional acquisition, owner token, heartbeat, expiry, release on child exit.
  - [ ] Global budget formula: `W = min(configured_global_slots, floor((MemAvailable - reserve_mb) / measured_p95_mb_per_worker), floor(effective_cpu_count * 0.75))`.
  - [ ] Active-target limit: `min(configured_max_active_targets, W)`. Start at 2 active targets + 4 global slots; raise in small steps from telemetry only.
  - [ ] Same lease broker applies to Phase 6 resume work (so separate autopilot invocations cannot exceed the shared budget).
  - [ ] Per-target cap still applies: `cap_fanout(requested=6, surface, strictness, prior_rate_limits, prior_backoffs)`; lease `min(per_target_cap, W - leased_slots)`; launch only if `active < active_target_limit` and `lease_slots >= 1`.
  - [ ] On 429/backoff: update target + provider counters; lower caps. On child exit: release lease; record completion; schedule next candidate.
  - [ ] Config keys (proposed): `FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS`, `FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS`, `FORGE_AUTOPILOT_MEMORY_RESERVE_MB`, `FORGE_AUTOPILOT_P95_WORKER_MEMORY_MB`, `FORGE_AUTOPILOT_KILL_SWITCH`.
  - [ ] Tests: scheduler never exceeds active-target limit or global slots; leases released on child exit; leases expire (heartbeat); resume shares the budget; kill switch stops admission.
- [ ] **2.3 Fix hardcoded ROE strictness.** Import path hardcodes `roe_strictness="standard"` (`targets_import.py`). Read effective ROE strictness from config. Unknown strictness FAILS CLOSED to strict.
  - [ ] Tests: strict ROE gives strict caps; unknown strictness gives strict caps (fail closed).
- [ ] **2.4 Wire real quota + backoff signals.** (Partially in flight via separate worker -- coordinate, do not duplicate.) Pass 429 + exhausted-quota 403 observations from provider clients into per-target + per-provider budgets. Honour `Retry-After`; pause admission for that provider while its cooldown is active.
  - [ ] Breaker: 3 rate-limit events for a provider in 10 min pauses its starts for 15 min, or longer if `Retry-After` demands it.
  - [ ] Global circuit breaker stops new starts on repeated child failures or resource pressure.
  - [ ] Config keys (proposed): `FORGE_AUTOPILOT_PROVIDER_MAX_INFLIGHT`, `FORGE_AUTOPILOT_RATE_LIMIT_WINDOW_SECONDS=600`, `FORGE_AUTOPILOT_RATE_LIMIT_THRESHOLD=3`, `FORGE_AUTOPILOT_PROVIDER_COOLDOWN_SECONDS=900`.
  - [ ] Tests: 3 rate-limits in 10 min pauses provider starts; `Retry-After` honoured; circuit breaker stops starts on repeated failures.
- [ ] **2.5 Dynamic jitter + random delays (24/7, no work windows).** Bounded, ROE-driven start jitter + workload shaping. NO work windows (Bryan: 24/7). Human-like = jitter + random dynamic delays.
  - [ ] Start desynchronisation (uniform): strict `U(30,60s)`, standard `U(10,30s)`, permissive `U(2,10s)`, raised if ROE or provider minimum interval requires it.
  - [ ] Bursts: strict starts 1 target then pauses 5-10 min; standard starts <=2 then pauses 2-5 min; permissive starts <=4 then pauses 1-3 min -- always subject to active-target + provider caps.
  - [ ] Provider `Retry-After` + ROE minimum delays ALWAYS override the random sample.
  - [ ] Config keys (proposed): `FORGE_AUTOPILOT_START_DELAY_{STRICT,STANDARD,PERMISSIVE}_SECONDS`, `FORGE_AUTOPILOT_BURST_SIZE`, `FORGE_AUTOPILOT_BURST_PAUSE_SECONDS`. NO work-window keys (24/7 by decision).
  - [ ] Tests: start delays fall in the right ranges per strictness; bursts respect pause; `Retry-After` overrides random sample; no starts blocked by work windows (none exist).

## Phase 3 -- Measurement + tuning

**Goal:** Prove throughput improved without more errors, then tune upward from telemetry only.
**Acceptance:** >=1.5x completed engagements/hour vs serial baseline, with NO increase in 429s, timeouts, resource-breaker trips, or out-of-scope starts. Raise slots/active-targets only after measured headroom supports it.

- [ ] **3.1 Scheduler telemetry.** Record per target: queue time, active-target count, leased fanout slots, requested/effective per-target cap, memory/CPU sample, delay, provider pressure, exit status -- in `autopilot_cycle_events.details_json` + kill-chain run metadata. Use HASHED target keys in scheduler telemetry.
  - [ ] Tests: telemetry recorded; hashed keys only.
- [ ] **3.2 Track the scoreboard.** Peak active targets + slots, completed runs/hour, p50/p95 queue time + run duration, memory/CPU p95, timeouts/OOMs, SQLite lock failures, 429/backoff counts by provider, ROE/scope rejects. Require `active_targets <= limit` and `leased_slots <= budget` at all times.
  - [ ] Checklist: scoreboard query/report exists; limits never exceeded in test + live runs.
- [ ] **3.3 Tune upward from telemetry ONLY.** Raise active targets / slots in small steps, bounded by measured CPU quota, configured memory reserve (proposed 4 GiB), and the hard fanout ceiling 8. If memory telemetry or CPU quota unavailable, do NOT increase above 4 slots.
  - [ ] Checklist: each increase justified by a telemetry reading (not a guess); rollback if 429s/timeouts/resource trips increase.

## Explicitly OUT of scope for this plan

- Scope gate / scope authorisation (DROPPED by Bryan's decision).
- Work windows / business-hours shaping (REJECTED -- 24/7 by decision).
- ROE `*` implementation (separate Codex worker, in flight -- do not duplicate).
- Retry-state hang fix + rate-limit/backoff wiring (separate Codex worker, in flight -- do not duplicate).
- CLI merges (DONE, commit `9e8e935c`).
- Rust migration (PARKED).
- Loop restart (loop stays STOPPED, cycle 6 HELD, until Bryan says restart).

## Risks

- Two jobs multiply per-target provider work. Global lease must cover ALL autopilot processes + resume path, not just workers within one process.
- Unknown provider quotas can still be exceeded. Until quotas configured, keep existing provider caps; treat 429 / `Retry-After` as immediate stop signals.
- Long-running children can outlive expectations or hold stale slots. Use heartbeats, bounded leases, process-tree cleanup, watchdog reconciling exited children.
- Wider candidate volume + synthetic per-target manifests can amplify scope errors. Mitigation per Bryan's decisions: ROE `*` (everything in scope) + mega-domain filter + slow feed growth. No scope gate by decision.
- DNS checks can go stale / be rebound. Recheck at execution time; reject private/non-global results.
- Cumulative feed preserves old noise. Add cohort timestamps + explicit expiry/revalidation policy before using feed size as a quality measure.
- Two reports can be copies, not independent evidence. Dedup by source family + provenance (if/when source-family counting is used).

## Open questions (not decided)

- Actual provider quota tiers (GitHub, etc.) are NOT encoded in the autopilot path. Quotas must come from the configured account's actual plan.
- Reported CPU/memory numbers are one environment sample; cgroup quotas / sustained headroom not verified. Re-measure in Phase 2.1.
- Feed volumes vary. Figures are one local snapshot; RSS snapshot had only 2 successful sources.
- Threshold values (never-start list contents, surface threshold e.g. 500, age cutoff) are starting proposals -- tune from data.
