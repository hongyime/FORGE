# Combined Plan: Target Feed Filter + Competitive Upgrade

**Status:** HELD -- build starts only after item 1 (opencode timeout fix) is fully
complete, pushed to main, and live on 3410. This doc is planning only. No code,
no live touches.
**Date:** 2026-11-18
**Sources (both stay canonical for their own detail):**
- `docs/target-feed-filter-plan.md` -- item 2, 15 tasks (filter rebuild, Phase 2 DECIDED)
- `docs/competitive-upgrade-assessment.md` -- item 3, 19 tasks in Section 8 (ALL to be built)

## Why they combine

Items 2 and 3 are two halves of one pipeline. Built separately they duplicate
work and then need integration glue. Built together, 5 real merges:

1. **One durable prioritized queue.** Item 2's ranker (score + tier) needs
   somewhere to put the order; item 3's `campaign_work_items` table has a
   `priority` column and a `SKIP LOCKED` claimer. Ranker writes priority,
   claimer claims highest-priority first. Ranking into the flat feed file and
   migrating ordering into the table later would be throwaway integration.
2. **Freshness signals are the same code.** Item 2's signals 14/15/16 (RDAP age,
   CT first-seen, DNS change) ARE item 3's task 2.5 (RDAP age + CT first-seen in
   domain recon). One task, not two.
3. **One knowledge-base build step.** Item 2 P-A (bm25.json CVE corpus into the
   image) + item 3 task 2.2 (ATT&CK table from MITRE cti) + item 2 P-B (Nuclei
   template refresh) are all "bake a knowledge base into the image and keep it
   current". One Dockerfile/release step, versioned together. P-A gates item 2
   signal 3 (CVE match); the ATT&CK table is what makes item 2's P0 "known vuln"
   machine-readable (CVE -> technique); P-B gates signal 18 (public exploit).
4. **One intake gate chain.** Item 2's `isPlausibleTarget` (syntactic / placeholder /
   DNS validity) + item 3's `ScopeDecision` socket filter (per-execution
   authorization before connect) are two checks on the same intake path:
   normalize -> plausibility -> DNS -> scope -> intake. One wiring, one rejection
   story (`recordFeedClassEvent` + `ScopeDecision` rows).
5. **One verification harness.** Item 2's offline dry-runs over the 2,347-line
   feed + item 3's synthetic campaigns (100/500/1000) run through the same
   pipeline (gate -> scope -> rank -> queue -> claim -> execute -> manifest). The
   synthetic generator also emits junk/edge-case targets, so scale runs double
   as gate regression.

**What does NOT merge (stays separate, same workstream order):**
- Phase 0 ops (quarantine junk, pause feed) -- standalone, first, no code.
- Asset/graph work (3.1 asset types, 3.2 `asset_relationships`, 3.3 canary,
  3.4 Dijkstra) -- no item-2 counterpart. Note: the ranker READS the asset
  graph (cloud-ref and credential-link signals), so 3.2 is an input to the
  ranker, not a merge.
- AWS sim / Azure what-if (3-2.4) -- its own capability; its results feed the
  ranker's cloud-exposure signal indirectly.
- DNS in the main path (2-1.4) -- gate plumbing, stays inside the gate workstream.

## The combined pipeline

```
feed/targets.txt + seeds
  -> normalize
  -> isPlausibleTarget (placeholder / file-like / type filter)   [W2]
  -> DNS resolve (bounded pool, 2s)                              [W2]
  -> ScopeDecision (per-execution, automatic, no human step)     [W2]
  -> ranker: score + tier P0-P3 (live web, CVE/exploit, cloud,    [W3]
     API surface, credential/finding links, freshness, urlscan,
     manual star; cut signals never count)
  -> campaign_work_items.priority = tier + score                 [W3]
  -> SKIP LOCKED claimer, ORDER BY priority, fairness cap         [W3]
  -> execute (heartbeat + reaper, ExecutionManifest per tool)     [W3/W4]
  -> findings + cost/yield feed back -> dynamic re-rank            [W3]
```

Knowledge bases (built into the image, versioned): bm25.json CVE corpus,
ATT&CK technique table, Nuclei templates. [W1]

## Workstreams and tasks (30 total; was 15 + 19 = 34)

Delegation rule (same as both source plans): each task is dispatched with only
its own slice -- description, files, acceptance criteria. Never the full plan.
Every task: local main only, no push, no live touches, focused tests, isolated
proof (test image with release ldflags, disposable Postgres where the task
touches the DB), then a fresh vet before adopt.

### W0 -- Stop the bleed (ops, no code, do first)

- **W0.1 Quarantine junk from `feed/targets.txt`.** (from 2-0.1) Pause the feed
  (dashboard `feed_enabled` or `FORGE_NO_FEED=1`), move all `x{2,}`
  placeholder lines, masked IPs, file-like and bracket-junk lines to
  `feed/targets-junk-<date>.txt` (audit copy, not deleted). Count before/after.
  Acceptance: quarantine file holds the junk, feed file holds only the rest,
  counts add up.
- **W0.2 Same pass over the seed corpus.** (from 2-0.2) Quarantine junk lines
  from `feed/references-seeds.txt`; check `.seed-cursor.json` still points at
  valid offsets. Same pause window as W0.1. Acceptance: no junk line remains in
  the seed corpus; cursor valid.
- **W0.3 Re-enable + verify.** (from 2-0.3) Re-enable the feed, confirm intake
  flows and the next cycles consume valid targets only. Depends on W0.1, W0.2.
  Acceptance: feed running, no new junk task created in the next cycles.

### W1 -- Knowledge bases in the image (one build step, three deliverables)

- **W1.1 CVE corpus index into the image.** (from 2-P-A) Dockerfile step
  copying `extract/index/bm25.json` (repo, 3.9MB, Oct 25) to
  `/app/extract/index/` in the image. Acceptance: file present in the test
  image; a versioned non-web banner matches a CVE in isolated proof.
- **W1.2 ATT&CK technique table.** (from 3-2.2) New table keyed by `Txxxx`;
  seed from MITRE cti STIX JSON (free GitHub pull, no key); map each existing
  3x5 ledger cell to its techniques. Depends on W4.1 (`CapabilityCheck` model)
  for the status enum. Acceptance: seeded table covers the existing ledger
  cells; lookup by technique id returns status.
- **W1.3 Nuclei template refresh.** (from 2-P-B) Scheduled pull + rebuild or
  hot reload so templates stay current while running; record the template
  version used. Acceptance: a refresh run pulls a newer template set and the
  version is recorded; no manual rebuild needed for the next refresh.

### W2 -- Intake gate chain (one pipeline, one rejection story)

- **W2.1 `isPlausibleTarget` gate + rejection logging.** (from 2-1.1) New gate
  (`server/feed.go` or `server/intake.go`): placeholder/masked labels,
  file-like / bracket junk, Oct type filter. Rejections go to
  `feed/rejected.log` + `recordFeedClassEvent` + `recordDiscoveryMetric`.
  Unit tests: placeholder labels, masked IP, file-like, bracket junk, valid
  controls (`x.com`, `yahoo.com`, `1.1.1.1`, `www.bbc.co.uk` allowed).
  Acceptance: all unit tests pass; every rejection carries a reason string.
- **W2.2 Wire the gate into `processFeedOnce` -> `/api/intake`.** (from 2-1.2)
  Depends on W2.1. Parallel with W2.3, W2.4. Acceptance: a junk line in
  `targets.txt` is rejected before intake; a valid line still creates a task
  (isolated proof).
- **W2.3 Wire the gate into `enqueueFeedTargets` / seed path.** (from 2-1.3)
  Depends on W2.1. Parallel with W2.2, W2.4. Acceptance: a junk seed item is
  rejected; a valid seed item still enqueues.
- **W2.4 DNS resolution in the main path.** (from 2-1.4) Apply
  `feedTargetResolver` in `processFeedOnce` / intake as well as enqueue.
  Bounded worker pool, 2s timeout; must not stall the 2s ticker. Depends on
  W2.1. Parallel with W2.2, W2.3. Acceptance: a non-resolving domain is
  rejected in the main path; tick budget holds under load (timed test).
- **W2.5 `ScopeDecision` socket filter.** (from 3-2.3) Check runs in-process
  immediately before any socket connect, against the pre-authorized target
  feed; each check records a `ScopeDecision` row. Stays automatic -- no human
  step. Depends on W2.1 (shares the rejection-logging pattern). Acceptance: a
  connection attempt to an out-of-scope destination is blocked and logged;
  in-scope traffic is unaffected (unit test with a blocked and an allowed
  destination).

### W3 -- Durable prioritized queue (the core merge)

- **W3.1 `campaign_work_items` table.** (from 3-1.1) New Postgres migration
  (check remote for the next migration number first; do not duplicate).
  Columns: id, target, kind/class, status (pending/leased/done/failed),
  lease_owner, leased_until, attempts, priority, payload JSONB, created_at,
  updated_at. Indexes on (status, leased_until) and (target). Acceptance:
  migration applies cleanly on a disposable Postgres; rollback removes the
  table.
- **W3.2 `SKIP LOCKED` claim dispatcher, priority-ordered.** (from 3-1.2 +
  2-2.2) In `server/campaign_scheduler.go`: `SELECT ... FOR UPDATE SKIP LOCKED`
  claim ordered by priority (tier + score, see W3.3), then `UPDATE ... SET
  status=leased, lease_owner, leased_until=NOW()+interval RETURNING` in a
  short transaction. Row lock never held during tool work. Per-org fairness
  cap enforced at claim time. Acceptance: two concurrent claimers never claim
  the same item (parallel-goroutine unit test); a mixed fixture queue is
  consumed in tier order; one org's subdomains do not starve the rest.
- **W3.3 Ranker: score + tier assignment.** (from 2-2.1) Score function and
  tier assignment (P0 live web + known vuln, P1 live web big surface, P2
  resolves no web, P3 rest) from recon facts: live web, open ports, CVE match
  (wires in when W1.1 lands), exploit match (wires in when W1.3 lands), cloud
  refs, API surface, exposed ports, credential/finding links, freshness
  (W3.6), threat-intel link, urlscan provenance, manual star. CVE/exploit
  inputs are pluggable -- ranker runs without them until W1 lands. Writes the
  resulting priority into `campaign_work_items`. Depends on W3.1. Acceptance:
  fixture targets score into the expected tiers; cut signals (brand,
  bug-bounty, own/client infra, sector) never affect the score (unit test).
- **W3.4 Dynamic re-rank.** (from 2-2.3) Promote when recon finds ports/web;
  demote after two cycles with zero open ports. Implemented as priority
  updates on the work item. Depends on W3.3. Acceptance: fixture target
  promotes after a ports-found recon and demotes after two empty cycles.
- **W3.5 Findings-per-token score tracking.** (from 2-2.4) Record cost/yield
  per target (from manifest rows, W4.2) and feed it into the rank. Depends on
  W3.3, W4.2. Acceptance: a high-yield cheap target outranks a low-yield
  expensive one in a fixture.
- **W3.6 RDAP age + CT first-seen (freshness signals).** (from 3-2.5 = item 2
  signals 14/15/16 -- ONE task, not two) Compute registration age from the
  stored `registered_at`; extract first-seen per certificate from CT (crt.sh);
  wire both into recon output as facts the ranker reads. Independent of
  W3.1-W3.5. Acceptance: recon output for a known domain carries age and
  first-seen values; the ranker promotes a newly-registered / newly-certed
  target on those facts.
- **W3.7 Lease heartbeat + expiry reaper.** (from 3-1.3) Heartbeat goroutine
  extends `leased_until` while work runs. Reaper resets expired leases to
  pending, increments attempts, moves items past max attempts to failed.
  Depends on W3.2. Acceptance: kill a worker mid-lease on a disposable DB;
  the reaper returns the item to pending and it is claimed again.
- **W3.8 Replace the `scheduler_state` JSON blob.** (from 3-1.5) Read/write
  paths in `server/campaign_scheduler.go` move from the
  `"campaign:scheduler_state"` blob to the `campaign_work_items` table,
  including a one-time migration of in-flight state. Depends on W3.1, W3.2.
  Acceptance: existing scheduler tests pass against the table; no code path
  reads the blob afterwards (grep).

### W4 -- Evidence contracts

- **W4.1 `CapabilityCheck` model.** (from 3-2.1) New table + Go type:
  technique/check id, `read_only` boolean, status
  (`implemented`/`tested`/`unsupported`), duration, failure reason, evidence
  ref. The ranker writes a `CapabilityCheck` row for each P0 claim (which CVE /
  exploit matched, evidence ref) -- this is the ranker's decision record.
  Acceptance: CRUD round-trip on a disposable DB; a P0 claim carries its
  evidence ref.
- **W4.2 `ExecutionManifest` struct.** (from 3-1.4) New type in
  `server/evidence/`: tool, version, argument hash, stdout hash, stderr hash,
  start/end timestamps, exit status. Written in the same transaction as the
  existing step-result write; hashes only, never full stdout (stdout already
  goes to CAS). Independent of W3.1-W3.8. Acceptance: a tool execution
  produces one manifest row with matching hashes (unit test with a fixed
  command).

### W5 -- Graph + cloud assets (no item-2 merge; feeds ranker signals)

- **W5.1 Extend `assets.type`.** (from 3-3.1) Migration adding `tenant`,
  `repo`, `runner`, `mobile_app` (inventory only), `vendor_org` to the check
  constraint; update asset queries that enumerate types. Acceptance: an asset
  of each new type inserts and reads back; existing types unaffected.
- **W5.2 `asset_relationships` table.** (from 3-3.2) Columns: from_asset,
  to_asset, relation (`owned_by`, `trusts`, `federates_with`, `delegates_to`,
  `builds`, `publishes_to`, `consumes_from`, `signs`, `deploys_to`,
  `depends_on`), evidence ref, created_at. Indexes on (from_asset, relation)
  and (to_asset, relation). Write path from recon/ingest. Depends on W5.1.
  Acceptance: relations insert, query by asset returns the expected edges.
  (Ranker reads this table for its cloud-ref and credential-link signals.)
- **W5.3 AWS DryRun / IAM simulation + Azure ARM what-if.** (from 3-2.4) Wire
  `SimulatePrincipalPolicy` + DryRun and ARM what-if into the permission
  checks using credentials found during assessment. Record results as
  `CapabilityCheck` rows. A credential that does not authenticate records
  "credential invalid", not "permission denied". Depends on W4.1. Acceptance:
  against a disposable setup, a simulated allowed action and a simulated
  denied action both record correctly.
- **W5.4 Canary storage validation.** (from 3-3.3) `forge-canary-<uuid>` write
  + immediate delete across S3 and GCS, using credentials found during
  assessment. Delete guaranteed by a `defer` in the same function that
  performs the write. Record the result. Independent of W5.1-W5.3.
  Acceptance: disposable setup shows a write-then-delete pair and no leftover
  object.
- **W5.5 Dijkstra upgrade.** (from 3-3.4) Betweenness centrality on
  third-party vendors, bounded by `maxAttackHops = 12`, emitting automated
  exploration intents for choke points. Depends on W5.2. Acceptance: on a
  fixture graph, the top centrality vendor emits an intent; hop count never
  exceeds 12.

### W6 -- Verification (one harness, not per-phase proofs)

- **W6.1 Offline dry-runs + phase proofs.** (from 2-1.5, 2-2.5, 3-1.6,
  3-2.6, 3-3.5) One harness, run per workstream as it lands: gate dry-run
  over the 2,347-line feed (accept/reject counts + reject list, no tasks
  created); ranker dry-run (tier distribution P0/P1/P2/P3); isolated image
  runs (junk in `rejected.log`, valid targets flowing, P0 consumed before P1,
  no P3 jumps ahead of a P0, ATT&CK table seeded, scope filter blocks
  out-of-scope, cloud checks record, new asset types present, relations
  queryable, canary leaves nothing behind). Acceptance: per-workstream
  checklist above, all green.
- **W6.2 Synthetic campaigns (100 / 500 / 1000 targets).** (from 3-4.1) Seed
  generator for synthetic targets (including junk/edge-case targets, so scale
  runs double as gate regression); run each campaign on the isolated image;
  measure bounded memory, lease recovery (kill a worker mid-campaign), and
  manifest export completeness. Depends on W3, W4. Acceptance: all three
  sizes complete; no lease is lost after a worker kill; every tool execution
  has a manifest row in the export.
- **W6.3 Scale findings fix loop.** (from 3-4.2) Any defect the scale runs
  expose gets a fix task of its own (same pattern: local main, tests,
  isolated proof, fresh vet) before the phase is called done. Depends on
  W6.2.

## Order map (waves)

- **Wave 1 (parallel, 4 streams):** W0 ops (W0.1-W0.3) . W2.1 gate core .
  W1 knowledge bases (W1.1-W1.3) . W4.2 `ExecutionManifest` (independent).
- **Wave 2 (parallel, after W2.1 / W3.1):** W2.2 + W2.3 wiring . W2.4 DNS .
  W2.5 scope filter . W3.1 table + W3.2 claimer + W4.1 `CapabilityCheck`.
- **Wave 3:** W3.3 ranker (after W3.1; CVE/exploit inputs stubbed until W1
  lands) . W3.6 freshness signals . W3.7 heartbeat/reaper . W5.1 asset types.
- **Wave 4 (parallel, after W3.3 / W5.1):** W3.4 dynamic re-rank . W3.5 token
  score . W3.8 blob replacement . W5.2 relationships . W5.3 cloud checks .
  W5.4 canary.
- **Wave 5:** W5.5 Dijkstra . W6.1 dry-runs + phase proofs -> fresh vet -> adopt.
- **Wave 6:** W6.2 synthetic campaigns (100/500/1000) -> W6.3 fix loop -> fresh
  vet -> adopt.

## Mapping: source tasks -> combined tasks

| Source | Combined | What happened |
|---|---|---|
| 2-0.1, 2-0.2, 2-0.3 | W0.1-W0.3 | Unchanged, first |
| 2-P-A | W1.1 | Same task, shared build step with W1.2/W1.3 |
| 3-2.2 | W1.2 | Same task, shared build step with W1.1/W1.3 |
| 2-P-B | W1.3 | Same task, shared build step with W1.1/W1.2 |
| 2-1.1 | W2.1 | Same task, now shares rejection story with W2.5 |
| 2-1.2, 2-1.3 | W2.2, W2.3 | Unchanged |
| 2-1.4 | W2.4 | Unchanged |
| 3-2.3 | W2.5 | Same task, wired into the same gate chain as W2.1 |
| 3-1.1 | W3.1 | Same task, priority column now carries the rank |
| 3-1.2 + 2-2.2 | W3.2 | **Merged:** claimer claims by priority; tier order + fairness cap enforced at claim time |
| 2-2.1 | W3.3 | Same task, writes priority into the table instead of the flat feed |
| 2-2.3 | W3.4 | Same task, implemented as priority updates |
| 2-2.4 | W3.5 | Same task, reads cost/yield from manifest rows (W4.2) |
| 3-2.5 + 2 signals 14/15/16 | W3.6 | **Merged:** one task, not two -- RDAP age + CT first-seen |
| 3-1.3 | W3.7 | Unchanged |
| 3-1.5 | W3.8 | Unchanged |
| 3-2.1 | W4.1 | Same task, plus ranker writes P0 claims as `CapabilityCheck` rows |
| 3-1.4 | W4.2 | Unchanged |
| 3-3.1, 3-3.2, 3-2.4, 3-3.3, 3-3.4 | W5.1-W5.5 | Unchanged (no item-2 counterpart) |
| 2-1.5, 2-2.5, 3-1.6, 3-2.6, 3-3.5 | W6.1 | **Merged:** one dry-run + proof harness, run per workstream |
| 3-4.1 | W6.2 | Same task, generator also emits junk/edge-case targets |
| 3-4.2 | W6.3 | Unchanged |

Count: 34 source tasks -> 30 combined tasks. Saved by the merges: 1 (freshness),
1 (claimer + ordering), 4 (five phase proofs -> one harness, counted as W6.1).
Nothing cut -- every source task is in the table above.

## Rollout and verification (unchanged from both source plans)

- Standard pattern per workstream: local main -> test image (regenerate binary
  with release ldflags, clean build, `-tags embedui`) -> fresh vet -> push +
  adopt + live verify.
- `mobile_app` stays inventory-only. No iOS signing/distribution/release work.
- No paid API for any task (ATT&CK free, wordlists free, MaxMind GeoLite2 free,
  RDAP/CT free, AWS IAM sim + Azure what-if free).
- Typed-ladder auto-authorization is the operator's design (intake feed =
  authorization). `ScopeDecision` is automatic, in-process, no human step.
- `maxAttackHops = 12`, stays.
