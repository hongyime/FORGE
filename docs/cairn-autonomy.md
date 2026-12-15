# Cairn autonomy: the blackboard, open goals, and autonomous target growth

This note records how FORGE's exploration graph maps onto the Cairn design
(planner reasons, explorers act, the graph is the only channel between them),
and the operator's 2026-10-29 autonomy decision: **zero approval anywhere**.
The target list and the goal graph are auditable records, not approval gates.

## 1. Verified 1:1 mapping

FORGE already has Cairn's two-role split. The exploration graph is the
blackboard; the code calls it the blackboard loop in `server/engine.go`
(`plannerLoop` / `workerLoop`).

| Cairn concept | FORGE implementation (verified) |
| --- | --- |
| Blackboard | `exploration_nodes` + `exploration_edges`, one exploration per task (`db/schema.sql`) |
| Goal | `kind='goal'`, state `open` / `met` / `abandoned` |
| Reasoner output | planner emits `kind='intent'` via `add_intent` / the rule layer |
| Explorer work unit | one worker claims one intent (`ClaimIntent`: `open` -> `running`) |
| Explorer result | `kind='fact'` (`confirmed` / `dismissed` / `origin`) and `kind='finding'` (`confirmed` / `dismissed`) |
| Hint / steering | `kind='hint'` (`active` / `consumed`) |
| Folded context | `kind='digest'` (`active` / `superseded`) |
| Task root | `kind='begin'` (legacy) and the origin `fact` node every intent descends from |
| Relations | `spawns`, `derived_from`, `yields`, `proves`, `covers` |
| Reason/Explore split | planner assigns 0..N intents; workers claim exactly one, execute, write back |
| Stigmergy | workers leave facts/findings/assets in the graph; the graph-change debounce wakes the planner, whose next round reads that state |
| No agent-to-agent messaging | no planner<->worker direct channel. Workers may *read* each other's recorded activity via `search_all_worker_traces` / `get_worker_trace`; that is shared-state retrieval, not messaging |

Intent state is richer than the minimum Cairn lifecycle: `open`, `running`,
`paused`, `done`, `blocked`, `exhausted`, `stopped`, `deleted` (soft delete).
Facts carry `origin` for the task root, findings only `confirmed` / `dismissed`.

The loop is closed by database events, not by callbacks between agents:

```
planner round --emits--> open intents --claimed--> one worker per intent
      ^                                              |
      `--------- graph-change wake <-- fact/finding/asset write-back
```

## 2. Open goals

Two paths can mint a new goal node inside the task scope:

1. **`propose_goal` (planner tool)** -- the planner can turn a confirmed finding
   or an uncovered area into a new open goal. The node payload carries
   `decision_source: "planner"` and `proposal_reason`; an activity record of
   kind `goal_proposed` stores the goal id and reason. Duplicate goal text is
   skipped.
2. **Goal rules (`agent/rules/*.yaml`)** -- a rule action may be a `goal`
   instead of a `skill`/`tool`. Example: `findings-followup-goal.yaml` mints
   *"Verify and document the exploitability of each confirmed finding within
   the task scope"* once a task has a confirmed finding. The goal node carries
   `decision_source: "rule"` and `rule_id`; the decision is recorded in activity
   with `decision_source=rule`. A goal rule fires at most once per task.

Open goals do not replace the existing goal-lock paths: tasks created with
predefined goals keep those goals and keep planning against them unchanged.

## 3. Autonomous target-list growth

FORGE's discovery pipeline (asset insertion by workers, plus the target feed's
own intake) may append newly discovered `root_domain`, `subdomain`, and `ip`
targets to the operator target list (`feed/targets.txt`, deduped by
`target_leases`). There is no per-target approval prompt.

Every successful insertion writes one activity row of kind `target_auto_add`
with metadata:

```json
{
  "target": "api.example.com",
  "provenance": "root_domain",
  "discoverer": "discovery-pipeline",
  "task_id": 42
}
```

Only targets FORGE itself discovered through that pipeline are auto-added.

## 4. Zero-approval boundary semantics

- A valid operator session (JWT, `requireAuth`) is the **only** gate on the
  API. Nothing in the intent/recipe admission path consults target-list
  membership.
- The target list is an **auditable record**, not an approval gate. Traffic to
  a target that is absent from the list is not blocked and does not require
  operator approval or guard approval.
- `target_auto_add` and `goal_proposed` rows are audit records; they grant
  nothing and block nothing.
- No new approval path, approval table, or LLM-judged gate is introduced by
  this work.

Audit is deliberately separate from approval: the operator can reconstruct who
or what added a target or minted a goal, without any confirmation step having
stood between the discovery and its use.

## 5. Campaign loop (autonomy surface)

The target list is now fed by a closed autonomous loop, not only by worker
discovery:

- `server/feed.go` (`processFeedOnce`, `feedTick`, `enqueueDiscoveredTargets`)
  admits feed targets through `Manager.campaignAdmitTarget`, creates tasks with
  `intake`, and schedules their start through `scheduleCampaignStart`.
- `server/rediscovery.go` (`rediscoveryTick`) re-runs the deterministic DNS
  recipes over completed-task roots, with a `scheduler_state` cursor and the
  `Manager.shouldSkipRoot` dead-letter gate.
- `server/feedsources` + `server/feedsource_sink.go` ingest NVD/KEV/EPSS;
  `server/discovery_sources.go` adds RSS, urlscan and local nuclei-template
  metadata. Threat-intel records are stored in `autopilot_events.details_json`
  with hashed keys and never become targets; a urlscan host is promoted only via
  `feedAssetLinked`.
- `server/cloud_discovery.go` adds evidence-confirmed cloud accounts.
- `server/megadomain.go` skips only old+large roots or the never-start list.
- `server/campaign_scheduler.go`, `campaign_timing.go` and
  `provider_breaker.go` provide the admission budget, jitter/burst policy and
  `Retry-After` breaker; `server/egress_gate.go` verifies egress before admission.
- `campaignEnabled` / `killCampaign` in `server/campaign.go` are the single kill
  switch; `autopilot_events.details_json` records feed-class, campaign telemetry
  and discovery metrics with hashed target/provider keys.

No per-target approval was introduced: these loops only extend the auditable
target record, and running tasks finish when the switch is turned off.

## 5a. Detection signals never hard-gate autonomous work (reaffirmed 2026-12-14)

Operator directive: **we never want hard gates.** Detection signals -- EDR
presence (Falcon, SentinelOne, Defender/`mdatp`, Wazuh, osquery, auditd),
tripwire state, objective-met state -- inform *technique and noise selection*
only. They change how quiet/fast the work is, never whether it happens:

- EDR inventory results are planner input (e.g. the `quiet-host-inventory`
  handoff objective). No code path blocks, pauses, or fails a run because a
  watcher was detected; defended hosts are the mission, not a stop condition.
- Tripwire containment is record-only by default (`allow_tripwire=true`):
  suspect/excluded assets keep being probed. Halting is opt-in operator config.
- A met objective is logged, never stops the task (unbounded maximum effort);
  the LLM budget is unlimited by operator directive.
- Egress gating defaults to `warn`; `enforce` exists only as explicit
  operator configuration. The campaign kill switch (`campaign_enabled`)
  remains the operator's own brake, not a detection-driven gate.

The only dispatch-level refusals are *integrity* refusals, and they stop one
malformed/tampered dispatch, never the run: strict intent-envelope
validation, hash-pinned recipe-pack checks, and dangling-scope checks in the
ladder. Work continues around them.

## 6. Where to look

- `db/schema.sql` -- exploration node kinds/states, edges, activity, target leases.
- `server/engine.go` -- planner/worker blackboard loop and graph-change wake.
- `agent/planner.go` -- Reasoner-side tools, including `propose_goal`.
- `server/rule_layer.go` -- deterministic rule evaluation and goal minting.
- `agent/rules/*.yaml` -- seeded rules, including `findings-followup-goal.yaml`.
- `server/feed.go` -- target list writer and the `target_auto_add` audit row.
- `enrich/enrich.go` -- discovery sink that reports newly inserted targets.
