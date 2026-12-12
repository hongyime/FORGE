# FORGE competitive upgrade proposal -- 2026-12-01

Research only. Do not treat this file as a license to change application code until a named item is picked.

Sample time for live numbers: 2026-12-01 15:32:56 UTC, database `forge` in the compose Postgres service, forge service healthy. Host RAM was not sampled. The binding limit is compose: forge `mem_limit` / `memswap_limit` 6g, Postgres 2g (`docker-compose.yml`). Docker json logs are 10 MiB x 3.

## 1. Current system, errors, resources, testability

Stack: one Go binary, embedded Next.js, PostgreSQL, Kali image, recipe YAML, optional host CLIs. Load assumed: one operator, campaign defaults of 2 active targets and 4 fanout slots (`server/campaign_scheduler.go`).

Live outcome (alive tasks, `deleted_at` is null):

| Measure | Value |
| --- | --- |
| Tasks | 293 done, 100 created, 5 failed, 0 running, 0 timeout |
| Terminal success | 293 / (293+5+0) = 98.3%. `created` is backlog, not failure. |
| By source | manual 260/260 done; feed 33 done, 4 failed, 100 created; endpoint 0/1 |
| Findings | 1,454. Verdict `confirmed` on every row. Triage `pending` on every row. `verifier_state` blank on every row. Severity: 1,449 low, 5 medium, 0 high, 0 critical. |
| Intents on alive tasks | 234 done, 58 blocked, 5 open (80.1% done among closed) |
| Tool results | 368 ok, 24 error (93.9%) |
| Scale | 47,142 assets, 66,898 confirmed facts, 765,495 activity rows (5,377 `is_error`), 88 tools enabled, 26,026 tool-usage rows |
| Uptime | Forge process started 2026-12-01 15:09:05Z, 0 restarts, health ok. Postgres started 2026-11-10, 0 restarts, health ok. No probe history before this forge process. `GET /api/health` returned `{"ok":true,"service":"forge","version":"dev","logs":{"lost":0,"persisted":72,"retries":0}}` with no auth. |

What is already built, so do not propose it again:

- `campaign_work_items` with `FOR UPDATE SKIP LOCKED` (`db/schema.sql`, `server/campaign_scheduler.go` around the lease update). The 2026-11-17 assessment that said this table was missing is stale.
- Typed exploit loads `cve-recipes`, caps attempts at 4, and can re-enter enumerate (`server/typed_exploit.go`).
- Tactical post order is `evade`, `privesc`, `persist`, `pivot`, `exfiltrate`, and privesc includes `lolbins-recipes` (`server/tactical_post.go`).
- CLI model turns have a 120s default (`agent/cli/provider.go` `defaultTurnTimeout`) and Copilot uses prompt flag `-p` (`agent/cli/spec.go`). The 2026-11-09 hang note is addressed in code. Do not re-fix it.
- Nuclei recipes must pass `-jsonl` (`agent/recipes/nuclei_recipe_test.go`). The banner confirmer already parses `template-id`, `matcher-status`, and `matcher-name` (`server/bannercve_nuclei.go`).

What is still wrong:

- Empty finding verdict becomes `confirmed` (`db/finding_traffic.go`, the `verdict == ""` branch). Nuclei recording sets `Verdict: db.VerdictConfirmed` even though the evidence JSON already has `template_id` and `matcher` (`server/bannercve_nuclei.go`). The verifier only queues `needs_validation` (`server/finding_verifier.go` `enqueueFindingVerification`). That is why all 1,454 live rows are confirmed with a blank `verifier_state`.
- On verifier error, `RequeueFindingVerification` runs with no attempt cap (`server/finding_verifier.go`). `ClaimFindingVerification` increments `attempts`, and `NextQueuedFindingVerification` does not stop at a max (`db/findings.go`).
- `GET /api/health` (`server/server.go` `health`) is liveness only: ok, service, version, log sink. It is what compose calls, and it answered without a bearer token. Task success is not on it, and must not be added there.
- `runTacticalPost` saves tactical status `done` after `runTacticalState` returns a nil error (`server/tactical_post.go`). The evade state only records `proxy_active` / TLS booleans and still completes. A pack that runs zero steps can look done.
- `agent.PhaseMachine` (`agent/phase_state.go`) is constructed only from `agent/phase_state_test.go`. The live loop is the typed ladder.
- `logs/autopilot-loop.log` shows a Python `forge/cli.py` crash (`no such table: main.engagement_seeds__rebuild_...`). The current tree has a `forge` binary, not that Python package. Treat the log as stale. Do not revive a second orchestrator.
- Activity rows are deleted with a node or an archive restore (`db/exploration.go`, `db/task_archives_restore.go`). There is no age purge. 765k rows is fine on 2g Postgres today. Do not add a retention service yet.
- Tests exist (`go test`, `server/tactical_coverage_test.go`, `server/bannercve_confirm_test.go`, `db/verification_test.go`, web `npm test`) but nothing fails when production findings are all default-confirmed, and nothing prints a DVWA cell score. `lab/dvwa/dvwa.go` still defines a 56-cell `AnswerKey`.

Competitors checked live on 2026-12-01 (do not cite from memory):

| Product | What was actually on the page | Use | Reject |
| --- | --- | --- | --- |
| Nuclei, https://github.com/projectdiscovery/nuclei | Local YAML CLI. Paid cloud claims 50x scans, SSO, SOC 2. | Keep the local CLI and JSONL match. | ProjectDiscovery Cloud. |
| Apache Caldera, https://github.com/apache/caldera | ATT&CK emulation. Recommends 8GB+ RAM, Python 3.11+, Go 1.24+, Node for the v5 UI. | Technique-level pass/fail idea only. | Do not colocate. 8GB exceeds the 6g forge cap. |
| Strix, https://github.com/usestrix/strix | Open source, but the quick start requires an LLM API key and a Docker sandbox. Cloud adds autofix PRs. | "Not confirmed until a proof exists." FORGE already has that path and does not use it for nuclei. | Mandatory API key and cloud autofix. |
| PentAGI, https://github.com/vxcontrol/pentagi and the master README fetched the same day | Self-hosted agents, optional Ollama, optional Neo4j/Graphiti, Langfuse, Grafana. README says it is not a Caldera-style BAS. | Host-CLI / local model as a later off-box option. | Neo4j, Langfuse, Grafana, Tavily, and the 10-provider list inside this 6g box. |
| DefectDojo, https://github.com/DefectDojo/django-DefectDojo | Django compose. Dedup and retest in the community edition. Pro from $100/mo; SSO is Pro. | Keep verdict and triage as separate columns, which FORGE already does. | Do not run a second VM app. |
| BloodHound CE, https://github.com/SpecterOps/BloodHound | Go API + Postgres + Neo4j. | Nothing in-process. | Neo4j sidecar. |

## 2. Per-category upgrades

Two items per category. A third only where the live data forces it.

### Engagement engine

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| E1 | Fix/Log | Authenticated outcome counters | `server/server.go` `health` has no task fields; live 100 `created`, 0 `running` | No JSON field for terminal success. Target: authenticated payload has `tasks_by_status` and `terminal_success` = done/(done+failed+timeout) | $0 | same process | Easy |
| E2 | Streamline | Stop maintaining a second state machine | `NewPhaseMachine` only in `agent/phase_state_test.go` | 1 unused machine + tests. Target: `rg NewPhaseMachine` is empty and `go test ./agent ./server` passes | $0 | deletes code | Medium |

E1 Human: one screen shows 293 done, 5 failed, 100 created, and 98.3% without SQL.
E1 Agent: unauthenticated `GET /api/health` stays free of those fields (compose must stay green). Authenticated route returns 401 with no bearer and, with a bearer, JSON numbers matching a fixture.
E1 Test: extend the stats/auth test beside `server/server.go`. Edge: deleted and archived tasks stay out; `timeout` counts as not-success.
E2 Human: a reader of `server/typed_goal.go` does not also have to read `agent/phase_state.go` to see the live loop.
E2 Agent: `rg -n 'NewPhaseMachine' --glob '!**/phase_state_test.go'` returns nothing after the type is gone; tests that only existed to drive it are deleted with it, not weakened.
E2 Test: `go test ./agent ./server -count=1`. Edge: no production caller appears in the diff.

Do not build a second planner or a distributed worker fleet.

### Deterministic first

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| D1 | Fix/Log | Count `decision_source` already stored on activity | `server/rule_layer.go` writes `decision_source=rule`; `server/typed_goal.go` writes `recipe` | Not in the operator payload. Target: counts for rule, recipe, planner, budget on the same authenticated route as E1 | $0 | read existing JSON | Easy |
| D2 | Streamline | A nuclei match must not require a model | `llm_budget_per_task` can be 0 (README); verifier calls `taskLLMRuntime` | Budget 0 still cannot mark a nuclei hit as checked unless the default verdict is abused. Target: nuclei-match sets `verifier_state` with `llm_calls=0` | $0 | no new model | Easy, same change as F1 |

D1 Human: the operations view shows how many decisions were rules versus planner calls.
D1 Agent: fixture with one rule decision and one recipe decision returns counts 1 and 1.
D1 Test: `server/engine_rules_test.go` already asserts the metadata; add one HTTP assertion. Edge: missing metadata counts as `unknown`, not `rule`.
D2 Human: a nuclei finding shows a machine reason, not "the model said so."
D2 Agent: test provider `Complete` is not called for a nuclei-match finding.
D2 Test: `server/bannercve_confirm_test.go` plus a fake provider that fails the test if called. Edge: `llm_budget_per_task=0`.

Do not add more YAML rules to "cover" the 58 blocked intents until a blocked-reason query says why.

### Seven-phase ladder

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| L1 | Fix | `done` only if a step ran | `server/tactical_post.go` saves `done` on a nil error; evade returns booleans and nil | A no-op post state is `done`. Target: zero executed steps -> `skipped` and a reason | $0 | one status string | Easy |
| L2 | Competitive | Do not import Caldera states | Ladder already has evade->exfiltrate. Caldera wants 8GB+ (https://github.com/apache/caldera, fetched 2026-12-01) | 5 states exist. Target: L1 makes their status true. No new phase enum | $0 | stays in 6g | n/a |

L1 Human: a task page shows "evade skipped, proxy off" instead of "evade done."
L1 Agent: saving a state with an empty step list persists `status=skipped`. A state with one completed step persists `done`.
L1 Test: `server/tactical_coverage_test.go`. Edge: resume does not flip `skipped` back to `done`.
L2 Human: no second product in compose.
L2 Agent: `docker-compose.yml` still has two services and the same mem limits.
L2 Test: not a feature test. The guard is "no new service in the diff."

Do not split `post` again. It is already split.

### Recipe packs

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R1 | Streamline | One privesc executor | Ladder calls `privesc-recipes` (39 yaml). `privilege-escalation-recipes` is 3 yaml and is a reference skill name (`server/reference_skills_test.go`) | Two pack names. Target: the 3-file pack is an alias that loads `privesc-recipes`, or it is deleted and the test expects the alias | $0 | fewer files | Medium |
| R2 | Competitive | Coverage is a nuclei template id, not another hand-written CVE file | 296 files under `skills/cve-recipes`. Exploit already loads that pack with a cap of 4 (`server/typed_exploit.go`). Nuclei already speaks JSONL | New CVE requires a new yaml to be attempted. Target: a finding with `template_id` is the attempt record; a test proves selection without adding a yaml file | $0 | local nuclei | Medium |

R1 Human: one directory is the privesc catalog.
R1 Agent: `TestReferenceSkills` still resolves the seven names; the privesc name returns the larger pack's body.
R1 Test: `server/reference_skills_test.go`, `agent/recipes/recipes_test.go`. Edge: unknown skill name still errors.
R2 Human: a CVE shows up because nuclei matched, not because someone copied a template into the repo.
R2 Agent: exploit candidate list includes a template id from a fixture finding and does not require a new file under `skills/cve-recipes`.
R2 Test: `server/typed_exploit` test with a temp recipe set. Edge: template id with `matcher-status=false` is ignored (already in `bannercve_nuclei.go`).

Do not vendor the nuclei-templates repo into `skills/`.

### Extra tools

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| X1 | Streamline | No new `server/*tool.go` without a ladder caller | 15 `server/*tool.go` files. SAML is called from persist (`maybeForgeSAML`). PhaseMachine is the cautionary duplicate | Tools can land with only their own tests. Target: a new tool file fails review unless `rg` shows a call from `typed_` or `tactical_` code | $0 | deletes future code | Easy as a rule, Medium per tool |
| X2 | 10x Bet | Do not grow `trustgraphtool.go` into Neo4j | BloodHound CE needs Neo4j (https://github.com/SpecterOps/BloodHound, fetched 2026-12-01). This box is 6g+2g | No Neo4j today. Target: stays that way unless a spike (N3) is explicitly accepted | $0 | reject sidecar | n/a |

X1 Human: the tool list on the system page matches tools the ladder can call, or the extras are labeled platform/test (`docs/runtime-catalog.md`).
X1 Agent: for each `server/*tool.go`, a test or a production call site exists. A file with neither is deleted, not wrapped.
X1 Test: a small `go test` that lists tool files and checks a call-site allowlist. Edge: test-only tools stay if the catalog owner is `test`.
X2 Human: compose does not gain Neo4j.
X2 Agent: `docker-compose.yml` has no `neo4j` image.
X2 Test: same as L2.

Do not add Tor, SoftEther, BloodAlchemy, or webshell work until a typed caller runs them on a lab target. Call sites were not all re-grepped in this pass; the allowlist test is the check.

### Campaign loop

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C1 | Fix/Log | Show the created-task stall | Live: 100 feed tasks `created`, 0 `running`. Queue table already exists | Invisible backlog. Target: `created_older_than_15m` and counts by `admission_source` on the authenticated route | $0 | one query | Easy |
| C2 | Fix | Diagnose before any reaper | Queue lease code exists (`server/campaign_scheduler.go`). This pass did not group `campaign_work_items.status` | Unknown cause. Target: one SQL note in the ticket, then the smallest fix. No reaper in the same change as C1 | $0 | no new queue | Needs the query |

C1 Human: the screen shows "100 feed tasks created, oldest age ..." while running is 0.
C1 Agent: fixture rows older than 15 minutes increment the counter; a row created now does not.
C1 Test: db or server test with frozen time. Edge: `deleted_at` set -> excluded.
C2 Human: the ticket says the actual status mix (`pending` / `leased` / `done`) before any code change.
C2 Measured 2026-12-03 07:10:27Z, read-only, live forge database: `pending` 100, `leased` 0, `done` 94, `failed` 0. No leased row was expired. All 100 pending rows point at feed tasks in status `created` (`first_run_at` null; 97 queued, 3 not). No provider breaker was still paused. `reapExpiredCampaignWork` updates only `leased` rows, so it cannot move this backlog. No reaper patch.
C2 Agent: the follow-up patch cites that count. A reaper without it fails review.
C2 Test: only after the cause is known. Edge: a live lease must not be failed closed by a clock skew smaller than the lease.

Do not rebuild `campaign_work_items`. Do not raise the default of 2 active targets to 100.

### OPSEC and containment

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| O1 | Fix | Header-only runs are not "evade done" | `server/tactical_post.go` evade case returns a line with `proxy_active` and a nil error | `proxy_active=false` can still be `done`. Target: false -> `skipped`, reason `header-only` | $0 | same state row | Easy, part of L1 |
| O2 | Streamline | Leave reference evasion packs off the ladder | `evasion-recipes` is loaded as a skill (`server/reference_skills_test.go`). Scanner headers already exist (`server/httprealism.go`) | Packs exist for humans/agents to read. Target: they stay unread by `tacticalOrder` | $0 | no new traffic | Easy |

O1 Human: the task says the proxy was off.
O1 Agent: persisted tactical row for evade is `skipped` when the posture map has `proxy_active=false`.
O1 Test: `server/tactical_coverage_test.go`. Edge: `proxy_active=true` still `done`.
O2 Human: no new evasion recipe appears in the post phase log.
O2 Agent: `tacticalOrder` remains the five names; `evasion-recipes` is not among the pack strings in `runTacticalState`.
O2 Test: existing tactical test. Edge: the skill meta-tool can still open the pack.

Do not add another TLS persona.

### Evidence and findings

This is the change that makes the 98.3% number honest.

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| F1 | Fix | Record why a finding is confirmed | `db/finding_traffic.go` empty verdict -> `confirmed`. `server/bannercve_nuclei.go` sets `VerdictConfirmed` while evidence JSON already has `template_id` and `matcher`. Live: 1,454 confirmed, `verifier_state` blank, 0 high/critical | Default-confirmed equals checked. Target: nuclei hit with matcher status and template id -> verdict `confirmed` and `verifier_state=nuclei-match`, no LLM. Empty verdict -> `needs_validation`, not counted by the objective | $0 | existing columns | Easy |
| F2 | Fix | Stop infinite verifier requeue | `server/finding_verifier.go` requeues on every error; ticker is 30s | A dead model retries forever. Target: after 3 attempts, queue state `failed`, verdict stays `needs_validation` | $0 | stops a loop | Easy |
| F3 | Competitive | Do not install DefectDojo | https://github.com/DefectDojo/django-DefectDojo fetched 2026-12-01. FORGE already has separate triage `status` and verdict | 1,454 pending triage. Target: F1 makes verdict true. Status stays operator triage. No second app | $0 | no Django | n/a |

F1 Human: a nuclei row shows "confirmed by template id." A prose row shows "needs validation" and does not count toward the objective.
F1 Agent: matcher hit -> `verdict=confirmed`, `verifier_state=nuclei-match`, provider not called. Empty verdict -> `needs_validation` and `EvaluateTaskObjective` ignores it even if severity is high. Historical rows are not updated in this change.
F1 Test: update `db/verification_test.go` (it currently expects the default confirmed) to expect `needs_validation`. Extend `server/bannercve_confirm_test.go` to require `verifier_state=nuclei-match` while keeping confirmed for a real matcher hit. Do not delete the assertion to keep the bug. Edge: `matcher-status=false` does not insert a confirmed row (already ignored before insert).
F2 Human: a verifier error shows "failed after 3" and stops.
F2 Agent: the fourth claim does not happen; row state is `failed`.
F2 Test: `db/verification_test.go` or `server/finding_verifier` test with a provider that errors. Edge: success on attempt 2 leaves the row completed.
F3 Human: compose services unchanged.
F3 Agent: no DefectDojo service in the diff.
F3 Test: none.

Do not send nuclei matches through the LLM verifier. Do not blindly `UPDATE` the live 1,454 rows in the same change. A later dry-run may set `verifier_state=nuclei-match` only where `evidence` JSON has `template_id`. That dry-run was not executed in this pass.

### Operators

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| U1 | Net-New | One outcome strip on the existing dashboard | Dashboard route exists: `web/src/app/(main)/dashboard/page.tsx`. Health is public | Operator needs SQL for the table above. Target: the dashboard shows E1, C1, and finding counts by `verifier_state` | $0 | existing page | Medium |
| U2 | Streamline | No new monitoring stack | PentAGI README lists Grafana, Prometheus, Langfuse (fetched 2026-12-01) | Forge log sink already reports lost/persisted on health | Same health fields. No new process | $0 | n/a |

U1 Human: five numbers, no new navigation item.
U1 Agent: page test or API test asserts the labels and that missing auth is 401.
U1 Test: web test next to the dashboard plus the Go test from E1. Edge: empty database renders zeros, not an error page.
U2 Human: `docker compose ps` still shows forge and postgres only.
U2 Agent: compose file service count unchanged.
U2 Test: none.

Do not put task counts on unauthenticated `/api/health`.

### Models

|  | Tag | Improvement | Evidence | Baseline -> Target | Cost | Fit | Effort |
| --- | --- | --- | --- | --- | --- | --- | --- |
| M1 | Streamline | Confirmation of scanner hits is local | Host CLIs are already mounted in `docker-compose.yml`. Strix quick start requires `LLM_API_KEY` (https://github.com/usestrix/strix, fetched 2026-12-01) | Verifier is the only "checked" path and it is skipped. Target: F1, and the verifier runs only for `needs_validation` | $0 for nuclei. Host CLIs stay optional | inside 6g | Easy with F1 |
| M2 | Fix | Do not re-open the CLI hang | `agent/cli/spec.go` Copilot `PromptFlag` `-p`. `defaultTurnTimeout` 120s | Hang was real on 2026-11-09. Code now bounds turns. Target: no new timeout framework. One test that a `nuclei-match` finding does not start a CLI | $0 | existing timeout | Easy |

M1 Human: no new API key is required to trust a nuclei result.
M1 Agent: same as D2.
M1 Test: same as D2.
M2 Human: no new CLI provider is added.
M2 Agent: diff does not add a provider name to `adapterSpecs`.
M2 Test: `agent/cli` existing timeout test still passes. Edge: budget 0 plus a prose finding stays `needs_validation` and does not call a model.

Do not put Ollama inside the 6g container. A small local model is an off-box spike only.

## 3. New categories

### N1. Lab scoreboard

`lab/dvwa/dvwa.go` defines a 56-cell `AnswerKey`. Nothing in this session printed how many cells the ladder passes.

Baseline -> target: no checked-in score. Target: `go test ./lab/dvwa -count=1` still passes, and one new test or script prints `exploitable_cells=<n>/<key length>` and exits non-zero when `n` is below the key's exploitable gate. The gate is read from the key, not hardcoded a second time.

Cost: $0. RAM: the DVWA compose file under `lab/dvwa/` stays off unless someone runs it. Do not add it to the main compose.

Human: one line, "passed k of n exploitable cells."
Agent: exit code 0 only when the printed n meets the key. A fixture that misses one exploitable cell exits non-zero.
Test: `lab/dvwa` test. Edge: non-exploitable "impossible" cells do not count as failures (the key has `ImpossibleRule`).
Validation: run the test before wiring the dashboard. If the lab container is down, the test must skip with a message, not fail the default `go test ./...`.

### N2. Not a new receipt table

The November assessment asked for an `ExecutionManifest` type. Nuclei evidence JSON already stores `template_id`, `matcher`, `matched_at`, `severity`, and `host` (`server/bannercve_nuclei.go`). F1 copies the fact onto `verifier_state`. Do not add a table.

Baseline -> target: receipt buried in a string, verdict lying. Target: `verifier_state=nuclei-match` and the evidence JSON unchanged.
Human / agent / test: F1.

### N3. 10x bet -- path query, no new database

A bounded SQL walk from a credential fact to a host, using tables that already exist. Not BloodHound.

Trade-off: it will not see AD edges BloodHound sees. It must not seq-scan 47,142 assets on the request path. If the `EXPLAIN` is a seq scan, stop.

Baseline -> target: no path API. Target of the spike: one fixture with two assets and one link returns that path as JSON, and a third unrelated asset is absent. No Neo4j, no new process, Postgres stays at 2g.

Human: the fixture path is readable in one response.
Agent: HTTP or Go test equals the fixture path. `EXPLAIN` in the test comment or a saved plan shows an index, or the spike is rejected.
Test: new test under `server/` or `db/` using the disposable test database. Edge: cycle in the links does not loop; cap depth at 4.

Do not start N3 until F1 is in.

## 4. Master ledger

Do now ($0, fits 6g+2g, testable in the existing Go suite):

1. F1 verdict / `verifier_state`
2. F2 verifier attempt cap
3. E1 + C1 + D1 authenticated counters (health stays dumb)
4. L1 + O1 tactical `skipped` versus `done`
5. M2 guard test: nuclei-match does not call a model

Do next:

1. C2 measured 2026-12-03: 100 pending, 0 leased, 94 done, 0 failed. Not a reaper defect. The 100 rows are feed tasks stuck in `created`.
2. R1 privesc alias
3. R2 select by template id
4. U1 dashboard strip
5. E2 delete `PhaseMachine` after one more `rg` confirms tests are the only callers
6. N1 DVWA score line, skip when the lab is down

Explore / 10x:

1. N3 SQL path spike. Reject on seq scan or if it needs Neo4j.
2. Off-box Ollama. Not inside the 6g limit.

Missing eval seam:

- F1's column is the seam. Without `verifier_state`, every later "success rate" is the task-done rate.
- N1 is the engagement seam. Without it, ladder changes have no lab number.

Do not copy / do not merge:

- Caldera, PentAGI Graphiti/Langfuse/Grafana, Strix cloud, DefectDojo, BloodHound Neo4j, ProjectDiscovery Cloud.
- A second campaign queue, a second phase enum, more `*tool.go`, more CVE yaml, another TLS persona.
- Reviving `logs/autopilot-loop.log`'s Python orchestrator.
- An activity retention job at 765k rows.
- Putting outcome counts on public `/api/health`.

Not checked this pass: host RAM, whether the live verifier goroutine is running, a dry-run count of findings whose evidence JSON contains `template_id`, and every `server/*tool.go` call site. The 98.3% figure is task completion, not confirmed exploits. `campaign_work_items` was checked on 2026-12-03: pending 100, leased 0, done 94, failed 0.
