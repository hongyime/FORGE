# forge-autonomous-hunt - Work Plan

## TL;DR (For humans)
You'll get FORGE actually doing the thing it claims: every task runs all 7 kill-chain phases with real tool work (scope records authorization, recon/enumerate as today, vuln runs nuclei on banner candidates, exploit runs web/service attack recipes with LLM handoff for judgment, post runs persistence/privesc/lateral/credential/exfil/cleanup when a foothold exists, report generates a deterministic markdown+HTML report with objective verdict and masked secrets). The LLM planner stays as a best-effort escalation; when tokens/credits are missing, the task still terminates cleanly with the deterministic report. On top: a Go-native campaign loop -- FORGE watches the feed, seeds it, re-discovers new subdomains/IPs from known roots, ingests 6 public feeds with a mega-domain filter, discovers cloud accounts, and engages targets under a global slot budget with 24/7 jitter -- all in Go, all on PostgreSQL, no Python, no SQLite. An egress gate verifies you're behind your NordVPN tunnel before hunting so your residential IP never leaks. Git gets reconciled: feature branch merged into main and deleted.
Why this approach: the building blocks (recipe packs, phase machine, report generator, feed loop, proxy support) all exist and are tested; this plan wires them together and fills the five stub phases, the no-LLM termination path, and the missing campaign/discovery pieces instead of inventing a second runtime.
What it will NOT do: no Python anywhere; no SQLite; no subprocess isolation (tasks stay in-process); no approval gates; no work windows (24/7 by your decision); no Rust; no corpus auto-learner; FORGE never manages your host VPN -- you run three NordVPN CLI commands once and the egress gate verifies the rest.
Effort: XL -- 43 implementation todos + F1-F4, run as 10 waves (Wave 0 = git, Waves 1-9 = implementation) in one worker session per wave.
Risk: skills/ recipe packs are tracked in git (verified: `git ls-files skills/` = 222 files, incl. the recipe packs); `.gitignore:157` exists but tracked files are unaffected. Phase runners still fail safe (block with reason) when a pack is missing at runtime (operator-modified trees); live QA runs against real targets depend on your authorized target list and VPN being up.
Decisions: Q1 keep handoff + deterministic fallback; Q2 (b)+(c) Go-native; Postgres only; subprocess isolation excluded; NordVPN CLI tunnel + egress gate.

## Scope
### Affected user and ideal state
Operator (owner) runs FORGE as an autonomous pentest system on one host.
- IS-1: Every task runs the full 7-phase kill chain with real tool work per phase; deterministic phases call no LLM (`llm_calls=0`); LLM only fills judgment gaps at `needs_llm` handoffs. REASON: "all 7 to be working" is the request; deterministic-first is the repo's existing design (`decision_source=recipe`).
- IS-2: The machine never stops hunting: feed watch (2s) + self-seed + periodic re-discovery + 6-feed ingestion + cloud-account discovery keep the queue alive; restart resumes unfinished tasks; terminated targets can be retried later (lease released). REASON: "start FORGE and it hunts targets on its own forever" is the point of FORGE.
- IS-3: One source of truth on main; stale feature branch merged and deleted. REASON: owner: "can we just work on main... merge into main".
- IS-4: Safety invariants hold on every phase: canary guard, tripwire, destructive/log-tamper gates, activity records; phases block/skip with reasons instead of crashing on missing prereqs or missing packs; egress gate prevents hunting while egressing DIRECTLY from the operator's residential IP (a proxy/tunnel must be configured and effective). REASON: repo OPSEC defaults + owner: "i dont want to use my residential ip".
- IS-5: Proof is machine-checked: per-phase Go tests + F1-F4 final wave + a live typed-goal run showing real tool steps in all 7 phases + a live no-LLM run proving clean termination with a report.

### Gap ledger (today -> ideal)
- G-1: `typedPhaseRunner` returns `"<phase> phase reached"` for scope/vuln/exploit/post/report (`server/typed_goal.go:82`); only recon+enumerate execute recipes. Closes: IS-1.
- G-2: `report/` package (deterministic Go: `generate.go`, `markdown.go`, `html.go`, `cvss.go`, `mask.go`, `assurance.go`) exists but is wired to nothing; `/api/report` uses the legacy renderer. Closes: IS-1, IS-2 (no-LLM termination needs a real report).
- G-3: Feed loop exists (`server/feed.go:74`, started `server/server.go:443`) but seed corpora are absent and there is NO periodic re-discovery; when seeds exhaust FORGE idles forever. Closes: IS-2.
- G-4: main (c366def6) and feat/english-console-deterministic-front (9f426f9f) diverged with IDENTICAL trees; branch alive locally + remote. Closes: IS-3.
- G-5: Phase prerequisites (`server/phase/phase.go:283`) are advisory text; scope stub records no ROE/authorization facts; nothing enforces "vulnerability candidate", "exploitation succeeded", "at least one finding". Closes: IS-1, IS-4.
- G-6: Ladder completion always enqueues a planner handoff and starts the LLM planner when budget allows (`server/typed_goal.go:202-224`); with no LLM profile or exhausted budget the task has no clean terminal path. Closes: IS-1, IS-2.
- G-7: `ReleaseTargetLease` has no production caller (`db/target_leases.go`); claimed targets can never be retried. `processFeedOnce` passes all lines in one intake and can silently drop >200 targets (`server/feed.go:100-162`). Closes: IS-2.
- G-8: No campaign controls (global slot budget, active-target cap, jitter, quota breaker, kill switch, telemetry) and no discovery sources beyond seed files; the throughput plan (`docs/forge-throughput-plan.md`) describes a Python system deleted in commit a4b2688c. Closes: IS-2.
- G-9: No egress leak gate; global proxy setting exists for HTTP-ish paths only (`server/manager.go:472`, `traffic/traffic.go:317`). Closes: IS-4.

### Must have
1. Real runners for scope, vuln, exploit, post, report wired into the typed ladder with fact-based gating (skip-with-reason when prereqs unmet, block-with-reason when a recipe pack is missing or a recipe errors terminally).
2. Deterministic report phase producing markdown + HTML artifacts (objective verdict, masked secrets, evidence appendix) and a no-LLM terminal task state (report produced, task done) whenever the planner cannot run.
3. Go-native campaign: re-discovery ticker, 6-feed ingestion (NVD/KEV/EPSS/RSS/nuclei/urlscan) with feed-class metadata, cloud-account discovery, mega-domain rule, global slot budget + active-target cap + 24/7 jitter + provider quota breaker + kill switch + telemetry, lease release on task termination. All persistent state in PostgreSQL (`target_leases`, `autopilot_events`, `scheduler_state`, `task_phases`).
4. Egress gate `off|warn|enforce` with a preflight egress-IP check before campaign admission, activity-recorded; NordVPN CLI tunnel documented as the primary egress path.
5. Git reconciliation: merge feature branch into main, delete local + remote branch, all subsequent commits on main.
6. Per-phase tests (tests-first), full Go suite + web suite green, F1-F4 wave with live runs.

### Must NOT have
- No Python anywhere (no `.py` added, no Python subprocesses); no SQLite; no second storage engine.
- No subprocess-isolation architecture: no new `cmd/forge` engagement subcommand, no child-process orchestration. Tasks stay in-process.
- No approval gates or per-engagement authorization prompts (zero approval by owner decision).
- No work-window logic -- campaign runs 24/7 with jitter only.
- No Rust; no corpus auto-learner (P11-8 stays out).
- No edits under `references/`; no import/vendor of reference code; no new external Go deps beyond what exists (reuse `go.mod` inventory).
- No copying of cloudflare/security-audit-skill content into FORGE agents or recipes -- the comparison is learning only; new scanner binaries (gitleaks/semgrep/osv-scanner class) are wrapped argv-only and NEVER vendored into the repo.
- FORGE must not manage the host VPN (no shelling out to `nordvpn`); the egress gate verifies, the operator connects.
- Never weaken existing tests to pass; never log raw target keys in telemetry (hashed only, per `docs/forge-throughput-plan.md` 1.5).
- Do not change guard/tripwire/canary defaults or the boundary semantics in `AGENTS.md` Targets; destructive ops stay behind existing `allow_log_tampering` / `allow_destructive_data_ops` gates.
- If `.agents/STATE.md` or any file in `policy/protected-files.sha256` is touched, update the digest in the SAME commit (repo rule).

## Verification strategy
- Tests-first per repo convention (AGENTS.md: behaviour changes need new or updated tests). Focused tests first (`go test ./server/... -run <Name>`), then `go test -p 1 ./...`, `go vet ./...`, `gofmt -l .`, `go build ./cmd/forge`; web: `npm run check`, `npm run test`, `npm run build:static`.
- Phase-runner tests reuse the repo pattern: fake phase stores, `httptest` recipe servers, injected `phaseRunnerFn`/`recipeInvoker` (see `server/typed_goal_test.go`, `server/typed_recon_test.go`, `server/autopilot/autopilot_test.go`); tests load recipes from `t.TempDir()` copies, never from the repo `skills/` tree (so tests stay hermetic even though the packs are tracked).
- Agent-executed QA per todo: happy + failure scenario, exact command, evidence path under `.omo/qa/forge-autonomous-hunt/`.
- Final verification wave F1-F4 runs in parallel; ALL must approve; a shortfall becomes new `- [ ] N.` rows, never a note.
- Live QA (F3) runs only against targets on the operator list with the VPN tunnel up; no LLM keys required for the deterministic portions.

## Execution strategy
- All work on `main` after todo 1. One commit per todo (see Commit strategy). Waves are dependency-ordered; todos within a wave that touch disjoint files may run in parallel.
- Wave map (run in order): Wave 0 = todo 1 (git). Wave 1 = todos 2-7 (six real phase runners). Wave 2 = todos 8-12 (report serving, no-LLM terminal path, prerequisite gates, stub cleanup, resume verification). Wave 3 = todos 13-15 (campaign continuity: leases, feed chunking, kill switch). Wave 4 = todos 16-22 (discovery: rediscovery, feed classes, sources, cloud accounts, mega-domain, metrics). Wave 5 = todos 23-27 (campaign scheduler, jitter, breaker, telemetry, egress gate). Wave 6 = todos 28-30 (docs/config). Wave 7 = todos 35-38 (competitive-gap builds: source/supply-chain audit, authz differential, auth-protocol/browser pack, verification & coverage ledger). Wave 8 = todos 39-43 (competitive-gap research; parallel; each ends in a follow-up plan, no build). Wave 9 = todos 31-34 (live pre-checks, full suite, structural self-check), then F1-F4.
- Keep the diff converged: no unrelated refactors, no scope creep beyond the todo list; report unrelated historical defects separately (AGENTS.md Delivery).
- Do not start the campaign loop service during development unless a todo's QA requires it; final live run happens in F3 only.

## Todos

- [x] 1. Merge feat/english-console-deterministic-front into main, delete the branch, verify green
  References: `git status` is clean; main=c366def6, branch=9f426f9f, trees identical (`git rev-parse main^{tree}` == `git rev-parse feat/english-console-deterministic-front^{tree}`); remote branch `origin/feat/english-console-deterministic-front` exists. Out of scope: the other stale branches present (`cloud-ref-*`, `codex/*`, `fix/*`, `cloudref-*`) are intentionally left alone -- only this feature branch is merged/deleted.
  Acceptance: `git checkout main && git merge feat/english-console-deterministic-front` succeeds (merge commit or fast-forward, no conflicts); `git push origin main`; `git branch -d feat/english-console-deterministic-front`; `git push origin --delete feat/english-console-deterministic-front`; `git log --oneline -3` shows main containing both histories; `go build ./cmd/forge` and `cd web && npm run check` pass on merged main; worktree clean afterwards.
  QA happy: after merge, `git branch -a` lists `main` + `origin/main` plus only the explicitly out-of-scope stale remote branches; `git status --short` empty.
  QA failure: any conflict or non-identical tree diff must be reported back with `git diff --stat main feat...` evidence instead of force-resolving; evidence path `.omo/qa/forge-autonomous-hunt/1-merge.txt`.
  Commit: `chore(git): merge feat/english-console-deterministic-front into main`
  Recommended task executor category: `git` -- mechanical history reconciliation, no code.

- [x] 2. Scope phase runner: record ROE + target-authorization facts, gate later phases on them
  References: `server/typed_goal.go:82-97` (typedPhaseRunner stub, typedGoalRunner dispatch); `server/typed_recon.go:29-41` (default stub branch); `db/task_approvals.go` (`GrantApproval`, `HasApproval`, `ApprovalTargetAuthorization`); `server/rule_layer.go:94` (`HasApproval` -> `prior["target-authorization-confirmed"]`); `server/phase/phase.go:283-293` (Prerequisites: scope needs "ROE recorded", exploit needs "authorization recorded"); `agent/rules/*.yaml` recipes require `prior_state: target-authorization-confirmed` (e.g. `agent/rules/nuclei-exposure-scan.yaml:9`); tests `server/typed_goal_test.go`, `db/task_approvals_test.go`.
  Acceptance: new `scopeRunner` (typed ip/domain AND url) executes in PhaseScope: grants `db.ApprovalTargetAuthorization` for the task with note "ROE * (pre-authorized)" when not already granted, records a `target_authorization` activity row (`decision_source=recipe`, `llm_calls=0`), and returns evidence `["roe recorded", "target-authorization-confirmed"]` so Advance stores it in `task_phases.evidence`; no LLM call; `recordTargetAuthorization` helper lives in `server/typed_scope.go`; exploit-phase runner refuses to run (skip) when `HasApproval` is false.
  QA happy: `TestScopePhaseGrantsAuthorization` -- fake store + real test pg; after RunPhase(PhaseScope): `HasApproval(taskID, ApprovalTargetAuthorization)==true`, evidence contains both strings, `llm_calls` counter 0.
  QA failure: `TestScopePhaseKeepsExistingAuthorization` -- pre-granted approval is not duplicated (activity not re-recorded); evidence path `.omo/qa/forge-autonomous-hunt/2-scope.txt`.
  Commit: `feat(server): real scope phase records ROE and target authorization`
  Recommended task executor category: `unspecified-high` -- new file + engine wiring + tests.

- [x] 3. Vuln phase runner: nuclei scan on enumerate banner candidates
  References: `server/typed_enumerate.go:156-204` (banner -> CVE candidate recording), `server/typed_goal.go:82` stub; `skills/nuclei-recipes/recipes/nuclei-exposure-pack.yaml` (tracked pack); `agent/recipes/load.go:105-111` (`LoadSkill`), `agent/recipes/run.go` (`RunWithTransportHook`, `needs_llm` handoff semantics); `server/typed_recon.go:51-108` (recipe execution pattern to mirror: invoker, transport hook, step recording, fact/assets recording); `agent/rules/nuclei-exposure-scan.yaml` (read_only purpose); `server/recipe_layer.go` (guard/canary checks).
  Acceptance: new `runTypedVuln` in `server/typed_vuln.go` handles PhaseVuln for ip/domain (url kinds get the web-attack equivalent per todo 6): reads enumerate facts for banner CVE candidates (bounded to <=16 ports as enumerate does); loads `nuclei-recipes` pack via `recipes.LoadSkill(skillDir, "nuclei-recipes")`; runs the exposure recipe against recorded services with the recording proxy + HTTP realism; records one fact + findings (`recordConfirmedNuclei` pattern) per confirmed template hit with provenance (`decision_source=recipe`, `llm_calls=0`); zero candidates -> returns evidence `["no vulnerability candidates; vuln skipped"]` (phase Done, not Blocked); missing pack -> `Block` with reason `"nuclei-recipes pack missing"`.
  Acceptance criteria 2: `Prerequisites` gate enforced in runner: no service fact -> skip before invoking anything.
  QA happy: `TestTypedVulnRunsNucleiOnCandidates` -- fake enumerate fact with 2 banner candidates + temp recipe pack + fake recipe runner recording tool calls; assert 2 tool steps, 1 finding recorded, `llm_calls=0`.
  QA failure: `TestTypedVulnSkipsWithoutCandidates` (no tool calls, phase Done with skip evidence) and `TestTypedVulnBlocksWhenPackMissing` (phase Blocked with reason, no crash); evidence `.omo/qa/forge-autonomous-hunt/3-vuln.txt`.
  Commit: `feat(server): real vuln phase runs nuclei on banner candidates`
  Recommended task executor category: `unspecified-high` -- mirrors the established typed-recon runner pattern across a new phase.

- [x] 4. Exploit phase runner: web-attack + service-attack recipes with needs_llm handoff
  References: `skills/web-attack-recipes/recipes/*.yaml` (sqli-check, ssrf-oast-check, ssti-xxe-deser-jwt-cors, api-idor-bola, default-cred-spray, domain-surface-sweep; `match.goal_type: [exploit, enum]`, `prior_state: target-authorization-confirmed`, `needs_llm` final step); `skills/service-attack-recipes/recipes/*.yaml`; `server/typed_recon.go:90-102` (handoff pattern via `enqueueTypedHandoff`); `server/typed_goal.go:230-253` (single shared handoff intent); `server/typed_enumerate.go:83-118` (service discovery facts consumed); `server/recipe_layer.go` (`tryRuleRecipe` guard/canary/pacing reuse).
  Acceptance: new `runTypedExploit` in `server/typed_exploit.go` for PhaseExploit (ip/domain/url): gate on `HasApproval(taskID, ApprovalTargetAuthorization)` + >=1 vuln candidate OR web endpoint fact (else skip evidence `"no exploit candidates; exploit skipped"`); load `web-attack-recipes` and `service-attack-recipes`; select recipes whose `Match` fits recorded endpoints/services (reuse `agent/recipes.MatchBest` scoring); run deterministically with transport hook; on a step's `needs_llm`, enqueue the shared handoff intent (`phase:"exploit"`) and continue to the next recipe -- never a second handoff intent (dedupe via `typedHandoffIntentID`); record per-recipe outcomes as facts/findings with `llm_calls=0`; terminal recipe error -> Block with reason.
  QA happy: `TestTypedExploitRunsSQLiRecipeWithHandoff` -- fake endpoint fact + temp pack; tool step ran, one handoff intent queued (`handoff=true, decision_source=recipe, phase=exploit`), `llm_calls=0`.
  QA failure: `TestTypedExploitSkipsWithoutAuthorization` (no tool calls, skip evidence), `TestTypedExploitSkipsWithoutCandidates`; evidence `.omo/qa/forge-autonomous-hunt/4-exploit.txt`.
  Commit: `feat(server): real exploit phase runs web/service attack recipes`
  Recommended task executor category: `unspecified-high` -- cross-package recipe matching + handoff reuse.

- [x] 5. Post phase runner: persistence/privesc/lateral/credential/exfil/cleanup gated on exploitation evidence
  References: `skills/persistence-recipes/`, `skills/privesc-recipes/`, `skills/lateral-recipes-ad/`, `skills/credential-recipes/`, `skills/exfil-recipes/`, `skills/cleanup-recipes/` (tracked packs); `server/phase/phase.go:291` (post prereq "exploitation succeeded"); `server/typed_goal.go` + `server/typed_recon.go:51-108` (runner pattern); existing gate config `allow_log_tampering`, `allow_destructive_data_ops` (`config/config.go`, README gates section) -- cleanup/tamper recipes must emit the gate refusal exactly as the existing recipe layer does; `agent/recipes/run.go` (transport: proxy/local).
  Acceptance: new `runTypedPost` in `server/typed_post.go` for PhasePost: gate on exploit-phase evidence containing `"exploitation succeeded"` OR a confirmed finding with `produces: foothold` metadata; no foothold -> skip evidence `"no foothold; post skipped"`; with foothold, load the five packs, run recipes whose `preconditions` are satisfied (credential facts present for credential pack, etc.), respecting `allow_log_tampering` / `allow_destructive_data_ops` gates (refusal is a recorded no-op, same as the rule layer); record outcomes as facts/findings, `llm_calls=0`; cleanup pack runs only when `objective_met` or task termination is reached (todo 7 wires the call site).
  QA happy: `TestTypedPostRunsPersistenceAfterFoothold` -- synthetic foothold fact + temp packs; steps recorded, facts written, no LLM.
  QA failure: `TestTypedPostSkipsWithoutFoothold`, `TestTypedPostRefusesTamperWhenGateOff` (no command emitted, typed refusal recorded); evidence `.omo/qa/forge-autonomous-hunt/5-post.txt`.
  Commit: `feat(server): real post phase runs persistence/privesc/lateral recipes`
  Recommended task executor category: `unspecified-high` -- five pack integrations + gate respect.

- [x] 6. URL-kind goals: real recon/enumerate via web-discovery recipes
  References: `server/typed_goal.go:25-45` (`classifyTypedGoal` returns "url"), `server/typed_goal.go:89-97` (url goals get `typedPhaseRunner` -- all phases stub today); `skills/web-discovery-recipes/recipes/*.yaml` (http-fingerprint, ffuf-content-discovery, well-known harvest); `server/typed_enumerate.go:120-154` (web fingerprint pattern); `server/intake.go:141-146` (url intake already produces typed goal).
  Acceptance: `typedGoalRunner` returns a `typedURLRunner` for kind "url": recon runs `web-discovery-recipes` fingerprint recipe (transport proxy, guard/canary applied), enumerate runs ffuf/well-known recipes bounded like the ip/domain path; vuln/exploit/post/report behave per todos 3-8; url tasks therefore never hit the stub runner.
  QA happy: `TestTypedURLGoalRunsWebDiscovery` -- temp pack, fake server; fingerprint step recorded, endpoint asset recorded, `llm_calls=0`.
  QA failure: `TestTypedURLGoalMissingPackBlocks` -- Blocked with reason, no panic; evidence `.omo/qa/forge-autonomous-hunt/6-url.txt`.
  Commit: `feat(server): url-kind typed goals run real web-discovery phases`
  Recommended task executor category: `unspecified-high` -- new runner kind across phases.

- [x] 7. Report phase runner: deterministic report.Generate + artifacts + task termination
  References: `report/generate.go:9-53` (GeneratorInput), `report/markdown.go:11-117`, `report/html.go:31-65`, `report/findings.go`, `report/mask.go`, `report/cvss.go`; `server/server.go:1082` + `:4196-4216` (`getReport` legacy renderer), `server/finding_traffic_export.go`; `db/objective.go` (`EvaluateTaskObjective`), `db/findings.go` (DBFinding, `GetFinding`), `db/finding_traffic.go:474-493` (`SetFindingReportVersionByNodeID`); `server/phase/phase.go:292` (report prereq "at least one finding" -- advisory today); `server/typed_goal.go:185-192` (`typedLadderComplete`), `server/autopilot/autopilot.go:142-147` (report Done -> complete).
  Acceptance: new `runTypedReport` in `server/typed_report.go` for PhaseReport (all kinds): builds `report.GeneratorInput` from task findings (DB findings + evidence bindings), objective + evaluation result, threat intel provider (nil-safe); calls `report.Generate` -> `RenderMarkdown` + `RenderHTML`; writes both artifacts under the task evidence workspace (`data/tasks/<id>/report.md`, `report.html`) and returns their paths + sha256 as phase evidence; ALSO populates `findings.report` for findings that have no LLM-written report via `SetFindingReportVersionByNodeID` (deterministic per-finding markdown from `report/findings.go`); zero findings -> still generate the report with `_No findings_` section (report phase always Done with the artifact, matching "at least one finding" as a soft note, not a gate); secrets masked via `report/mask.go`.
  QA happy: `TestTypedReportGeneratesArtifacts` -- synthetic task with 2 DB findings + objective; both files exist, markdown contains the objective verdict + finding titles, no plaintext secret from a masked fixture.
  QA failure: `TestTypedReportZeroFindingsStillProducesReport`; `TestTypedReportNoDBFallsBackToEvidenceOnly` (no panic, phase Done with note); evidence `.omo/qa/forge-autonomous-hunt/7-report.txt`.
  Commit: `feat(server): real report phase generates deterministic markdown/html reports`
  Recommended task executor category: `unspecified-high` -- report package adapter + artifact pipeline.

- [x] 8. Serve the deterministic report: /api/report prefers stored artifact, new HTML view
  References: `server/server.go:4196-4216` (`getReport`), `web/src/lib/api.ts:858-866` (`api.report`), `web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx`; `report/html.go` renderer; evidence store (`evidence/store.go`) for file retrieval.
  Acceptance: `getReport` checks for the stored `data/tasks/<id>/report.md` first (returns it), falling back to the legacy renderer for tasks that predate the phase report; add `GET /api/report?task=<id>&format=html` returning the stored HTML (fallback: legacy markdown wrapped); report tab unchanged visually but now shows the deterministic report with objective verdict; both endpoints mask secrets (reuse `report.MaskSecrets`).
  QA happy: `TestGetReportPrefersStoredArtifact` -- httptest with stored artifact fixture; body equals file content; legacy fallback path still passes old test expectations.
  QA failure: `TestGetReportFallbackLegacy` and a web check (`npm run check`) for the api.ts change; evidence `.omo/qa/forge-autonomous-hunt/8-serve.txt`.
  Commit: `feat(server): serve deterministic phase report from /api/report`
  Recommended task executor category: `unspecified-low` -- endpoint + UI wiring over an existing artifact.

- [x] 9. No-LLM terminal path: task completes with report when planner cannot run
  References: `server/typed_goal.go:165-224` (ladder tail: `handOffTypedLadder`, budget-exhausted branch), `server/engine.go` (`llmBudgetExhausted`, planner startup), `agent/provider.go` (profile availability), `server/goals.go:63-94` (`startTaskEngine`), `server/manager.go` (task status transitions), `server/typed_handoff_test.go` (current assertions).
  Acceptance: after ladder complete, determine planner availability BEFORE `engine.Run`: no configured LLM profile OR `llmBudgetExhausted` OR provider probe fails -> record decision `decision_source=recipe`, `reason="llm unavailable; deterministic report is final"`, mark the task terminal (`done`) with the report artifact referenced, do NOT start the planner loop; if the planner later fails at runtime (provider error after start), the engine's existing error path must not leave the task `running` forever -- mark terminal with `reason="planner failed: <err>; deterministic report is final"`; handoff intent remains queued harmlessly (resume path may still escalate when a profile appears). Terminal-state writes go through the manager's existing status-transition path (no second status writer; audit `server/manager.go` ownership before touching it). LLM accounting: any planner call later triggered by the queued handoff is attributed to the handoff round (a fresh decision row), never to the deterministic phases -- phase-level `llm_calls=0` stays true.
  QA happy: `TestTypedLadderTerminatesWithoutLLM` -- budget 0 + no profile: 7 phases Done, report artifact exists, task status done, zero LLM calls, one terminal decision row.
  QA failure: `TestPlannerRuntimeErrorTerminatesTask` -- injected provider error mid-planner; task reaches done within the test timeout with the terminal reason; evidence `.omo/qa/forge-autonomous-hunt/9-nollm.txt`.
  Commit: `feat(server): deterministic no-LLM termination path with final report`
  Recommended task executor category: `deep-low` -- lifecycle/terminal-state reasoning across engine + ladder; test-first.

- [x] 10. Enforce phase prerequisites as runner gates (candidates/foothold/findings) with skip/block semantics
  References: `server/phase/phase.go:154-189` (`CanEnter` ordering only), `:283-293` (advisory Prerequisites), `server/autopilot/autopilot.go:112-218` (loop: Current -> RunPhase -> Advance/Block), `server/typed_goal.go:82-87` (stub always advances).
  Acceptance: a shared `phaseGate` helper in `server/typed_phase_gate.go` reads prior-phase evidence and returns `(proceed bool, reason string)`; the gate-matching strings are exported constants in ONE file (`server/phase_evidence.go`: `EvidenceExploitationSucceeded`, `EvidenceTargetAuthorizationConfirmed`, skip-prefix etc.) so emitters and consumers compile against the same symbol -- no magic strings among GATED evidence (purely informational evidence strings like "roe recorded" stay literals); each runner calls its gate: vuln requires enumerate service/candidate evidence; exploit requires authorization + candidate; post requires foothold; report always proceeds (generates even with zero findings). Unmet -> runner returns nil with `[<phase> skipped: <reason>]` evidence so autopilot advances (Done, attempts recorded); `Prerequisites()` text updated to match enforced behavior and `phase_test.go` extended so the docs match the machine. No change to the `CanEnter` ordering contract (phase_test.go must stay green).
  QA happy: `TestPhaseGateBlocksExploitWithoutAuthorization` (skip evidence, phase Done), `TestPhaseGateAllowsWithEvidence`, `TestGateConstantsAreSingleSource` (evidence strings reference the constants file, `grep` finds no literal duplicates in runner code).
  QA failure: regression run of `server/phase/phase_test.go` + `server/autopilot/autopilot_test.go` unchanged and green; evidence `.omo/qa/forge-autonomous-hunt/10-gates.txt`.
  Commit: `feat(server): phase runners gate on prior-phase evidence with skip semantics`
  Recommended task executor category: `unspecified-high` -- touches every runner's entry + phase docs.

- [x] 11. Remove stale stub machinery + comments
  References: `server/typed_goal.go:75-87` ("shortcut: evidence-only phase runner outside recon", `typedPhaseRunner`), `server/typed_goal.go:23-24` (stale "todo 25 must call this from intake" -- intake already classifies at `server/intake.go:143-146`), `server/typed_recon.go:29-41` (default stub branch), `server/typed_goal_test.go` / `typed_handoff_test.go` / `typed_progress_test.go` (assertions referencing "phase reached" strings).
  Acceptance: after todos 2-10, no production code path returns `"<phase> phase reached"` for scope/vuln/exploit/post/report on any goal kind; `typedPhaseRunner` deleted (or narrowed to an unreachable-in-production test-only fallback); stale comments corrected; affected tests updated to assert the new real-phase evidence strings; grep `phase reached` in `server/` returns only test fixtures.
  QA happy: `grep -rn "phase reached" server/*.go` -> no production hits; full typed test files green.
  QA failure: any residual stub path found -> reported, not silently kept; evidence `.omo/qa/forge-autonomous-hunt/11-cleanup.txt`.
  Commit: `refactor(server): remove typed-ladder stub runners`
  Recommended task executor category: `unspecified-low` -- deletion + test string updates after 2-10.

- [x] 12. Resume verification: typed ladder + planner tasks resume after server restart
  References: `server/typed_goal.go:99-113` (`launchTypedGoalLadder`), `server/phase/phase.go:111-148` (`Current`), `server/autopilot/autopilot_test.go:258` (resume test), `server/server.go:480-500` (restoreTaskRuntimes), `.omo/plans/forge-autonomy-v2.md:124` (P11-4 claims done).
  Acceptance: add an integration test that runs a typed ladder to PhaseEnumerate with an injected runner, "restarts" (new server instance over the same pg), and asserts the ladder resumes at enumerate (not scope) and completes all 7 phases with the report; free-text planner tasks likewise resume their planner/worker loops; no duplicate handoff intent on resume (`typedHandoffIntentID` dedupe).
  QA happy: `TestTypedLadderResumesAtPersistedPhaseAcrossServerInstances` green.
  QA failure: if resume is broken today, the fix (restoring persisted `task_phases` + re-launching) is part of this todo and must not mask the failure; evidence `.omo/qa/forge-autonomous-hunt/12-resume.txt`.
  Commit: `test(server): verify typed ladder and planner resume across restart`
  Recommended task executor category: `unspecified-high` -- may surface a real bug requiring engine fixes.

- [x] 13. Release target leases on task termination
  References: `db/target_leases.go` (`ClaimTargetLease`, `ReleaseTargetLease`), `server/feed.go:212-306` (`enqueueDiscoveredTargets`, `enqueueDiscoveredTarget`), `server/manager.go` (task lifecycle/status transitions), `server/engine.go` (stop/drain paths), `db/schema.sql` (target_leases table).
  Acceptance: when a task reaches a terminal state (done/cancelled/failed), release the leases for its intake targets (and its discovered targets) via `ReleaseTargetLease(target, kind)`; released targets may be re-enqueued by discovery (todo 16); lease release is idempotent and safe for tasks that never claimed (no-op); record a per-target terminal-failure counter in `scheduler_state` (key `<kind>:<hashed-target>:failures`, windowed 24h) and expose a helper `shouldSkipRoot(root string) bool` that reads it (>=3 in-window failures -> true); todo 16 consults that helper when selecting roots (dead-letter, not infinite retry); a regression test proves a released target can be claimed again (current behavior: claim is permanent -- see `db/target_leases_test.go`).
  QA happy: `TestTaskTerminationReleasesTargetLease` -- claim, terminate task, assert claim possible again; `TestFailureCounterAndShouldSkipRootHelper` (3 recorded terminal failures -> `shouldSkipRoot` true; helper is the ONLY consumer-facing surface here -- the rediscovery-level skip assertion lives in todo 16's QA).
  QA failure: `TestLeaseReleaseIsIdempotent` (double release no error, no duplicate rows), `TestFailureCounterWindowExpires`; evidence `.omo/qa/forge-autonomous-hunt/13-lease.txt`.
  Commit: `feat(server): release target leases when tasks terminate`
  Recommended task executor category: `unspecified-high` -- lifecycle hook + db interaction.

- [x] 14. Feed intake chunking: never drop lines over the intake cap
  References: `server/feed.go:100-162` (`processFeedOnce` reads ALL lines, single intake), `server/intake.go:99-101` (`maxIntakeTargets`), `server/feed_test.go` (processFeedOnce tests), `server/feed.go:22-26` (`feedMaxPerCycleEnv`, default 25).
  Acceptance: `processFeedOnce` processes at most `min(len(targets), feedMaxPerCycle(), maxIntakeTargets)` lines per tick (one coherent cap: `FORGE_FEED_MAX_PER_CYCLE`, default 25 -- already below `maxIntakeTargets`), rewriting the file to keep the unprocessed remainder (comments preserved); rejected targets still go to `feed/rejected.log`; a test with 250 target lines + 100 comments proves no line is dropped after N ticks and no intake request ever exceeds the cap.
  QA happy: `TestProcessFeedOnceChunksLargeFeed` -- 300 lines, first call processes exactly 25 (default cap), file retains the remaining 275; after 12 ticks all 300 processed, comments intact.
  QA failure: `TestProcessFeedOnceNeverSendsOverCap` (httptest recorder body inspected, status never 400 "too many"); evidence `.omo/qa/forge-autonomous-hunt/14-feed.txt`.
  Commit: `fix(server): feed intake processes lines in bounded chunks without dropping them`
  Recommended task executor category: `unspecified-low` -- contained feed.go change + tests.

- [x] 15. Campaign kill switch + settings
  References: `server/feed.go:37-42` (`feedEnabled` via DB setting `feed_enabled`, default on), `docs/forge-throughput-plan.md:75` (`FORGE_AUTOPILOT_KILL_SWITCH`), `server/server_mgmt.go` (settings CRUD), `config/config.go` (env + json keys), `web/src` system settings page (existing toggle pattern for `feed_enabled`).
  Acceptance: new DB setting `campaign_enabled` (default on) and env `FORGE_CAMPAIGN_ENABLED=1|0`; when off: feed loop stops processing/seeding, discovery ticker stops, campaign scheduler stops admitting new tasks (running tasks finish); a kill-switch write path that flips `campaign_enabled=false` AND records an activity row `kind=campaign_kill` with reason; UI toggle in System settings next to feed toggle; on re-enable, loops resume from persisted state (no double-fire thanks to watermarks).
  QA happy: `TestCampaignKillSwitchStopsAdmission` -- flip off mid-loop, assert no new intake within 2 ticks, running task untouched.
  QA failure: `TestCampaignReenableResumesWithoutDoubleFire` (sched watermarks intact); evidence `.omo/qa/forge-autonomous-hunt/15-killswitch.txt`.
  Commit: `feat(server): campaign kill switch and enable setting`
  Recommended task executor category: `unspecified-high` -- setting + UI + loop gating.

- [x] 16. Periodic re-discovery ticker over known roots
  References: `agent/rules/crtsh-subdomain-discovery.yaml`, `agent/rules/domain-dns-recon.yaml`, `agent/rules/tls-san-expansion.yaml`, `agent/rules/dns-bruteforce.yaml`; `server/feed.go:212-306` (`enqueueDiscoveredTargets`); `db` asset queries (root_domain assets, `GetRootsForRecon`-equivalent via existing `db/*.go`); `server/scheduler.go` (5s tick pattern), `server/typed_recon.go` (recipe execution pattern); `docs/forge-throughput-plan.md:17-19` (slow growth).
  Acceptance: new `server/rediscovery.go` with a ticker (default every 6h, env `FORGE_REDISCOVERY_INTERVAL_MINUTES`, min 30) that: selects root domains (excluding CDN/shared-hosting per existing IOC exclusion list) from completed tasks not re-scanned within the cooldown AND skipping roots whose 24h terminal-failure counter >=3 (todo 13 dead-letter, via the `shouldSkipRoot` helper); executes the three recon recipes deterministically (transport proxy, canary guard, pacing); enqueues NEW subdomains/IPs through `enqueueDiscoveredTargets` (lease dedupe prevents re-adding known targets); persists per-root last-scan cursor in `scheduler_state` so restart does not rescan everything; batch size bounded (default 10 roots per cycle); all `llm_calls=0`.
  QA happy: `TestRediscoveryEnqueuesNewSubdomains` -- fake recipe runner yields 1 known + 1 new subdomain; only the new one enqueued, cursor persisted; `TestRediscoverySkipsDeadLetteredRoot` -- root with 3 in-window terminal failures is not selected for a scan (counter -> `shouldSkipRoot` -> skip, end to end).
  QA failure: `TestRediscoveryRespectsCooldown` (no rescan within interval), `TestRediscoveryStopsWhenCampaignDisabled`; evidence `.omo/qa/forge-autonomous-hunt/16-rediscovery.txt`.
  Commit: `feat(server): periodic re-discovery of subdomains from known roots`
  Recommended task executor category: `deep-low` -- new scheduler loop with cursor/cooldown state; test-first.

- [x] 17. Feed-class metadata: asset vs threat-intel vs observation, with drop rules
  References: `docs/forge-throughput-plan.md:50-52` (1.3 separation rule), `server/feed.go:358-484` (seed sources/cursors), `db/schema.sql` (autopilot_events for provenance), `server/intake.go:60-81` (`normalizeIntakeTarget`).
  Acceptance: a `feedClass` enum (`asset_inventory`, `threat_intel`, `observation`) attached to every enqueued target with source + provenance; CVE/KEV/EPSS/advisory/article URLs are classified `threat_intel` and NEVER become live targets (recorded as dropped with reason); urlscan-derived domains become targets only when linked to an existing asset via an `observation` -> `asset_inventory` promotion check (hostname matches a known root or its subdomain); classes recorded in `autopilot_events.details_json` with hashed target keys.
  QA happy: `TestThreatIntelNeverPromoted` (advisory URL dropped, recorded), `TestUrlscanPromotionRequiresAssetLink`.
  QA failure: `TestFeedClassPersistedWithHashedKeys` (no raw target in details_json); evidence `.omo/qa/forge-autonomous-hunt/17-feedclass.txt`.
  Commit: `feat(server): feed-class metadata with threat-intel drop rules`
  Recommended task executor category: `unspecified-high` -- new classification layer across intake paths.

- [x] 18. NVD/KEV/EPSS ingestion with bounded pagination
  References: `docs/forge-throughput-plan.md:53-54` (1.4 NVD pagination), `server/feed.go:358-484` (seed pattern), `scripts/` fetch utilities if any exist, `enrich/` (existing external fetch + rate-limit patterns, e.g. RDAP 1rps/6s).
  Acceptance: Go-native fetchers (`server/feedsources/`) for NVD (respect `totalResults` + bounded pages, configurable `FORGE_NVD_MAX_PAGES`), KEV (single catalog), EPSS (bounded daily file); all fetched records stored as `threat_intel` class with enrichment metadata (CVE id, severity, date), never as targets; rate-limited (NVD 1rps, retries with backoff, ctx cancellation); failures record a dropped-source event, never a retry storm; hashed keys only in logs.
  QA happy: `TestNVDFetchPaginatesAllPages` -- httptest server with 3 pages + totalResults; all records ingested, page cap honored.
  QA failure: `TestFeedsourceTimeoutCancelsCleanly` (ctx cancel, no goroutine leak via `goleak` or WaitGroup assert), `TestFeedsourceRateLimitBackoff`; evidence `.omo/qa/forge-autonomous-hunt/18-feeds.txt`.
  Commit: `feat(server): NVD/KEV/EPSS ingestion as threat-intel feed class`
  Recommended task executor category: `unspecified-high` -- new fetcher package with pagination + limits.

- [x] 19. RSS + nuclei-template + urlscan ingestion
  References: `docs/forge-throughput-plan.md:26` (discovery gap list), `skills/nuclei-templates/` (local template store), `server/feed.go` seed infra, todo 17 drop rules.
  Acceptance: RSS fetcher for configured security feeds (`FORGE_RSS_FEEDS`, comma list) -> entries classified `observation` (never targets directly); nuclei template metadata (new template IDs/tags) recorded as `threat_intel` enrichment; urlscan results (from configured API key `FORGE_URLSCAN_API_KEY`, masked) parsed into `observation` hosts that promote per todo 17; all bounded (counts/timeouts) and cursor-persisted so restart continues; no secrets in logs (mask the key, hash hosts in details_json).
  QA happy: `TestRSSIngestClassifiesObservation`, `TestUrlscanPromotionViaAssetLink` end-to-end with httptest.
  QA failure: `TestNucleiTemplateMetadataNeverBecomesTarget`; `TestUrlscanKeyMaskedInErrors`; evidence `.omo/qa/forge-autonomous-hunt/19-sources.txt`.
  Commit: `feat(server): RSS, nuclei-template and urlscan feed ingestion`
  Recommended task executor category: `unspecified-high` -- three fetchers sharing the todo-17 promotion layer.

- [x] 20. Cloud-account discovery: found accounts become feed targets with provenance
  References: `docs/forge-throughput-plan.md:40-44` (1.1 cloud-account discovery first), `capabilities/vendor/cloudpeass` (permission mapping), `agent/rules/cloud-detect.yaml`, `agent/rules/privesc-cloud-aws/azure/gcp.yaml`, `server/cloud_*` tools (`aws_capabilities`/`gcp_capabilities`/`azure_capabilities` adapters), `server/feed.go:212-306` (enqueue with provenance), `INTEGRATION_NOTES.md:113` (cloud enumeration package).
  Acceptance: a bounded discovery pass (default daily, `FORGE_CLOUD_DISCOVERY_INTERVAL_MINUTES`) that: takes credential facts from finished tasks (masked hints only), probes account identity via the existing capability adapters (read-only calls), and when an account ID is CONFIRMED (not guessed), enqueues a `cloud_ref` feed target with provenance `{discoverer: cloud-discovery, source: <task>, evidence}`; deduped by lease; uncertain/unconfirmed accounts never added; every step activity-recorded, credentials never stored or logged.
  QA happy: `TestCloudDiscoveryAddsConfirmedAccount` -- fake adapter confirms account id; feed line + provenance recorded.
  QA failure: `TestCloudDiscoveryIgnoresUnconfirmed` (probe failure -> nothing added), `TestCloudDiscoveryMaskedHintsOnly` (no raw secret in evidence); evidence `.omo/qa/forge-autonomous-hunt/20-cloud.txt`.
  Commit: `feat(server): cloud-account discovery adds confirmed accounts as targets`
  Recommended task executor category: `deep-low` -- trust boundary: confirmation must be evidence-backed, not guessed.

- [x] 21. Mega-domain rule at feed intake
  References: `docs/forge-throughput-plan.md:43-48` (1.2 combined rule), `docs/forge-throughput-plan.md:127-128` (thresholds are starting proposals), `server/feed.go:100-162` + `:390-449` (intake/seeding), `server/intake.go:60-81` (normalize), `enrich/` (WHOIS/CT availability for age signal).
  Acceptance: `server/megadomain.go` implements: never-start list (small curated apex list, configurable `FORGE_NEVER_START_APEXES`); age signal (CT first-seen or WHOIS creation date when available, else unknown); surface signal (subdomain count estimate when available); combined decision: skip only OLD+LARGE (or never-start); engage OLD+SMALL and YOUNG; unknown signals -> engage (fail-open per ROE *); skipped roots recorded as rejected with reason; signals unavailable in tests are injected (interface), no network in unit tests.
  QA happy: `TestMegaDomainSkipOldLarge`, `TestMegaDomainEngageYoung`, `TestMegaDomainEngageOldSmall`.
  QA failure: `TestMegaDomainNeverStartListAlwaysSkips`, `TestMegaDomainUnknownSignalsFailOpen`; evidence `.omo/qa/forge-autonomous-hunt/21-mega.txt`.
  Commit: `feat(server): mega-domain filter on feed intake`
  Recommended task executor category: `unspecified-high` -- decision logic + signals wiring.

- [x] 22. Discovery metrics with hashed keys
  References: `docs/forge-throughput-plan.md:55-59` (1.5 metrics), `db/schema.sql:1534-1544` (`autopilot_events`), `server/autopilot/autopilot.go` (event append pattern), todo 17 feed classes.
  Acceptance: per-source counters (candidates, dropped, promoted) + 7-day feed-to-engagement conversion recorded into `autopilot_events.details_json` daily; keys hashed (sha256 prefix), NEVER raw targets; a query helper (`server/discovery_metrics.go`) computes the two metrics from existing tables (`target_leases`, task statuses) without new tables.
  QA happy: `TestDiscoveryMetricsRecordHashed` -- raw domain absent from details_json, hashed present.
  QA failure: `TestConversionMetricZeroWithoutEngagement`, `TestMetricsKeysNeverRawAcrossAllSources` (sweep every source from todos 18-20); evidence `.omo/qa/forge-autonomous-hunt/22-metrics.txt`.
  Commit: `feat(server): discovery metrics with hashed target keys`
  Recommended task executor category: `unspecified-low` -- bounded aggregation over existing tables.

- [x] 23. Campaign scheduler: global slot budget + active-target cap
  References: `docs/forge-throughput-plan.md:66-77` (2.2 budget formula, conservative start), `server/goals.go:300` (`reconcileConcurrency`, called from `server/scheduler.go:65` and `server/server.go:449` -- NOT in manager.go), `server/feed.go:74-98` (intake point), `server/scheduler.go` (5s tick), `db/schema.sql` (`scheduler_state` key/value at :1091, `target_leases`, `autopilot_events`).
  Acceptance: `server/campaign_scheduler.go` with: global slots `W = min(FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS (default 4), floor((MemAvailable-FORGE_CAMPAIGN_MEMORY_RESERVE_MB default 4096)/FORGE_CAMPAIGN_P95_WORKER_MEMORY_MB when the p95 is measured, effectiveCPU*0.75)` -- when p95 memory is unmeasured, cap at 4 (never raise above 4 without a telemetry reading, per throughput plan 2.1); active-target limit `FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS` (default 2); admission gate: a feed target starts only when `active < limit && slots >= 1`; counters persisted in `scheduler_state` (so restart keeps the budget honest); slots released when a task terminates (reuse todo 13 hook). Coordination contract with the existing admission layers (explicit, not implicit): the campaign scheduler is the admission gate for CAMPAIGN-sourced tasks; `reconcileConcurrency` keeps governing the existing queue (worker slots per task), and the slot budget counts active TASKS x their worker factor (documented: actual concurrency = admitted targets x per-task workers; the conservative defaults keep this safe without p95 telemetry). Env name is `FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS` everywhere (no alias).
  QA happy: `TestCampaignSchedulerNeverExceedsLimits` -- admit 10 targets, assert <=2 active and <=4 slots at all sampled times.
  QA failure: `TestCampaignSchedulerReleasesSlotsOnTermination`, `TestCampaignSchedulerRestartKeepsBudget`; evidence `.omo/qa/forge-autonomous-hunt/23-scheduler.txt`.
  Commit: `feat(server): campaign scheduler with global slot budget and active-target cap`
  Recommended task executor category: `deep-low` -- concurrency invariant reasoned from tests, not guessed.

- [x] 24. 24/7 start jitter + burst policy (no work windows)
  References: `docs/forge-throughput-plan.md:84-89` (2.5 jitter ranges, NO work-window keys), `agent/behavior` (existing pacing but scheduler-level jitter is absent), `server/campaign_scheduler.go` (todo 23).
  Acceptance: uniform start desynchronisation between intake and engine start (`U(10,30s)` default, env-tunable `FORGE_AUTOPILOT_START_DELAY_SECONDS_MIN/MAX`); burst policy: at most 2 starts then pause 2-5 min (env `FORGE_AUTOPILOT_BURST_SIZE`, `FORGE_AUTOPILOT_BURST_PAUSE_SECONDS`); provider `Retry-After` (todo 25) always overrides the random delay; NO work-window keys or logic anywhere; jitter applies to feed intake AND re-discovery enqueue starts.
  QA happy: `TestCampaignStartJitterInRange` (sampled delays within bounds), `TestBurstPolicyPausesAdmission`.
  QA failure: `TestRetryAfterOverridesJitter`, `TestNoWorkWindowBlocking` (admission proceeds at simulated 03:00 local); evidence `.omo/qa/forge-autonomous-hunt/24-jitter.txt`.
  Commit: `feat(server): 24/7 campaign start jitter and burst policy`
  Recommended task executor category: `unspecified-high` -- timing logic with deterministic fake clocks.

- [x] 25. Provider quota/backoff circuit breaker
  References: `docs/forge-throughput-plan.md:79-83` (2.4 breaker rules), `server/recipe_layer.go` (429/Retry-After observation points), `agent/llmretry.go` (existing backoff pattern to mirror), `server/scheduler.go` (`scheduler_state` persistence).
  Acceptance: observe 429/Retry-After/exhausted-quota outcomes from recipe steps; per-provider counters persisted in `scheduler_state`; `FORGE_AUTOPILOT_RATE_LIMIT_THRESHOLD` (default 3) rate-limit events within `FORGE_AUTOPILOT_RATE_LIMIT_WINDOW_SECONDS` (default 600) -> provider paused for `FORGE_AUTOPILOT_PROVIDER_COOLDOWN_SECONDS` (default 900, or longer per Retry-After); while paused, campaign admission for that provider's targets is deferred (not dropped -- requeued); breaker state survives restart; hashed provider keys in logs.
  QA happy: `TestProviderBreakerPausesAfterThree429s` -- fake clock; third 429 pauses, fourth start deferred.
  QA failure: `TestRetryAfterExtendsCooldown`, `TestBreakerStatePersistsAcrossRestart`; evidence `.omo/qa/forge-autonomous-hunt/25-breaker.txt`.
  Commit: `feat(server): provider quota breaker with Retry-After backoff`
  Recommended task executor category: `unspecified-high` -- state machine + persistence.

- [x] 26. Campaign telemetry into autopilot_events
  References: `docs/forge-throughput-plan.md:91-99` (3.1 telemetry fields), `db/schema.sql:1534-1544`, `server/autopilot/autopilot.go` (EventLog), todo 23/24/25 counters.
  Acceptance: per task start record `queue_time, active_targets, leased_slots, requested/effective caps, delay, provider pressure, exit status` into `autopilot_events.details_json` (hashed target keys); a `GET /api/system/campaign/telemetry` (or extension of existing system stats endpoint) returns the scoreboard (active targets, slots, completed/hour, p50/p95 queue time, breaker states) without secrets; no new tables.
  QA happy: `TestCampaignTelemetryRowWrittenOnStart` (fields present, key hashed), `TestTelemetryEndpointNoSecrets`.
  QA failure: `TestTelemetryLimitsNeverExceeded` (assert recorded active<=limit and slots<=budget across a burst); evidence `.omo/qa/forge-autonomous-hunt/26-telemetry.txt`.
  Commit: `feat(server): campaign telemetry into autopilot_events`
  Recommended task executor category: `unspecified-low` -- recording + read endpoint.

- [x] 27. Egress gate: verify non-residential egress before campaign admission
  References: `traffic/traffic.go:317-344` (`SetUpstreamProxy`, `ValidateProxyURL`), `server/manager.go:472` (global proxy), `web/src/lib/types.ts:994-996` (existing proxy settings), `server/egress_probe` tool patterns, `docs/forge-throughput-plan.md` (residential-IP avoidance motivation), owner decision: NordVPN CLI tunnel is primary (no proxy configured on that path).
  Acceptance: `server/egress_gate.go`: setting `egress_gate` = `off|warn|enforce` (default `warn`, env `FORGE_EGRESS_GATE`); before campaign admission (feed intake with start + rediscovery enqueue), run the preflight: (1) direct probe `GET https://api.ipify.org?format=json` (bounded 5s, no retries); (2) when a global proxy is configured, a second probe through it; (3) when `FORGE_EGRESS_RESIDENTIAL_BASELINE` is set, compare the DIRECT probe IP against the baseline -- equal means the tunnel is DOWN and traffic would leak. `enforce` admission decision: REFUSE when direct == baseline (leak detected, regardless of other signals); otherwise REQUIRE one of: proxy configured AND effective (proxy IP != direct IP), OR `FORGE_EGRESS_TUNNEL_OK=1` (explicit operator attestation, recorded in an activity row `kind=egress_tunnel_ok`, re-verified every admission) -- this makes enforce mode work with the tunnel-primary path; `FORGE_EGRESS_ALLOW_DIRECT=1` admits (recorded `kind=egress_allow_direct`) only when proxy/tunnel absent; never overrides baseline-match REFUSE -- documented as the explicit last-resort off-ramp. `warn` records `kind=egress_warn` with the (hashed) IP and continues; `off` skips. Same proxy-vs-direct IP with a proxy configured -> warn ("proxy not effective"), not a refusal. Never logs a raw IP outside the hashed form. Honest scope, documented in code + docs: the gate prevents DIRECT residential egress and detects a down tunnel only when a residential baseline is configured (baseline is STRONGLY RECOMMENDED, near-required, for `enforce` -- without it enforce trusts the operator's `TUNNEL_OK` attestation); it does NOT classify an exit IP's ASN.
  QA happy: `TestEgressGateEnforceRequiresProxyOrTunnelAttestation` (no proxy, no TUNNEL_OK -> refuse; TUNNEL_OK=1 -> admit with recorded attestation), `TestEgressGateWarnContinuesWithRecord`.
  QA failure: `TestEgressGateRefusesOnBaselineMatch` (direct IP == baseline -> refuse even with TUNNEL_OK), `TestEgressGateDetectsIneffectiveProxy` (same IP both paths -> warn), `TestEgressGateOffSkipsProbe`; evidence `.omo/qa/forge-autonomous-hunt/27-egress.txt`.
  Commit: `feat(server): egress gate verifies non-residential egress before hunting`
  Recommended task executor category: `unspecified-high` -- network preflight + admission gating.

- [x] 28. NordVPN + egress operator documentation
  References: README Configuration section, `docs/repo-layout.md`, todo 27 gate semantics; NordVPN Linux CLI is the documented primary path (`nordvpn login` once, `nordvpn set killswitch on`, `nordvpn connect`; DNS-leak note: `nordvpn set dns 1.1.1.1` recommended).
  Acceptance: new `docs/egress-nordvpn.md` (and a README pointer): 3-command setup, kill switch, why the tunnel covers raw-socket tools while the SOCKS5 proxy setting covers only HTTP-ish paths, egress gate modes including the tunnel path (`FORGE_EGRESS_TUNNEL_OK=1` attestation + optional `FORGE_EGRESS_RESIDENTIAL_BASELINE` leak check), FORGE never manages the host VPN; no account secrets documented; config.example.json gains `egress_gate` entry with a comment.
  QA happy: `grep -n egress_gate README.md docs/egress-nordvpn.md` non-empty AND the section read-as-correct (commands verified against NordVPN CLI help pages, source cited in the doc); `markdownlint`-style check via existing web check unaffected.
  QA failure: any documented command that would break a fresh install (verified against NordVPN CLI help pages via context7/web docs -- cite the source in the doc); evidence `.omo/qa/forge-autonomous-hunt/28-docs.txt`.
  Commit: `docs: NordVPN tunnel setup and egress gate reference`
  Recommended task executor category: `writing` -- docs only.

- [x] 29. Campaign config keys + validation
  References: `config/config.go` (env/json precedence), `server/feed.go:20-26` (env keys pattern), `server/server_mgmt.go` (DB settings), `config.example.json`; keys introduced by todos 15-27.
  Acceptance: consolidate all new knobs into `config` or DB settings with documented defaults: `campaign_enabled`, `FORGE_CAMPAIGN_ENABLED`, `FORGE_REDISCOVERY_INTERVAL_MINUTES`, `FORGE_AUTOPILOT_GLOBAL_FANOUT_SLOTS`, `FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS`, `FORGE_CAMPAIGN_MEMORY_RESERVE_MB`, `FORGE_CAMPAIGN_P95_WORKER_MEMORY_MB`, `FORGE_AUTOPILOT_START_DELAY_SECONDS_{MIN,MAX}`, `FORGE_AUTOPILOT_BURST_SIZE`, `FORGE_AUTOPILOT_BURST_PAUSE_SECONDS`, `FORGE_AUTOPILOT_RATE_LIMIT_THRESHOLD`, `FORGE_AUTOPILOT_RATE_LIMIT_WINDOW_SECONDS`, `FORGE_AUTOPILOT_PROVIDER_COOLDOWN_SECONDS`, `FORGE_NVD_MAX_PAGES`, `FORGE_NEVER_START_APEXES`, `FORGE_EGRESS_GATE`, `FORGE_EGRESS_ALLOW_DIRECT`, `FORGE_EGRESS_TUNNEL_OK`, `FORGE_EGRESS_RESIDENTIAL_BASELINE` (masked/hashed at rest, never logged), `FORGE_RSS_FEEDS`, `FORGE_URLSCAN_API_KEY` (masked), `FORGE_CLOUD_DISCOVERY_INTERVAL_MINUTES`; validation rejects inverted ranges (min>max clamped/error, per existing behavior profile precedent); `config.example.json` updated; one validation test per inverted/invalid key family.
  QA happy: `TestCampaignConfigKeysParseAndValidate` (table-driven over defaults + env overrides).
  QA failure: `TestInvalidCampaignConfigsRejected` (negative slots, min>max delays, bad gate value); evidence `.omo/qa/forge-autonomous-hunt/29-config.txt`.
  Commit: `feat(config): campaign and egress configuration keys with validation`
  Recommended task executor category: `unspecified-high` -- config surface + example + tests.

- [x] 30. README + docs update for the real 7-phase ladder and campaign
  References: README (typed-goal, autopilot, feed, configuration sections), `docs/capability-program.md`, `docs/cairn-autonomy.md` (autonomy record), `docs/architecture.md` (ladder flow), todo outcomes 2-27.
  Acceptance: README documents: all 7 phases execute real deterministic work with `llm_calls=0` (phase -> recipe pack table), the no-LLM terminal path (report still produced), campaign loop mechanics (feed, re-discovery, 6 sources, cloud discovery, mega-domain rule, slot budget, jitter, kill switch), egress section; `docs/cairn-autonomy.md` gains a "campaign loop" subsection recording the new autonomy surface; claims match code (grep-verified), no invented knobs.
  QA happy: `grep -n "egress_gate\|campaign\|7 phase" README.md` returns the new sections AND each claim is read against a concrete code symbol (not grep-only); `go test ./...` still green (docs only).
  QA failure: any doc claim without a code symbol behind it -> reported and fixed in this todo; evidence `.omo/qa/forge-autonomous-hunt/30-docs.txt`.
  Commit: `docs: real 7-phase ladder, campaign loop and egress documentation`
  Recommended task executor category: `writing` -- docs only, verified against code.

- [x] 31. Live F3 pre-check: typed-goal run with all 7 real phases on an authorized target
  References: `server/typed_recon_test.go` (test-harness patterns), `.omo/qa/F3-typed.json` (prior evidence format), operator target list (AGENTS.md Targets), VPN must be up (todo 27 warn mode acceptable for this run).
  Acceptance: with the built binary and real Postgres: intake a literal target on the operator list; observe activity stream showing real tool steps for scope (authorization), recon, enumerate, vuln (nuclei), exploit (attack recipes on detected services), post (skipped or ran depending on foothold), report (artifact files + /api/report returns deterministic content); capture `.omo/qa/forge-autonomous-hunt/31-live-7phase.json` with per-phase events and `llm_calls=0` counts; document any phase that skipped (with reason) as expected outcome, not failure.
  QA happy: evidence file shows >=5 distinct tool executions across vuln/exploit phases and both report artifacts exist.
  QA failure: any phase "reached" with no tool steps where candidates existed -> todo reopened; evidence `.omo/qa/forge-autonomous-hunt/31-live.txt`.
  Commit: `test(server): live 7-phase typed-goal evidence`
  Recommended task executor category: `deep-low` -- real-surface verification with judgment on expected-vs-actual.

- [x] 32. Live F3 pre-check: no-LLM termination + campaign admission with egress gate
  References: todo 9, todo 23, todo 27; `server/typed_handoff_test.go` budget-exhausted patterns; `FORGE_EGRESS_GATE` env.
  Acceptance: run 1: `llm_budget_per_task=0` + no LLM profile + `egress_gate=warn`; intake a target; assert task reaches `done` with report artifact, terminal decision row, zero LLM calls, within a bounded time; run 2: `egress_gate=enforce` with no proxy -> campaign admission refused with remediation message; capture both to `.omo/qa/forge-autonomous-hunt/32-live-nollm.txt`.
  QA happy: task status done + report.md exists + no goroutine leak (server healthy after runs).
  QA failure: task stuck running past the bound -> todo 9 reopened with the stuck-state trace; evidence `.omo/qa/forge-autonomous-hunt/32-live.txt`.
  Commit: `test(server): live no-LLM termination and egress-gate evidence`
  Recommended task executor category: `deep-low` -- real-surface lifecycle proof.

- [x] 33. Full-suite verification pass (Go + web)
  References: AGENTS.md Commands, `go test -p 1 ./...`, `go vet ./...`, `gofmt -l .`, `go build ./cmd/forge`, `cd web && npm ci && npm run check && npm run test && npm run build:static`.
  Acceptance: all four Go commands exit 0 (focused on changed files first: server, db, agent, config, report); web check 0 errors/0 warnings, tests green, static build succeeds; any pre-existing failure is proven pre-existing on base commit before being reported separately.
  QA happy: `.omo/qa/forge-autonomous-hunt/33-fullsuite.txt` with command outputs.
  QA failure: any red suite -> the failing todo is reopened, never a weakened test; evidence same file.
  Commit: `test: full Go and web suite verification for autonomous hunt`
  Recommended task executor category: `quick` -- command runs + evidence capture.

- [x] 34. Structural self-check of this plan before handoff
  References: plan file `.omo/plans/forge-autonomous-hunt.md`; contract: every implementation row column-zero `- [ ] N.` with a nested `Recommended task executor category:` line; final-verifier rows `- [ ] F<n>.`; no prose bullet masquerading as a task.
  Acceptance: every todo row (1-43) matches the grammar and carries References/Acceptance/QA/Commit/category; F1-F4 rows match; `## Success criteria` maps every IS row to at least one todo + one QA scenario; `## TL;DR (For humans)` summarizes the real plan (written last).
  QA happy: grep-count: `^- \[ \] [0-9]+\.` equals 43, `^- \[ \] F[0-9]+\.` equals 4, every todo block contains `Recommended task executor category:`.
  QA failure: any missing field -> fixed before handoff; evidence `.omo/qa/forge-autonomous-hunt/34-selfcheck.txt`.
  Commit: `chore(plan): structural self-check of forge-autonomous-hunt`
  Recommended task executor category: `quick` -- mechanical audit of the plan artifact.

- [x] 35. Source/supply-chain audit: researched scanner wrapper + recipe pack
  References: competitive-gap P1 from the cloudflare/security-audit-skill comparison (`.omo/drafts/forge-autonomous-hunt.md` research ledger; external source is methodology only -- nothing is copied into agents); wrapper pattern to mirror: `server/cloudrecon_*.go` argv-only tool wrapping (`cloudenum_aws_capabilities.go` comment), recipe pack pattern `skills/recon-recipes/recipes/*.yaml`; `server/tools.go`-style registration; rule wiring like `agent/rules/nuclei-exposure-scan.yaml` (skill action -> recipe purpose).
  Acceptance: a RESEARCH pass first (recorded in `.omo/qa/forge-autonomous-hunt/35-research.md`) evaluates gitleaks/trufflehog (secrets), semgrep/opengrep (SAST), osv-scanner/trivy (deps/SBOM), syft (SBOM) -- licensing (must be usable, not vendored), packaging, output parsing -- then ONE new deterministic tool `source_audit` wrapping the chosen binaries argv-only (bounded output, timeout, ctx cancellation, no credential leak, failures recorded not retry-stormed) PLUS a `source-audit-recipes` pack (repo secret scan, lockfile CVE scan, IaC misconfig scan) PLUS a rule `source-audit-dispatch` gated on discovering a public repo/CI reference for the target. All steps `needs_llm: false`; results recorded as facts/findings with provenance; missing binaries -> skip with reason (same discipline as other packs). NO-GO is a defined outcome: if the research verdict is that no usable binary exists (licensing or parsing), the build portion is replaced by a skip-build deliverable -- the memo records the NO-GO with reasons and the QA happy becomes `TestSourceAuditMemoRecordsNoGo` (memo exists, no tool registered); that is an acceptable completion, mirroring todos 42/43.
  QA happy: GO branch: `TestSourceAuditRunsGitleaksOnRepo` -- temp git repo with a planted secret; tool step runs, one finding recorded, `llm_calls=0`; `TestSourceAuditSkipsWhenBinaryAbsent` (skip evidence, no crash). NO-GO branch (research verdict = no usable binary): `TestSourceAuditMemoRecordsNoGo` (memo exists, no tool registered; per acceptance).
  QA failure: `TestSourceAuditNoSecretInLogs` (planted secret value never appears in logs/activity), `TestSourceAuditTimeoutCancels`; evidence `.omo/qa/forge-autonomous-hunt/35-sourceaudit.txt`.
  Commit: `feat(server): source_audit tool and recipe pack for repo/supply-chain scanning`
  Recommended task executor category: `deep-low` -- external-tool research + trust-boundary parsing; research verdict gates the build.

- [x] 36. Multi-identity authorization differential tool
  References: competitive-gap P3 (cross-tenant/BOLA A/B diff); local precedents `server/bannercve.go`, `server/egressprobe.go` (deterministic tools with bounded I/O), recipe `skills/web-attack-recipes/recipes/api-idor-bola.yaml` (single-identity length diff to upgrade), credential facts (`credential_recipes`) for the second identity, `server/recipe_layer.go` (guard/canary).
  Acceptance: new deterministic tool `authz_diff` taking a recorded request + two credential identities: replays the request once per identity (transport proxy, canary guard), compares status + normalized body (length + sha256 + selective JSON key diff), emits a fact `{"identity_a": {...}, "identity_b": {...}, "differential": bool}` -- different-or-equal statuses/keys recorded as a candidate finding with both evidences; identical requests that return identical bodies produce a negative fact; a recipe `authz-differential.yaml` drives it over endpoints recorded with credential pairs; `needs_llm` handoff only for the final verdict; no more than N=20 requests per invocation (bounded). SAFETY CONSTRAINT (hard): only SAFE, idempotent methods are eligible for replay -- GET/HEAD/OPTIONS always; POST/PUT/DELETE/PATCH are NEVER replayed by this tool (the recording proxy stores no idempotency marker, so no PUT is ever provable -- treat no-marker as skip, PUT joins the never-replayed set; a future proxy change may revisit this) and are recorded as a skipped fact with reason `"unsafe method excluded from authz_diff"`; this is a non-negotiable boundary (double-submission of state-changing requests is a destructive op). KNOWN RESIDUAL (documented in the tool comment): replaying GET/HEAD/OPTIONS doubles side-effecting reads (hit counters, access logs) -- accepted for a read-differential tool, same honest-scope discipline as todo 27.
  QA happy: `TestAuthzDiffDetectsCrossTenantRead` -- fake server returns 200 for A and 200 for B with different tenant data; tool records differential finding; `llm_calls=0` on the tool path.
  QA failure: `TestAuthzDiffNegativeCase` (identical bodies -> negative fact, no finding), `TestAuthzDiffRefusesWithoutTwoIdentities`, `TestAuthzDiffExcludesUnsafeMethods` (a recorded POST or PUT is never replayed; skipped fact with reason recorded); evidence `.omo/qa/forge-autonomous-hunt/36-authzdiff.txt`.
  Commit: `feat(server): authz_diff multi-identity authorization differential tool`
  Recommended task executor category: `unspecified-high` -- new tool + recipe integration.

- [x] 37. Auth-protocol and browser-check recipe pack
  References: competitive-gap P2+P4; existing pieces `skills/web-attack-recipes/recipes/ssti-xxe-deser-jwt-cors.yaml` (jwt_tool wrapper), `skills/playwright-cli/` (browser automation skill), `skills/nuclei-templates/` (14 templates incl. CORS/missing-headers), `server/siteinspect.go` (bounded web checks), `agent/rules/web-url-fingerprint.yaml`.
  Acceptance: a new `auth-browser-recipes` pack with deterministic recipes: (a) cookie/session/header matrix tool `http_posture` (bounded GET over recorded endpoints reporting cookie flags, CORS reflection with credentials, clickjacking headers, HSTS); (b) JWT claim/alg checks extending the existing jwt recipe (alg confusion, no signature, missing expiry) via jwt_tool; (c) OAuth/SAML surface checks via nuclei custom templates (redirect_uri reflection, missing state/PKCE, SAML unsigned assertions) -- all `needs_llm: false` checks with an LLM verdict handoff; (d) browser-driven checks through `playwright-cli` for DOM XSS sinks on recorded reflected inputs, postMessage origins, credentialed CORS -- recorded as activity steps; missing binaries/browser -> skip with reason. Secret discipline (explicit): any cookies/tokens/session values captured in browser-run activity or recorded traffic are masked via `report.MaskSecrets` before they enter activity/evidence/facts -- same discipline as the existing portal-flow path.
  QA happy: `TestHTTPPostureReportsCookieAndCORSMatrix` -- fake server with insecure flags; matrix fact recorded, no LLM on check path; `TestJWTAlgConfusionDetected` (jwt_tool step flag parsed into a finding).
  QA failure: `TestBrowserChecksSkipWithoutPlaywright` (skip evidence), `TestHTTPPostureBoundedRequests` (<=N requests per host); evidence `.omo/qa/forge-autonomous-hunt/37-authbrowser.txt`.
  Commit: `feat(recipes): auth-protocol and browser-check recipe pack`
  Recommended task executor category: `unspecified-high` -- pack + one tool + templates.

- [x] 38. Verification & coverage discipline: verdicts, fingerprints, boundary x class ledger
  References: competitive-gap P6; `db/schema.sql` findings table, `report/assurance.go` (existing PoC gate), `server/finding_retests.go` (retest cycle, note its own `verdict` axis `reproduced/fixed/inconclusive`), `agent/tools.go:549` (`coverage.pct` emitted from `TaskCoverageWithSources`, asset-based denominator), `agent/planner.go:337` (hard-coded planner prompt reading `coverage.pct` -- must be updated in the same commit), `db/objective.go:139` (objective predicate counts findings by `status` -- must be updated in the same commit), `server/phase/phase.go` (gate pattern to reuse), `report/report.go` (rendering).
  Acceptance: (1) DB + API: findings gain a `verdict` axis (`confirmed`, `needs_validation`, `rejected`) defaulting to existing behavior, and a stable `fingerprint` (normalized title+asset+root-cause key) for dedupe across runs; the `verdict` axis is explicitly DISTINCT from `findings.status` (triage) and `finding_retests.verdict` (retest outcome) -- all three documented in `db/findings.go` comments; objective compatibility (mandatory): `db/objective.go` evaluation is updated so that `needs_validation` and `rejected` findings do NOT count toward the "confirmed finding per asset" predicate (only `verdict=confirmed` does, preserving today's default mapping where existing findings count as confirmed); the verdict filter is ADDITIVE to the existing predicate -- the current `status NOT IN ('false_positive','ignored','duplicate')` exclusion REMAINS in force (a `false_positive` finding with `verdict=confirmed` is still excluded; both filters must hold), covered by a new guard test `TestObjectiveExcludesFalsePositiveEvenWhenConfirmed`; (2) a boundary x attack-class coverage ledger table (task_id, boundary, class, status) seeded at scope phase and updated as phases complete -- an ADDITIVE output; `graph_overview.coverage.pct` KEEPS its asset-% semantics (no consumer break) and `agent/planner.go:337` prompt text is updated to reference both the asset-% and the new ledger; (3) a deterministic ledger validator (like the external skill's concept, self-authored) run at report phase; (4) the report renders `needs_validation` findings in their own section; zero new LLM calls in the ledger path; no weakening of existing assurance gate.
  QA happy: `TestVerdictDefaultsAndFingerprintDedupe` (same finding twice -> one row, one fingerprint), `TestCoverageLedgerSeededAtScope` (scope phase rows for target boundaries/classes), `TestLedgerValidatorFailsOnMissingClass`, `TestObjectiveExcludesNeedsValidation` (a needs_validation finding does NOT satisfy the per-asset predicate; a confirmed one does).
  QA failure: `TestNeedsValidationRenderedSeparately` (report section), `TestFingerprintStableAcrossRuns`, `TestCoveragePctSemanticsUnchanged` (asset-% still computed and emitted as before); evidence `.omo/qa/forge-autonomous-hunt/38-verification.txt`.
  Commit: `feat(server): finding verdicts, fingerprints and boundary coverage ledger`
  Recommended task executor category: `deep-low` -- schema change + cross-cutting objective/report/scope wiring.

- [x] 39. Research: business-logic / state-machine testing approaches
  References: competitive-gap P5 (state-machine skip/replay, check-then-act, numeric edges, fallback posture); recorded-flow replay exists in the recording proxy (`traffic/`).
  Acceptance: a research deliverable `.omo/qa/forge-autonomous-hunt/39-research.md` assessing: recorded-flow replay with bounded mutations, per-app state-machine scaffolding, whether any OSS tool fits (research only), and a concrete follow-up plan (recipe vs tool vs LLM-judgment) with effort band. NO build in this todo; do not vendor anything.
  QA happy: the deliverable names >=3 concrete techniques, each mapped to a FORGE insertion point (phase + executor).
  QA failure: no deliverable or unbuildable recommendation -> reported; evidence `.omo/qa/forge-autonomous-hunt/39-research.txt`.
  Commit: `docs(research): business-logic testing approach for FORGE`
  Recommended task executor category: `writing` -- research memo + follow-up plan.

- [x] 40. Research: LLM/agent-target testing
  References: competitive-gap P7 (indirect prompt injection, tool-arg injection, MCP identity, approval binding); FORGE's own agent surface (`guard/`, `intercept/`) as the dual-use motivation.
  Acceptance: a research deliverable `.omo/qa/forge-autonomous-hunt/40-research.md` assessing garak, PyRIT, promptfoo (research only, licensing/output-parsing) and a follow-up plan for an `llm_target_probe` tool/recipe pack scoped to pre-authorized targets. NO build; nothing vendored; no prompts copied from the external skill.
  QA happy: deliverable names the attack classes to cover and one concrete integration point per class.
  QA failure: no deliverable -> reported; evidence `.omo/qa/forge-autonomous-hunt/40-research.txt`.
  Commit: `docs(research): LLM-target testing approach for FORGE`
  Recommended task executor category: `writing` -- research memo + follow-up plan.

- [x] 41. Research: protocol/RPC depth (gRPC, GraphQL, queues, webhooks)
  References: competitive-gap P8 (gRPC reflection/authz, GraphQL introspection, topic isolation, webhook SSRF); `service-attack-recipes` port-level ceiling.
  Acceptance: a research deliverable `.omo/qa/forge-autonomous-hunt/41-research.md` assessing grpcurl, graphql introspection/authz checks, queue/webhook test patterns; follow-up plan for a `protocol-depth-recipes` pack. NO build; research only.
  QA happy: deliverable maps each protocol family to a phase + a deterministic-check sketch.
  QA failure: no deliverable -> reported; evidence `.omo/qa/forge-autonomous-hunt/41-research.txt`.
  Commit: `docs(research): gRPC/GraphQL/queue testing approach for FORGE`
  Recommended task executor category: `writing` -- research memo + follow-up plan.

- [x] 42. Research: memory-safety/binary, desktop/mobile, IPC feasibility
  References: competitive-gap P9 (needs target source/binaries FORGE does not obtain); `banner_cve` (version-only today), `report/cvss.go`.
  Acceptance: a research deliverable `.omo/qa/forge-autonomous-hunt/42-research.md` with a GO/NO-GO recommendation: under which acquisition model (source ingestion, binary fetch, bug-bounty assets) FORGE could meaningfully run memory-safety/desktop/mobile checks, what the first bounded slice would be, and the effort band. Expected recommendation may be NO-GO with reasons; that is an acceptable outcome.
  QA happy: deliverable states a decision + evidence for it.
  QA failure: no deliverable -> reported; evidence `.omo/qa/forge-autonomous-hunt/42-research.txt`.
  Commit: `docs(research): memory-safety and client-platform testing feasibility`
  Recommended task executor category: `writing` -- research memo.

- [x] 43. Research: resource-exhaustion / availability testing policy
  References: competitive-gap P17 (intentional gap); safe-autonomy posture (AGENTS.md, zero-approval autonomy) vs availability risk; `ssh_brute`/`egress_probe` existing bounds as precedent.
  Acceptance: a research deliverable `.omo/qa/forge-autonomous-hunt/43-research.md` defining: which bounded, opt-in availability checks could exist (timeout-based latency probes, quota-accounting checks -- never amplification/DoS), the config gate that would control them (default off, consistent with `allow_*` gate precedent), and a follow-up plan or an explicit recommendation to keep the gap. Expected outcome may be "keep the gap" with reasons; acceptable.
  QA happy: deliverable states a decision + the gate design or the no-go rationale.
  QA failure: no deliverable -> reported; evidence `.omo/qa/forge-autonomous-hunt/43-research.txt`.
  Commit: `docs(research): availability-testing policy for autonomous FORGE`
  Recommended task executor category: `writing` -- research memo.

- [x] 44. Wire typed post cleanup into the terminal path (follow-up of todo 5)
  References: `server/typed_post.go:70` (`runTypedPostCleanup` had no caller), `server/manager.go` terminal writers (`SetTaskStatusGuarded`), `scheduler_state` idempotency key.
  Acceptance: on done/cancelled/failed for a typed-ladder task with a foothold, run the cleanup pack once, asynchronously and bounded; idempotent via `cleanup:done:<taskID>`; no second status writer; planner-path cleanup untouched.
  QA: `TestTypedPostCleanupRunsOnTermination`, `TestTypedPostCleanupIdempotent`, `TestTypedPostCleanupSkippedWithoutFoothold` green.
  Commit: `aae3f81d`
  Recommended task executor category: `deep-low`

- [x] 45. Wire discovery metrics into the real feed/source paths (follow-up of todo 22)
  References: `server/discovery_metrics.go` had test-only callers; `server/feed.go` `processFeedOnce`; `server/feed_sources.go` `feedSourcesPass`; campaign telemetry endpoint.
  Acceptance: per-admission/drop/promotion metrics are recorded on real feed ticks with hashed targets; per-source counters recorded after each source pass; telemetry exposes the 7-day conversion; no raw targets.
  QA: `TestDiscoveryMetricsRecordedFromRealFeedAdmission`, `TestTelemetryIncludesDiscoveryConversion` green.
  Commit: `aae3f81d`
  Recommended task executor category: `deep-low`

- [x] 46. Skip unusable recipes and report missing binaries honestly (follow-up of todos 3 and 4)
  References: `server/typed_exploit.go` recipe selection; `agent/recipes/run.go` step status; `server/typed_vuln.go`/`typed_enumerate.go` evidence.
  Acceptance: recipes with missing vars are skipped (never abort the ladder); a step whose pipeline masked a missing binary (`command not found`) is recorded as skipped/error with `binary_missing`, never `ok`; tests seed vuln candidates deterministically and pass with a real Postgres.
  QA: `TestTypedExploitSkipsUnusableRecipeAndContinues`, `TestTypedExploitServiceOnlyDoesNotBlock`, `TestRecipeStepMissingBinaryIsError`, `TestVulnMissingBinaryNotReportedOK`, `TestEnumerateMissingBinaryNotReportedOK` green.
  Commit: `ef04ac21`, `4343d9a3`
  Recommended task executor category: `deep-low`

- [x] 47. Refresh live 7-phase and full-suite evidence after the fixes
  References: `.omo/qa/forge-autonomous-hunt/31-live-7phase.json`, `31-live.txt`, `33-fullsuite.txt`.
  Acceptance: local 7-phase run captures a numeric `llm_calls` per phase (0, not null) and either >=5 vuln/exploit tool executions or an explicit corrected shortfall; missing-binary steps appear as skipped/error, never `ok`; canonical clean-env full-suite output (exit 0) is appended with a dated heading.
  QA: evidence files contain the new run and the clean-env suite output; no claim of external/VPN traffic.
  Commit: `test: refresh live 7-phase and full-suite evidence`
  Recommended task executor category: `deep-low`

- [x] 48. Repair plan success-criteria mapping and todo 1 QA text
  References: plan `## Success criteria`, todo 1 QA line.
  Acceptance: IS-2 maps todos 9 and 12; todo 1 QA text no longer contradicts the out-of-scope stale-branch note; follow-up rows 44-48 recorded.
  QA: read-back of the plan sections.
  Commit: plan-only orchestrator edit (no product commit)
  Recommended task executor category: `quick`

## Final verification wave
- [x] F1. Plan compliance audit -- every todo 1-43 implemented, every acceptance criterion met, no scope creep, Must-NOT-Have respected (no Python, no SQLite, no subprocess isolation, no approval gates, no work windows, references/ untouched, no cloudflare/security-audit-skill content copied into agents). Evidence: `.omo/qa/forge-autonomous-hunt/F1-compliance.md`.
- [x] F2. Code quality review -- gofmt/vet/build clean, no weakened tests, no secrets in logs (hashed keys everywhere), protected-files digest intact or updated in the same commit. Evidence: `.omo/qa/forge-autonomous-hunt/F2-quality.txt`.
- [x] F3. Real manual QA -- live typed-goal run with real tool steps in all 7 phases on an authorized target (VPN up), live no-LLM termination run, egress gate enforce/warn behavior, campaign admission with limits, report artifacts served via /api/report; visual check of the report tab. Evidence: `.omo/qa/forge-autonomous-hunt/F3-*.txt|json`. RESULT: operator-owned LAN self-target (`http://192.168.18.230:19880/`, non-loopback) with NordVPN connected; all 7 phases done, numeric llm_calls=0, `ffuf` and `nuclei` both executed ok (no binary_missing), report artifacts + `/api/report` md/html byte-identical, no third-party traffic. Evidence: `.omo/qa/forge-autonomous-hunt/F3-self-target.txt` + `31-live-7phase.json` (commit `03242198`). Residual: 4 vuln/exploit steps vs the QA-happy 5 for a single-port URL goal; nuclei matches were not persisted as findings (pre-existing report behavior).
- [x] F4. Ideal-state fidelity -- IS-1..IS-5 each proven by at least one evidence row from todos 1-43; a shortfall becomes new `- [ ] N.` rows, never a note. Evidence: `.omo/qa/forge-autonomous-hunt/F4-fidelity.md`.

## Commit strategy
- One commit per todo on `main` (after todo 1's merge), conventional messages as written per todo.
- Test and implementation land in the SAME commit per todo (repo convention: behaviour changes need tests).
- No commits touching `references/`, `policy/protected-files.sha256` (except the mandated digest update if `.agents/STATE.md` changes), or unrelated refactors.
- Final `style: gofmt` commit only if `gofmt -l` is non-empty after the last todo.

## Success criteria
| IS row | Delivered by | Proving QA | Evidence |
|---|---|---|---|
| IS-1 all 7 phases real, llm_calls=0 | todos 2,3,4,5,6,7,10,11 + 46 + competitive-gap builds 35-38 | 3-7 QA happy/failure + 35-38 QA + todo 31 live run | `.omo/qa/forge-autonomous-hunt/3..7,31,35..38` |
| IS-2 hunt forever | todos 9,12,13,14,15,16,18,19,20,21,23,24,25,45 | 13-26 QA + todo 32 | `.omo/qa/forge-autonomous-hunt/13..26,32` |
| IS-3 main single source | todo 1 | todo 1 QA | `.omo/qa/forge-autonomous-hunt/1-merge.txt` |
| IS-4 safety invariants + egress | todos 5,10,17,22,27,28,44 | 27 QA + F3 egress checks | `.omo/qa/forge-autonomous-hunt/27,F3` |
| IS-5 machine-checked proof | todos 33,34,47,48 + F1-F4 | F1-F4 all approve | `.omo/qa/forge-autonomous-hunt/F*` |
