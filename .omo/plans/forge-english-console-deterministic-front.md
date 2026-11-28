# forge-english-console-deterministic-front - Work Plan

## TL;DR (For humans)

You get one console that feels like one product: every string, log line, agent name, tool description, report, and notification is English; the LLM settings page shows every provider your machine actually has -- HTTP profiles and local CLIs (codex, agy, claude, opencode, arkcli, ...) -- with unready ones grayed out and duplicates impossible; MCP servers show live tool counts and discover their tools the moment you enable them; the skills library lists the 32 shipped packs with working per-agent visibility; feed tasks are named after their target instead of "feed"; the favicon is FORGE's. Under the hood, everything we already coded gets wired in: the phase machine, autopilot scheduler, and the 8 free OSINT connectors stop being test-only dead code and become the deterministic front-end -- a typed goal (IP/domain) runs classify -> PTR/DNS + connectors -> TCP scan -> UDP scan -> service/banner enum -> web fingerprint -> nuclei, all with zero LLM calls and full stealth (human pacing, jitter, browser-realistic traffic, sequential never-bursty scans); the LLM with all its tools and skills takes over only after the ladder. And the repo stops shipping junk: stale stubs, local feed caches, backslash-named temp dirs, and Chinese/Korean docs get cleaned.

What it will NOT do: no new dependencies, no recipes UI, no paid services, no changes under `references/`, no touching the gitignored Python tree, no engine rewrite for non-typed goals, no redesign of the whole app (only consistency).

Effort: XL (38 implementation todos + 4 final verifiers). Risk: medium-high -- the engine path for typed goals and the locale removal are the risky parts; both are gated by tests before anything else ships.

## Scope

### Affected user and ideal state

**Affected user:** Bryan (the operator) -- drives FORGE from the dashboard, drops targets, watches the ladder run, and trusts that traffic stays stealthy. Secondary: the downstream worker agent that executes this plan with zero interview context.

Ideal state (IS) rows:
- IS-1 English-only: every UI string, agent name, log line, error, tool description, report heading, and notification body is English; no ko/zh/ja/es locales shipped.
- IS-2 LLM page lists every provider: HTTP profiles + local agent CLIs with live readiness; unavailable adapters grayed with remediation; functionally identical profiles can never duplicate.
- IS-3 Deterministic front-end: a typed goal runs the fixed ladder with zero LLM calls, branching on results; the LLM enters only after the ladder or on a needs_llm handoff; every ladder step is paced, jittered, and human-like -- sequential, never bursty.
- IS-4 Coded modules are wired: phase machine, autopilot, connectors, cloudrecon, CLI adapters all have live callers (or are retired with a recorded reason).
- IS-5 MCP servers show live tools + status; enabling a server discovers its tools.
- IS-6 Skills library shows the 32 shipped packs; per-agent visibility works end-to-end.
- IS-7 Task names are descriptive (`137.132.21.12 -- recon`), never a bare "feed".
- IS-8 FORGE favicon; the console follows one design system (one font, one accent, consistent patterns and flows).
- IS-9 Repo is clean: no tracked local junk, no backslash dirs, no stale stubs, English README.
- IS-10 No regression: `go build`/`go vet`/full Go suite, `npm run check`/`test`/`build:static` green; policy gate green.

GAP rows (difference from today, each with its reason) -- all verified 2026-10-30 via code + live instance at 127.0.0.1:8787:
- GAP-1 (->IS-1): built-in agent names/descriptions seeded Chinese (`db/db.go:200-221`, `server/finding_retests.go:235-236`); raw `a.name` renders on `web/src/app/(main)/system/mcp/page.tsx:412`, `system/skills/page.tsx:1127,1320`, `system/tools/page.tsx:895`; CJK tool descriptions (`server/orchestration.go`, `server/platform_tools.go`, `traffic/traffic.go`, `agent/tools.go`); CJK terminal/cancel reasons (`agent/terminalreason.go`, `agent/cancelcause.go`), goals wait reasons, guard block reasons; Korean static report headings (`report/findings.go`, `report/report.go`); Korean-only notify bodies (`notify/`); `web/messages/{ko,zh,ja,es}.json`; `web/src/config/app-config.ts` title.
- GAP-2 (->IS-2): `/api/llm/profiles` returns DB rows only (live: 2 profiles); `/api/system/cli/discover` (live: 15 CLIs; agy present-but-unverifiable, arkcli present-not-adapted, claude/codex present) has no frontend consumer; AutoProvision (`server/provider_autoprovision.go`) skips when profiles exist; no unique fingerprint -- manual duplicates allowed; CLI-profile cards show "no key" and kind is hidden; ProfileSheet edit can clobber kind->http.
- GAP-3 (->IS-3): `createGoals` runs an LLM call before the rule layer, ungated by `llm_budget_per_task`; `tool`-action rules are executed by LLM workers; nmap TCP recipe gated on `target-authorization-confirmed` which intake never grants; no UDP coverage anywhere; recipe packs with no dispatching rule; frontier claim ignores `depends_on`; planner emits up to 4 LLM intents/round; workers spawn unconditionally.
- GAP-4 (->IS-4): `server/phase/`, `server/autopilot/`, `server/connectors/` (8 connectors) imported only by tests + db plumbing; `server/cloudrecon_*` unregistered; arkcli/agy/kiro-cli adapter gaps; `server/commands.go` backend survives its removed UI.
- GAP-5 (->IS-5): MCP discovery fires only on add(new+enabled)/refresh/startup -- enabling via toggle does NOT discover (live: ScopeSentry enabled but "No tools discovered yet"); discovery errors only logged; seeds ship disabled.
- GAP-6 (->IS-6): live `GET /api/skills` returns `{"skills":[]}` though 32 packs exist on disk -- skillDir resolution from the dist runtime.
- GAP-7 (->IS-7): `server/feed.go:123` hardcodes `Name:"feed"`.
- GAP-8 (->IS-8): favicon is a template artifact; new surfaces need consistent styling.
- GAP-9 (->IS-9): `imports/*.local.json` (no ignore rule matches), `\tmp\pytest-of-bryan\*` backslash dirs, root `nuclei-templates/helpers/` stub, `forge_toolkit.egg-info/`, `reports/`, `logs/`, loose root docs, Chinese README, Korean `detections/README.ko.md`, CJK `.gitignore` comments.
- GAP-10 (->IS-10): `check:i18n` baseline is `ko.json`; `*_localized_test.go` assert 4-language catalogs; `server/testdata/nonascii_log_baseline.txt` still holds CJK lines.

### Must have
- Wire the unwired: connectors + cloudrecon registered as deterministic tools with live callers; phase machine + autopilot drive typed goals; depends_on honored at claim; MCP discovers on enable; skills listed from the shipped packs; arkcli adapted or retired, agy verifiable, kiro-cli in the UI; commands backend wired or retired.
- English-only console: locales dropped, switcher removed, agent seeds English, all user-facing CJK literals translated, ratchet burned to zero, checker baseline en, README/docs/.gitignore English.
- LLM profiles: adapter list fed by `/api/system/cli/discover`, grayed unavailable, dedup fingerprint with refuse-on-save + merge-existing, kind surfaced, CLI-edit clobber fixed, agy probe verification.
- Deterministic front-end ON phase/autopilot with the owner's ladder (classify -> PTR/DNS + connectors -> TCP -> UDP -> service/banner -> web fingerprint -> nuclei -> LLM), OPSEC-first (sequential, paced, jittered, browser-realistic, noise-rated so passive work orders first), and SSE/activity progress per step.
- MCP status UI, skills library UI + visibility, `<target> -- <goal-kind>` task naming, FORGE favicon.
- Repo hygiene cleanup.
- UI/UX consistency pass over existing + new surfaces incl. ladder progress view.

### Must NOT have
- No new third-party Go/npm dependencies (stdlib + already-installed packages only).
- No edits under `references/`, `LICENSE`, `NOTICE`, `AGENTS.md`, or `policy/protected-files.sha256` (README edits must not require a manifest change -- verify; if they do, stop and flag).
- Do NOT touch the gitignored `forge/` Python tree, `data/`, `logs/`, `extract/`, or any `.local` runtime file beyond removing it from tracking.
- Do NOT rewrite the event-driven engine for non-typed goals; the phase path is additive for ip/domain/url goals only.
- Do NOT disable or weaken the existing OPSEC stack (behavior pacing, HTTP realism, canary/honeypot/tripwire guards) -- the ladder must run THROUGH it.
- Do NOT remove the task sessions tab, task-scoped chat API, or transcript/activity views.
- Do NOT weaken or delete tests to make the build pass; update tests only to reflect the approved English-only and wiring changes.
- No recipes UI (recipes stay YAML; noted for owner as optional follow-up).
- No paid/API-keyed connector becomes required -- keyed connectors are inert no-ops that report "not configured".

## Verification strategy
- Backend: `go build ./...`, `go vet ./...`, `go test -p 1 ./...` green; focused suites per package (`server`, `db`, `agent`, `config`, `enrich`); live curls against the running instance (127.0.0.1:8787) for profiles/adapter list, skills list, MCP tool discovery, task naming, and a seeded typed-goal run asserting `llm_calls=0` through the ladder phases (activity rows carry `decision_source=rule|recipe`).
- Frontend: `npm run check` (0 errors; warnings must not grow above 124), `npm run test`, `npm run build:static`, rewritten `npm run check:i18n` green; visual-qa screenshots per touched page (light/dark, desktop) via the visual-qa skill.
- English gate: `grep`-based CJK scan over user-facing strings (web/src, server/agent/db/guard/traffic/report/notify literals) returns nothing; `TestLogLinesAreASCII` passes with an empty baseline.
- Policy gate: `bash scripts/verify-protected-files.sh` exits 0 (only if README/.gitignore edits are outside the manifest -- verify before editing).

## Execution strategy
Seven waves, in order. Within a wave, independent todos may run in parallel; later waves depend on earlier. Owner instruction: all work inline, no subagents, except the read-only reviewer passes.

- **Wave 0 (wire-or-retire):** todos 1-8. Foundation for Waves 3-4.
- **Wave 1 (English-only):** todos 9-16. Independent of Wave 0.
- **Wave 2 (LLM profiles):** todos 17-20.
- **Wave 3 (MCP/skills/naming/favicon):** todos 21-24. 21<-5, 22<-6.
- **Wave 4 (deterministic front-end):** todos 25-31. 25<-3, 26<-1, 30<-3.
- **Wave 5 (hygiene):** todos 32-34. Independent.
- **Wave 6 (UX consistency):** todos 35-38. 36<-17,21,22,31.
- **Final verification wave:** F1-F4, after all todos, in parallel, ALL must approve.

Dependency matrix: 1<-none . 2<-none . 3<-none . 4<-none . 5<-none . 6<-none . 7<-none . 8<-none . 9<-none . 10<-9 . 11<-none . 12<-11 . 13<-none . 14<-13 . 15<-9 . 16<-15 . 17<-none . 18<-none . 19<-none . 20<-none . 21<-5 . 22<-6 . 23<-none . 24<-none . 25<-3 . 26<-1 . 27<-26 . 28<-27 . 29<-27,28 . 30<-3 . 31<-25,26,27,28 . 32<-none . 33<-none . 34<-none . 35<-none . 36<-17,21,22,31 . 37<-36 . 38<-35,36,37.

## Todos

### Wave 0 -- wire-or-retire sweep

- [x] 1. Register the 8 OSINT connectors as deterministic tools with live callers
  - References: `server/connectors/{connector.go,crtsh.go,wayback.go,commoncrawl.go,urlscan.go,github.go,gitlab.go,shodan.go}`; wiring pattern `server/corpus_search_wiring.go` + `server/corpus_search.go`; tool registry used by `agent/tools.go`.
  - Acceptance criteria: each connector is registered in the built-in tool registry (name like `connector_crtsh`), returns deterministic structured results, honors a 1 rps per-connector rate limit + jitter + 60s result cache, respects `FORGE_*_API_KEY` gating (keyed connectors = inert no-op "not configured" without a key), and every registration is proven by a test that resolves the tool through the registry.
  - QA (happy): `go test ./server -run Connector` green; `curl /api/...tools` (registry list endpoint) shows the connector names. Evidence: `.omo/qa/1-connectors.txt`.
  - QA (failure): call `connector_shodan` with no key -> typed "not configured" refusal, no network call. Evidence: `.omo/qa/1-connectors-neg.txt`.
  - Commit: `feat(connectors): register OSINT connectors as deterministic tools`.
  - Recommended task executor category: unspecified-high.

- [x] 2. Register cloudrecon helpers as tools, or retire them with a recorded reason
  - References: `server/cloudrecon_{bucket,dns,leak,ranges}.go` (+ `_test.go`); `server/cloudcap_registry.go` for the registry style.
  - Acceptance criteria: each cloudrecon helper (bucket/dns/leak/ranges) is either registered in the tool registry with a live caller (a rule or recipe that can invoke it) or deleted together with its tests and a one-line retirement note in the commit message.
  - QA (happy): `go test ./server -run CloudRecon` green and the registry resolves the registered names (or `grep -rn cloudrecon server/` shows only removed/reason). Evidence: `.omo/qa/2-cloudrecon.txt`.
  - QA (failure): a registered tool with no live caller fails the wiring test. Evidence: `.omo/qa/2-cloudrecon-neg.txt`.
  - Commit: `feat(cloudrecon): register passive cloud helpers as tools`.
  - Recommended task executor category: quick.

- [x] 3. Wire the phase machine + autopilot into the engine for typed goals
  - References: `server/phase/` (phases 0-6, `phase.NewEngine(store)`), `server/autopilot/` (`New(engine, runner, log, opts)`), `db/phase_store.go` (`var _ phase.Store = (*DB)(nil)`), `db/autopilot_events.go`; entry points `server/intake.go`, `server/goals.go` (`startTaskEngine`), `server/engine.go`.
  - Acceptance criteria: when a task's goal classifies as ip/domain/url (see todo 25), `startTaskEngine` creates a persisted phase row and hands scheduling to the autopilot cycle instead of the immediate planner path; non-typed goals keep the existing engine flow byte-for-byte; autopilot appends events via `db.Append`; a kill/resume test proves phase progress persists and resumes. No LLM call happens before the first phase step completes.
  - QA (happy): `go test ./server -run Phase` green; a seeded typed-goal task has `phase_store` rows advancing. Evidence: `.omo/qa/3-phase.txt`.
  - QA (failure): a free-text goal runs the OLD flow (planner) with no phase rows -- behavior unchanged. Evidence: `.omo/qa/3-phase-neg.txt`.
  - Commit: `feat(engine): drive typed goals through the phase machine and autopilot`.
  - Recommended task executor category: deep-low (engine path change; decisions settle-able from the code read).

- [x] 4. Honor depends_on at claim time
  - References: `db/exploration.go` (`Frontier` SQL, noise/priority/id ordering) and `server/engine.go` (`claimNext`); display-only dependency logic in `agent/planner_order.go` (`OrderIntents`).
  - Acceptance criteria: the claim query excludes intents whose `depends_on` intent ids are not yet terminal; a table test proves a dependent intent is not claimable until its prerequisite resolves, then becomes claimable.
  - QA (happy): `go test ./server -run Claim` (or db frontier test) green. Evidence: `.omo/qa/4-claim.txt`.
  - QA (failure): a claim attempt on a dependent intent returns nothing (worker idles) -- no double-claim. Evidence: `.omo/qa/4-claim-neg.txt`.
  - Commit: `fix(db): respect depends_on when claiming frontier intents`.
  - Recommended task executor category: quick.

- [x] 5. MCP: discover tools when a server is toggled enabled + surface discovery errors
  - References: `server/mcpdiscover.go` (`discoverAndCacheMCP`, startup `discoverEmptyMCPsOnStartup`), `server/server_mgmt.go` (`pgSaveMCP` -- isNew-only discovery ~line 946-961, `pgRefreshMCP`), `db/config.go` MCP store.
  - Acceptance criteria: `pgSaveMCP` triggers discovery whenever `enabled` transitions false->true (not only on add); each MCP server row gains a status field (ok / error with message / unknown) populated by discovery; errors are returned to the UI instead of only logged; the existing refresh endpoint reuses the same path. Generalize the `sync_scopesentry` special case into this generic status.
  - QA (happy): enable ScopeSentry via API toggle -> tools appear or a readable error shows on the card. Evidence: `.omo/qa/5-mcp.json`.
  - QA (failure): a server with a broken command shows status=error with the actual message; no crash. Evidence: `.omo/qa/5-mcp-neg.json`.
  - Commit: `feat(mcp): discover tools on enable and surface server status`.
  - Recommended task executor category: unspecified-high.

- [x] 6. Fix skill-dir resolution so the shipped packs are listed
  - References: `server/server.go` skillDir init; skills listing handler (`fsListSkills`); live evidence: `GET /api/skills` -> `{"skills":[]}` while `skills/` has 32 packs; runtime data dir `dist/amd64/data/`.
  - Acceptance criteria: skillDir resolves relative to the config/data root (or an explicit config key), falling back to the repo `skills/` dir; `GET /api/skills` returns all 32 shipped packs with name/description/visibility; the skills page renders them.
  - QA (happy): `go test ./server -run Skill` green + live `curl /api/skills` lists 32 packs. Evidence: `.omo/qa/6-skills.json`.
  - QA (failure): running the binary from a different cwd still lists the packs (no cwd dependence). Evidence: `.omo/qa/6-skills-neg.txt`.
  - Commit: `fix(skills): resolve the skill library path independent of cwd`.
  - Recommended task executor category: unspecified-high.

- [x] 7. CLI adapters: arkcli, agy, kiro-cli
  - References: `agent/cli/spec.go` (adapterSpecs), `agent/cli/readiness.go` (`checkStatus` covers codex/claude/opencode/copilot only), `agent/cli/probe.go`, `server/server_mgmt.go` (`pgCliDiscover`), `web/src/components/llm/provider-guide-state.ts` (UI adapter list -- kiro-cli missing).
  - Acceptance criteria: agy gets a status/probe verifier so a probed agy reaches `verified=true` and passes the provider gate (`agent/provider.go` CheckUsable path); arkcli gets an adapter spec OR is surfaced in the UI as "installed but not adapted" with that exact reason (owner-visible, not silent); kiro-cli is added to the UI provider-guide list to match the backend spec.
  - QA (happy): `go test ./agent/cli -run 'Agy|Spec'` green; `curl /api/system/cli/discover?deep=1` shows agy verified after probe. Evidence: `.omo/qa/7-cli.json`.
  - QA (failure): unprobed agy stays `needs_probe` and is not dispatch-ready. Evidence: `.omo/qa/7-cli-neg.txt`.
  - Commit: `feat(cli): verify agy by probe, adapt arkcli, expose kiro-cli in the UI`.
  - Recommended task executor category: unspecified-high.

- [x] 8. Retire or wire the orphaned commands backend
  - References: `server/commands.go`; UI page was removed in the ioc plan (no `web/src/app/(main)/function/commands/`); route registration in `server/server.go`.
  - Acceptance criteria: either the commands API has a live consumer again (no plan for one) or the routes + handler + tests are deleted with a retirement note in the commit message; `grep -rn "/api/commands" web/src server/` returns nothing.
  - QA (happy): `go test ./server -run Commands` no longer exists; `go build ./...` green. Evidence: `.omo/qa/8-commands.txt`.
  - QA (failure): a stale route hit returns 404 cleanly, no handler panic. Evidence: `.omo/qa/8-commands-neg.txt`.
  - Commit: `refactor(server): remove the orphaned commands backend`.
  - Recommended task executor category: quick.

### Wave 1 -- English-only console

- [x] 9. Drop non-English locales and the language switcher; force English
  - References: `web/src/i18n/config.ts` (LOCALES, DEFAULT_LOCALE, LOCALE_LABELS), `web/src/i18n/locale-store.ts`, settings page language section, `web/messages/{ko,zh,ja,es}.json`, `next.config.mjs`.
  - Acceptance criteria: `LOCALES = ["en"]`; the language switcher UI is removed from the settings page; non-en message files deleted; `resolveLocale()` always returns "en"; backend `output_language` setting is pinned to "en" (PUT with another value -> 400, same contract as `output_language_test.go`).
  - QA (happy): `npm run build:static` 0; settings page has no language picker; browser title + all visible strings English. Evidence: `.omo/qa/9-locale.png`.
  - QA (failure): `PUT /api/settings {"output_language":"ko"}` -> 400. Evidence: `.omo/qa/9-locale-neg.txt`.
  - Commit: `refactor(i18n): English-only UI, drop non-English locales`.
  - Recommended task executor category: visual-engineering.

- [x] 10. Rewrite the i18n key checker to an English baseline
  - References: `web/src/scripts/{i18n-keys.ts,check-i18n-keys.ts,extract-i18n.ts}` (baseline currently `messages/ko.json`); `web/package.json` (`check:i18n`).
  - Acceptance criteria: checker compares `messages/en.json` against extracted keys only; extractor no longer scans for Han-only strings; `npm run check:i18n` green.
  - QA (happy): run `npm run check:i18n`, capture exit 0. Evidence: `.omo/qa/10-i18n.txt`.
  - QA (failure): temporarily add a stray key to a component -> checker exits non-zero, then revert. Evidence: `.omo/qa/10-i18n-neg.txt`.
  - Commit: `chore(i18n): english-only key checking`.
  - Recommended task executor category: quick.

- [x] 11. Reseed built-in agent names, descriptions, and prompt vars in English
  - References: `db/db.go:196-222` (`builtinAgents`), `server/finding_retests.go:235-236` (retester seed), reporter seed (`server/reporter_seed_localized_test.go` for current behavior).
  - Acceptance criteria: names become: goals=Goal Decomposer, planner=Planner, mainagent=Operator Console, worker=Executor, auto=Platform Assistant, pentest=Solo Pentest, retester=Vulnerability Retest (reporter already English); descriptions + prompt-var labels/examples translated to English; `ON CONFLICT DO UPDATE` propagates to existing DBs; `GET /api/agents` returns English.
  - QA (happy): `go test ./db ./server -run 'Seed|Agent'` green; live `curl /api/agents` shows English names. Evidence: `.omo/qa/11-agents.json`.
  - QA (failure): restart against the existing DB -> names updated (idempotent reseed), user-created agents untouched. Evidence: `.omo/qa/11-agents-neg.txt`.
  - Commit: `feat(db): english built-in agent seeds`.
  - Recommended task executor category: quick.

- [x] 12. Fix raw agent-name renders on exposure lists
  - References: `web/src/app/(main)/system/mcp/page.tsx:412`, `system/skills/page.tsx:1127,1320`, `system/tools/page.tsx:895` (raw `a.name`); helper `web/src/lib/agent-i18n.ts` (`useAgentLabels`).
  - Acceptance criteria: every agent name on those pages renders through `useAgentLabels` (or the now-English DB value); no Chinese names visible with locale en.
  - QA (happy): browser: MCP exposure scope, skills visibility, tools agent lists show English names; screenshot. Evidence: `.omo/qa/12-names.png`.
  - QA (failure): grep for remaining raw `.name` renders on those pages returns none. Evidence: `.omo/qa/12-names-neg.txt`.
  - Commit: `fix(web): use localized agent labels on exposure lists`.
  - Recommended task executor category: quick.

- [x] 13. Translate remaining CJK user-facing literals to English
  - References: `server/orchestration.go`, `server/platform_tools.go`, `traffic/traffic.go`, `agent/tools.go` (tool descriptions); `agent/terminalreason.go`, `agent/cancelcause.go`, `server/goals.go` (wait reasons), `guard/guard.go` (block reasons); `report/findings.go`, `report/report.go` (static headings); `notify/*` (body templates -- labels already localized).
  - Acceptance criteria: every CJK string literal reachable by a user (API payload, SSE/activity, log, report, notification) is replaced with English; LLM-only prompt internals may remain but are out of the ratchet; `grep` over the listed dirs shows no CJK in user-facing strings; notification bodies render English regardless of language setting.
  - QA (happy): `go test ./server ./report ./notify ./traffic ./guard` green; a generated report + notification contain no CJK. Evidence: `.omo/qa/13-english.txt`.
  - QA (failure): the CJK grep scan (scripted per file list) returns zero matches. Evidence: `.omo/qa/13-english-neg.txt`.
  - Commit: `refactor(i18n): english user-facing strings across tool/engine/report/notify`.
  - Recommended task executor category: unspecified-high (wide but mechanical sweep).

- [x] 14. Burn the non-ASCII log ratchet to zero and update localized tests
  - References: `server/testdata/nonascii_log_baseline.txt` (~155 CJK lines across 18 files per NEXT.md), `server/ascii_logs_test.go` (`TestLogLinesAreASCII`), `*_localized_test.go` catalog tests (`server/errmsg_i18n_test.go`, `config/msg_i18n_test.go`, `intercept/label_i18n_test.go`).
  - Acceptance criteria: baseline file becomes empty (or the test asserts no CJK log lines directly); catalog tests updated to English-only expectations; `TestLogLinesAreASCII` green.
  - QA (happy): `go test ./server ./config ./intercept -run 'ASCII|Localized|I18n'` green. Evidence: `.omo/qa/14-ratchet.txt`.
  - QA (failure): re-adding one Korean log line fails the test. Evidence: `.omo/qa/14-ratchet-neg.txt`.
  - Commit: `test(i18n): burn the non-ascii log baseline to zero`.
  - Recommended task executor category: unspecified-high.

- [x] 15. English app config and any remaining CJK literals in web/src
  - References: `web/src/config/app-config.ts:22-23` (Chinese title/description); CJK scan of `web/src` excluding messages and comments.
  - Acceptance criteria: title/description English ("FORGE -- Autonomous Penetration Testing Console"); no CJK string literal renders in any component (comments may remain).
  - QA (happy): `npm run build:static` 0; `grep` scan of `web/src` string literals clean. Evidence: `.omo/qa/15-web.txt`.
  - QA (failure): mock data CJK is either translated or removed with its mock route. Evidence: `.omo/qa/15-web-neg.txt`.
  - Commit: `refactor(web): english app config and remaining literals`.
  - Recommended task executor category: quick.

- [x] 16. English README and repo-facing docs; clean Korean duplicates and CJK gitignore comments
  - References: `README.md` (fully Chinese), `detections/README.ko.md`, `.gitignore` comments, `AGENTS.md` English-only rule.
  - Acceptance criteria: README translated to English with identical content coverage; `detections/README.ko.md` merged into `detections/README.md` or deleted; `.gitignore` comments English; `bash scripts/verify-protected-files.sh` still exits 0 (confirm README/.gitignore are not in the manifest BEFORE editing; if any is, stop and flag for an owner commit).
  - QA (happy): `bash scripts/verify-protected-files.sh; echo $?` -> 0; grep CJK in README/.gitignore returns nothing. Evidence: `.omo/qa/16-docs.txt`.
  - QA (failure): a protected file would need editing -> flag owner, do not edit. Evidence: `.omo/qa/16-docs-neg.txt`.
  - Commit: `docs: english readme and repo-facing docs`.
  - Recommended task executor category: writing.

### Wave 2 -- LLM profiles

- [x] 17. LLM page adapter list fed by CLI discovery, with grayed unavailable states
  - References: `web/src/app/(main)/system/llm/page.tsx` (loads `llmProfiles`+`llmPool` only), `web/src/lib/api.ts` (no cli/discover client), `server/server_mgmt.go:1999-2023` (`pgCliDiscover`), live CLI list (codex/claude/agy/arkcli present).
  - Acceptance criteria: the LLM page shows a "Providers" section: one card per HTTP profile PLUS one card per known CLI adapter (codex, claude, gemini, opencode, pi, agy, copilot, kiro-cli, arkcli) with live readiness from `/api/system/cli/discover`; unavailable adapters render grayed with the remediation hint; a "recheck" button refetches discovery; explanation surfaced when auto-provision skipped (profiles exist / env key set).
  - QA (happy): browser: page shows adapter cards; agy grayed "present -- needs probe"; screenshot. Evidence: `.omo/qa/17-adapters.png`.
  - QA (failure): discovery endpoint down -> cards show "unknown" state, page still renders. Evidence: `.omo/qa/17-adapters-neg.png`.
  - Commit: `feat(web): llm page adapter list with live readiness`.
  - Recommended task executor category: visual-engineering.

- [x] 18. Profile dedup by canonical fingerprint
  - References: `db/config.go` (`SaveProfile`, no unique fingerprint; `llm_profiles` schema `name UNIQUE` only), `server/server_mgmt.go` (`pgSaveProfile`), `server/creds_ingest.go` (name-based dedup precedent).
  - Acceptance criteria: canonical fingerprint = normalized(kind + cli_adapter + model + base_url + api_key_hint); `POST /api/llm/profiles` with an existing fingerprint -> 409 naming the existing profile; a startup/idempotent merge folds pre-existing duplicates into the canonical (lowest id, keeping is_default), never deleting; tests cover save-refusal and merge.
  - QA (happy): `go test ./server -run 'Dedup|Profile'` green; curl save of a duplicate returns 409 + existing name. Evidence: `.omo/qa/18-dedup.json`.
  - QA (failure): two profiles differing only by name merge into one; the default flag survives. Evidence: `.omo/qa/18-dedup-neg.json`.
  - Commit: `feat(llm): deduplicate profiles by canonical fingerprint`.
  - Recommended task executor category: unspecified-high.

- [x] 19. Surface kind on profile cards and fix the CLI-profile edit clobber
  - References: `web/src/app/(main)/system/llm/page.tsx` (card + ProfileSheet save payload lacks kind/cli_adapter), `server/server_mgmt.go` (`pgSaveProfile` normalizes kind "" -> http).
  - Acceptance criteria: cards show the kind (HTTP / CLI:<adapter>); the edit sheet preserves `kind`+`cli_adapter` for existing profiles (read-only fields for CLI profiles); health text for CLI profiles shows adapter readiness instead of "no key".
  - QA (happy): edit a CLI profile's rate limit -> saved row keeps kind=cli; browser screenshot. Evidence: `.omo/qa/19-kind.png`.
  - QA (failure): `grep kind` in the save payload proves it round-trips. Evidence: `.omo/qa/19-kind-neg.txt`.
  - Commit: `fix(web): preserve profile kind through edits`.
  - Recommended task executor category: quick.

- [x] 20. agy probe-based verification so agy profiles can become ready
  - References: `agent/cli/probe.go`, `agent/cli/readiness.go` (status verifiers), `agent/provider.go` (CheckUsable gate), `server/provider_autoprovision.go`.
  - Acceptance criteria: a cheap probe (cached 60s, same pattern as status verifiers) can flip agy to `verified=true`; agy profiles pass the provider gate once verified; auto-provision may pick agy after verification.
  - QA (happy): `go test ./agent/cli -run Agy` green; deep discover shows agy verified. Evidence: `.omo/qa/20-agy.json`.
  - QA (failure): probe failure leaves agy needs_probe and dispatch refuses cleanly. Evidence: `.omo/qa/20-agy-neg.txt`.
  - Commit: `feat(cli): agy probe verification`.
  - Recommended task executor category: unspecified-high.

### Wave 3 -- MCP status, skills, naming, favicon

- [x] 21. MCP server cards: live tool counts and status
  - References: `web/src/app/(main)/system/mcp/page.tsx` (card shows "No tools discovered yet" when `s.tools` empty, ~line 399), status field added in todo 5.
  - Acceptance criteria: each MCP card shows tool count and status (ok/error/unknown) from the server; an error shows the actual message with a retry button; the "Exposure scope (allow per agent)" list renders English names (todo 12).
  - QA (happy): browser: ScopeSentry card shows tools after enabling; screenshot. Evidence: `.omo/qa/21-mcp.png`.
  - QA (failure): broken server card shows the error, page doesn't crash. Evidence: `.omo/qa/21-mcp-neg.png`.
  - Commit: `feat(web): mcp server status cards`.
  - Recommended task executor category: visual-engineering.

- [x] 22. Skills library: list the 32 shipped packs with working per-agent visibility
  - References: `web/src/app/(main)/system/skills/page.tsx` (detail panel visibility + linked MCP sections), `server/server.go` visibility endpoints (`/api/visibility/skill/{name}`, toggle), `db/config.go` (`agent_skill_visibility`), default seed (api-recon -> auto/pentest/worker).
  - Acceptance criteria: the skills page lists all 32 shipped packs (todo 6 unblocks); per-agent visibility toggles persist and reflect in the agent editor; skill_count badges on `/api/agents` match visibility.
  - QA (happy): `go test ./server -run Visibility` green; browser: skills page shows 32 packs, toggling worker visibility persists across reload. Evidence: `.omo/qa/22-skills.png`.
  - QA (failure): a skill with no visibility rows is invisible to agents at runtime (assembly test). Evidence: `.omo/qa/22-skills-neg.txt`.
  - Commit: `feat(web): skills library with per-agent visibility`.
  - Recommended task executor category: visual-engineering.

- [x] 23. Descriptive task names: `<target> -- <goal-kind>`
  - References: `server/feed.go:123` (`Name:"feed"`), `server/intake.go` (name = req.Name || target), `server/server.go` createTask.
  - Acceptance criteria: feed tasks are named `<target> -- <goal-kind>` (goal-kind from ClassifyGoal: recon/enum/etc.); intake keeps explicit names but defaults to the same scheme; DB task name updated accordingly; task list shows it.
  - QA (happy): `go test ./server -run Feed` green; live: a new feed task appears as "137.132.21.12 -- recon". Evidence: `.omo/qa/23-name.json`.
  - QA (failure): explicit user-provided names are untouched. Evidence: `.omo/qa/23-name-neg.txt`.
  - Commit: `feat(tasks): descriptive task names for feed and intake`.
  - Recommended task executor category: quick.

- [x] 24. FORGE favicon
  - References: `web/src/app/favicon.ico` (template artifact: 16/32/48 white-bg monogram), `web/src/app/layout.tsx` (no icons metadata), accent color to be fixed in todo 35.
  - Acceptance criteria: replace with a generated FORGE icon (simple anvil/letter-F motif, one accent color, dark/light readable) as `favicon.ico` + `icon.svg`/png set + explicit metadata; no template remnants.
  - QA (happy): browser: tab shows the FORGE icon; screenshot. Evidence: `.omo/qa/24-favicon.png`.
  - QA (failure): `file web/src/app/favicon.ico` shows a new build date/size; no leftover template bytes (diff vs git). Evidence: `.omo/qa/24-favicon-neg.txt`.
  - Commit: `feat(web): forge favicon`.
  - Recommended task executor category: visual-engineering.

### Wave 4 -- deterministic front-end on phase/autopilot

- [x] 25. Typed-goal classification at intake (no LLM)
  - References: `agent/goals.go` (`ClassifyGoal`, keyword list), `server/goals.go` (`createGoals` LLM call before engine.Run), `server/intake.go`.
  - Acceptance criteria: goals matching ip/domain/url classify deterministically and skip `createGoals`; the task enters the phase engine (todo 3) with a phase row and the ladder plan; free-text goals keep the LLM decomposition path unchanged; total LLM calls for a typed goal before the first ladder step = 0 (asserted in tests).
  - QA (happy): `go test ./server -run 'Intake|Classify'` green; a seeded typed-goal task records `llm_calls=0` through phase 0-2. Evidence: `.omo/qa/25-typed.json`.
  - QA (failure): a free-text goal still calls the decomposer exactly once. Evidence: `.omo/qa/25-typed-neg.txt`.
  - Commit: `feat(engine): deterministic classification for typed goals`.
  - Recommended task executor category: deep-low.

- [x] 26. Recon recipes: PTR/DNS correlate + connectors
  - References: `agent/rules/{ip-domain-correlate,domain-dns-recon}.yaml`, `skills/recon-recipes/recipes/*.yaml`, connectors from todo 1, `server/recipe_invoker.go` (transport contract).
  - Acceptance criteria: typed ip goals run PTR correlate deterministically (existing `ptr_correlate` tool); typed domain goals run DNS enum (A/AAAA/MX/NS/TXT) plus connector steps (crt.sh, wayback, urlscan) as recipe steps calling the connector tools; all steps inherit behavior pacing + HTTP realism; results write assets/facts with `decision_source=recipe`.
  - QA (happy): `go test ./server -run Recipe` green; a domain recipe run records connector-sourced facts, `llm_calls=0`. Evidence: `.omo/qa/26-recon.txt`.
  - QA (failure): connector without key (shodan) -> step reports "not configured" and continues; canary URL hit is refused (guard intact). Evidence: `.omo/qa/26-recon-neg.txt`.
  - Commit: `feat(recipes): deterministic recon via ptr, dns, and connectors`.
  - Recommended task executor category: unspecified-high.

- [x] 27. TCP + UDP scan recipes (OPSEC-first)
  - References: `skills/service-enum-recipes/recipes/*.yaml` (nmap TCP, gated on `target-authorization-confirmed`), `agent/rules/nmap-service-enum.yaml`; `agent/behavior` profile; `server/httprealism.go` (scanner profile).
  - Acceptance criteria: a recon-scoped TCP scan recipe (top-1000 randomized order, `-T2`/`--max-rate`, inter-probe jitter) no longer requires `target-authorization-confirmed` for RECON-only scope (no exploit steps); a NEW UDP top-20 recipe (rate-capped, jittered, work-hours aware, noise=4); both run sequentially through the behavior profile (no parallel bursts, `max_concurrency` respected); scan ordering randomized per behavior profile.
  - QA (happy): `go test ./server -run 'Scan|ServiceEnum'` green; a run's activity shows paced, sequential steps with noise metadata. Evidence: `.omo/qa/27-scan.txt`.
  - QA (failure): two scan steps never run concurrently; outside work-hours the profile throttles (assert delay recorded). Evidence: `.omo/qa/27-scan-neg.txt`.
  - Commit: `feat(recipes): stealthy tcp and udp scan recipes for recon scope`.
  - Recommended task executor category: deep-low (OPSEC + recipe + rule interplay).

- [x] 28. Service/banner enum + web fingerprint + nuclei phases with branching
  - References: `skills/service-enum-recipes`, `skills/web-discovery-recipes`, `skills/nuclei-recipes`, `server/bannercve_nuclei.go`, `agent/rules/{web-service-enumeration,web-url-fingerprint}.yaml`.
  - Acceptance criteria: per open port, a deterministic branch runs banner/service enum; if 80/443 open -> web fingerprint recipe; nuclei CVE scan runs on enumerated services with the realism profile (UA replaced, headers, throttled); each branch is an if/else on the previous step's facts (port open/closed), no LLM.
  - QA (happy): `go test ./server -run 'Branch|Nuclei|Fingerprint'` green; a fixture with port 80 open runs the web branch, port closed skips it. Evidence: `.omo/qa/28-branch.txt`.
  - QA (failure): no open ports -> ladder completes with zero findings and hands to LLM (fail-open). Evidence: `.omo/qa/28-branch-neg.txt`.
  - Commit: `feat(recipes): branched service, web, and nuclei phases`.
  - Recommended task executor category: unspecified-high.

- [x] 29. needs_llm handoff to the planner after the ladder
  - References: `agent/recipes/run.go` (needs_llm -> Handoff), `server/recipe_layer.go` (handoff intent with `llm_calls:0`, handoff=true), `server/engine.go` planner path.
  - Acceptance criteria: when the ladder completes (or a step declares needs_llm), a handoff intent is enqueued and the existing planner/worker machinery takes over with full tools/skills; the objective predicate still gates task completion; handoff records `decision_source=recipe`.
  - QA (happy): `go test ./server -run Handoff` green; a full ladder run ends with a planner wake. Evidence: `.omo/qa/29-handoff.txt`.
  - QA (failure): `llm_budget_per_task=0` stops the planner but not the ladder (deterministic work still completes). Evidence: `.omo/qa/29-handoff-neg.txt`.
  - Commit: `feat(engine): ladder-to-planner handoff`.
  - Recommended task executor category: unspecified-high.

- [x] 30. Autopilot as the ladder scheduler
  - References: `server/autopilot/autopilot.go` (cycle, circuit breaker, jitter, resume), `db/autopilot_events.go`, `server/phase/`.
  - Acceptance criteria: the autopilot cycle schedules phase progression for typed goals: one phase at a time, jitter between phases, work-hours throttle outside the window, circuit breaker on repeated failures, resume from the persisted phase on restart; loud phases (scans) never run back-to-back without an inter-phase pause.
  - QA (happy): `go test ./server/autopilot -run .` green + a resume test proves phase continuity across restart. Evidence: `.omo/qa/30-autopilot.txt`.
  - QA (failure): a failing phase trips the breaker and records the event; no retry storm. Evidence: `.omo/qa/30-autopilot-neg.txt`.
  - Commit: `feat(autopilot): schedule the deterministic ladder`.
  - Recommended task executor category: deep-low.

- [x] 31. Ladder progress events for the UI
  - References: `db/exploration.go` (activity), SSE stream (`/api/exploration/activity/stream`), `server/recipe_activity.go` (`recordRecipeDecision`), noise metadata on intents (`agent/tools.go` EnqueueIntent).
  - Acceptance criteria: every ladder phase/step emits an activity row (phase entered, step started/done, decision_source=rule|recipe, noise) that flows over the existing SSE stream; new recipe intents carry explicit noise so the frontier keeps passive-first ordering.
  - QA (happy): `go test ./server -run Activity` green; live SSE shows phase events for a typed goal. Evidence: `.omo/qa/31-progress.txt`.
  - QA (failure): an LLM intent (noise default 3) never outranks a queued noise-0 recipe intent at claim. Evidence: `.omo/qa/31-progress-neg.txt`.
  - Commit: `feat(engine): ladder progress events with noise metadata`.
  - Recommended task executor category: quick.

### Wave 5 -- repo hygiene

- [x] 32. Tracked-junk cleanup
  - References: root sweep 2026-10-30: `imports/*.local.json` (no ignore rule matches), `forge_toolkit.egg-info/`, `reports/`, `\tmp\pytest-of-bryan\*` dirs, root `nuclei-templates/` (only `helpers/`), `tools/__pycache__/`, `logs/`.
  - Acceptance criteria: `git ls-files` contains none of the above (add precise gitignore rules for `*.local.json`, `forge_toolkit.egg-info/`, `reports/`, root `nuclei-templates/`); the backslash dirs and stale stub are deleted from the working tree; `git status` is clean afterwards except intended changes.
  - QA (happy): `git ls-files | grep -E 'imports/.+local.json|egg-info|^reports/|^nuclei-templates/'` returns nothing. Evidence: `.omo/qa/32-lsfiles.txt`.
  - QA (failure): a NEW file matching the rules is ignored (`git check-ignore`). Evidence: `.omo/qa/32-lsfiles-neg.txt`.
  - Commit: `chore: gitignore local junk and remove stale stubs`.
  - Recommended task executor category: quick.

- [x] 33. Fix the backslash temp-dir generator
  - References: `\tmp\pytest-of-bryan\pytest-*` dirs at repo root (literal backslash names created by a test/script writing Windows-style paths on Linux); likely python test code under `scripts/` or the gitignored python tree's pytest fixtures.
  - Acceptance criteria: the generator uses `tempfile.mkdtemp()` / os-independent paths; a fresh test run creates no backslash-named dirs; existing dirs deleted.
  - QA (happy): run the affected test suite -> `find . -name '\\*'` (escaped) finds nothing. Evidence: `.omo/qa/33-tmp.txt`.
  - QA (failure): the fix is covered by the test that previously produced the dirs. Evidence: `.omo/qa/33-tmp-neg.txt`.
  - Commit: `fix(tests): os-independent temp paths`.
  - Recommended task executor category: quick.

- [x] 34. Loose root files
  - References: `competitive-sources.txt`, `competitive-upgrade-report.md`, `forge-throughput-plan.md`, `add-cli-i18n.mjs` at repo root.
  - Acceptance criteria: moved under `docs/` or `scripts/` (or deleted if stale -- owner-visible decision recorded in the commit); root contains only the canonical layout entries.
  - QA (happy): root `ls` shows the moved/deleted files gone; links still resolve. Evidence: `.omo/qa/34-root.txt`.
  - QA (failure): no broken references (`grep` for the old paths returns nothing actionable). Evidence: `.omo/qa/34-root-neg.txt`.
  - Commit: `chore: relocate loose root files`.
  - Recommended task executor category: quick.

### Wave 6 -- UI/UX consistency

- [x] 35. Design-token pass: one font, one type scale, one accent
  - References: `web/src/config/app-config.ts` (theme presets), `web/src/components/ui/*` (shadcn primitives), `web/tailwind` config / global styles.
  - Acceptance criteria: a single typography scale (one font family, consistent heading/body sizes) and one accent color (the favicon's accent, todo 24) applied via tokens across the system pages; existing theme presets reduced to the chosen accent where they conflict; no page invents its own colors.
  - QA (happy): visual-qa screenshots of dashboard/tasks/settings (light+dark) show consistent typography/accent. Evidence: `.omo/qa/35-tokens.png`.
  - QA (failure): `grep` for hardcoded divergent hex colors outside the token file returns only tokens. Evidence: `.omo/qa/35-tokens-neg.txt`.
  - Commit: `refactor(web): unify design tokens`.
  - Recommended task executor category: visual-engineering.

- [x] 36. New-surface UX: adapter cards, MCP status, skills library, ladder progress view
  - References: todos 17 (adapter cards), 21 (MCP cards), 22 (skills library), 31 (progress events); task-detail tabs `web/src/app/(main)/function/tasks/detail/_tabs/*`.
  - Acceptance criteria: a "Progress" (ladder) view on task detail renders phase steps with status from SSE; adapter/MCP/skills surfaces follow the shared card/table/empty/loading/error patterns; grayed/disabled states are visually distinct and keyboard-focusable; every new surface has an empty state and an error state.
  - QA (happy): browser: run a typed goal -> Progress view shows phases advancing; screenshots. Evidence: `.omo/qa/36-progress.png`.
  - QA (failure): SSE disconnect -> view shows a reconnect state, no spinner death. Evidence: `.omo/qa/36-progress-neg.png`.
  - Commit: `feat(web): consistent ux for adapters, mcp, skills, ladder progress`.
  - Recommended task executor category: visual-engineering.

- [x] 37. User-flow pass: status -> configure -> verify
  - References: LLM page flow, MCP add->discover->status flow, skills library->detail->visibility flow, tasks intake flow.
  - Acceptance criteria: each page has one clear primary action and a visible current state; configure flows end with verification feedback (toast + state change); confirmations are consistent (sonner toasts, same wording style); no dead-end states where a user cannot tell what happened.
  - QA (happy): scripted browser pass: add MCP -> tools appear -> status ok; save profile -> toast + card updates; screenshots. Evidence: `.omo/qa/37-flows.png`.
  - QA (failure): an error in each flow shows a toast with the message, and the UI returns to a stable state. Evidence: `.omo/qa/37-flows-neg.png`.
  - Commit: `feat(web): consistent user flows`.
  - Recommended task executor category: visual-engineering.

- [x] 38. Accessibility + visual-qa gate
  - References: `web/src/components/ui/*` (focus/aria), visual-qa skill checklist (light/dark, desktop+phone widths).
  - Acceptance criteria: focus states, aria labels, and contrast pass on every touched page; `npm run check` 0 errors (warnings <=124), `npm run test` green; visual-qa screenshots archived per page.
  - QA (happy): visual-qa skill run over the touched pages returns PASS per item. Evidence: `.omo/qa/38-visualqa/`.
  - QA (failure): keyboard-only navigation completes the core flows (add MCP, toggle skill visibility). Evidence: `.omo/qa/38-visualqa-neg.txt`.
  - Commit: `test(web): a11y and visual qa gate`.
  - Recommended task executor category: visual-engineering.

## Final verification wave
Runs after ALL todos; in parallel; ALL must APPROVE; surface results and wait for explicit okay before declaring complete.

- [x] F1. Plan compliance audit -- verify every todo above is implemented, every acceptance criterion met, and no scope creep (no extra features, no removed-but-needed surface). Evidence: `.omo/qa/F1-compliance.md`.
- [x] F2. Code quality review -- `go vet ./...`, `gofmt -l` empty, `npm run check` 0 errors, no debug/log leftovers, no dead code; lsp_diagnostics clean on changed files. Evidence: `.omo/qa/F2-quality.txt`.
- [x] F3. Real manual QA -- full suite `go test -p 1 ./...` + `npm run test` + `npm run build:static`; live curls against 127.0.0.1:8787: `/api/llm/profiles` + adapter list, `/api/skills` (32 packs), MCP toggle->discovery, `/api/agents` English, task naming; one seeded typed-goal run asserting `llm_calls=0` through the ladder phases with OPSEC pacing and a planner handoff. Evidence: `.omo/qa/F3-*.{txt,json,png}`.
- [x] F4. Ideal-state fidelity -- walk IS-1...IS-10 one by one against delivered behavior; any shortfall becomes new `- [ ] N.` todos, never a note. Evidence: `.omo/qa/F4-fidelity.md`.

## Commit strategy
One atomic commit per todo (38 commits + fixups), using the message given in each todo. Match existing conventional-commit style (`feat(scope): summary`). Do not commit `.omo/qa/*` artifacts. Do not commit `policy/protected-files.sha256` or `AGENTS.md` changes (if todo 16 discovers a manifest conflict, stop and flag the owner). Waves 0-6 land in order; each wave ends with `go build ./...` + focused tests green before the next wave starts.

## Success criteria
| IS row | Delivered by todo(s) | Proving QA scenario | Evidence path |
|--------|----------------------|---------------------|---------------|
| IS-1 English-only | 9,10,11,12,13,14,15,16 | CJK grep clean, ratchet empty, live UI English | `.omo/qa/9...16-*` |
| IS-2 LLM adapter list + dedup | 17,18,19,20 | adapter cards incl. grayed agy; 409 on dup save | `.omo/qa/17-adapters.png`, `.omo/qa/18-dedup.json` |
| IS-3 Deterministic ladder, OPSEC | 25,26,27,28,29,30,31 | typed goal: `llm_calls=0` through phases, paced sequential steps, handoff after | `.omo/qa/F3-*.txt`, `.omo/qa/25-typed.json` |
| IS-4 Wired modules | 1,2,3,4,5,6,7,8 | registry tests prove live callers; phase rows advance | `.omo/qa/1...8-*` |
| IS-5 MCP status + enable discovery | 5,21 | toggle -> tools or readable error | `.omo/qa/5-mcp.json`, `.omo/qa/21-mcp.png` |
| IS-6 Skills library | 6,22 | 32 packs listed, visibility persists | `.omo/qa/6-skills.json`, `.omo/qa/22-skills.png` |
| IS-7 Task naming | 23 | "137.132.21.12 -- recon" | `.omo/qa/23-name.json` |
| IS-8 Favicon + design system | 24,35,36,37,38 | FORGE icon; visual-qa PASS | `.omo/qa/24-favicon.png`, `.omo/qa/38-visualqa/` |
| IS-9 Clean repo | 32,33,34 | git ls-files clean, no backslash dirs | `.omo/qa/32-lsfiles.txt` |
| IS-10 No regression | F1-F4 | full suites green, policy gate green | `.omo/qa/F*-*` |
