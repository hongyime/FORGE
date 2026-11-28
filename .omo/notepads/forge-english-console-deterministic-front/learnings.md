
## Todo 1 -- connector tools (2026-10-30)
- `server/connectors.NewRegistry(env)` exposes 7 connectors (plan says "8"; no 8th type exists -- 7 is correct).
- Tool family: `connectorTools()` singleton in `server/connector_tools.go`; tests use `connectorToolsWithEnv(env)` for httptest/fixture env.
- Layering: connectors own provider floor (crt.sh 12s, rest 1s) + offline/key gate; wrapper gate owns 1 rps + 0-250ms jitter + 60s per-target cache and serializes calls per connector (mutex held across lookup, so never concurrent).
- Cache key: lowercase + trailing-dot trim; entry is also stored under `Result.Target` so URL forms share it.
- Keyed connector without key returns `{"status":"not_configured"}` with zero network; test sets `OfflineStrict` so a bypass would surface as an offline error instead.
- Host wiring: appended in `hostTools()`, seeded worker-bound in `assembly.go wireTools` (cloudRecon-style loop).

## Todo 6 -- skill-dir resolution
- `config.SkillDir()` now: env `FORGE_SKILL_DIR` > config `skill_dir` > `ResolveShippedSkillDir(BaseDir(), cwd)` (walks executable dir then cwd through ancestors for the first `skills/` holding a `*/SKILL.md`) > create `BaseDir()/skills`.
- The empty `dist/amd64/skills` directory created by the old MkdirAll no longer shadows the real library; pack detection requires a subdir with `SKILL.md`.
- Live check: binary nested under the repo (simulating `dist/<arch>`), started with cwd=/tmp, logged `skills directory: /home/bryan/Projects/forge/skills`; `GET /api/skills` needs auth, so the 32-pack proof is the handler test writing the exact JSON (`FORGE_QA_SKILLS_OUT`).
- Content defect found (out of todo 6 scope): `skills/scopesentry/SKILL.md` opens with `---` followed by markdown (`## name:`), so `skill.LoadDir` parses no frontmatter and the listing has an empty description for that one pack. 31/32 carry a description.
- Note: `go test` binary lands under /tmp so `BaseDir()` is "."; use `ResolveShippedSkillDir` with an explicit base to test the installed layout.

## Todo 5 -- MCP discovery on enable + status (2026-10-31)
- `db.MCPServer` now carries `status` / `status_message` / `status_at`; schema adds idempotent columns with a CHECK on ok/error/unknown, so pre-existing rows read as `unknown`.
- One discovery path: `discoverAndCacheMCP` wraps `discoverMCP` and persists the outcome (`recordMCPStatus`) on both success and failure, then mirrors it onto the in-memory row. Save, refresh, startup, and ScopeSentry datasource all go through it.
- `pgSaveMCP` compares the stored `enabled` before saving, so discovery fires on add and on any false->true toggle; plain edits no longer spawn the server. Save returns `status`/`status_message`/`status_at` (HTTP 200 even on discovery failure so the card can render the error); refresh still returns 502 on failure.
- `syncSSStatus` no longer does a separate live probe: `reachable` is `status == ok` from the generic discovery record. That is the "scopeSentry special case" generalized.
- Tests use a fake Streamable-HTTP MCP server for the ok path and a nonexistent stdio command for the error path; both handlers run against the real PG (`db.Open` applies the schema).
- Cloudrecon was already wired (todo-2 GAP stale): `cloudReconTools()` is seeded in `wireTools` (assembly.go) and injected in `Server.hostTools()`, worker-bound. Added `server/cloudrecon_wiring_test.go` (`TestCloudReconToolWiring`) proving SeedTool idempotency, hostTools injection, ToolResolve keeps for worker / drops for planner, and a live caller in each recon-recipes YAML step. Pattern: mirror `bannercve_wiring_test.go`; reuse `names` test helper.

## Todo 4 -- depends_on honored at claim time
- Frontier (`db/exploration.go`) now excludes open intents whose `payload.depends_on` ids reference an in-exploration intent that is not terminal.
- Terminal set comes from `db.FindingIntentsTerminal` / `SetIntentState`: done, blocked, exhausted, stopped. Added `deleted` too: soft-deleted intents are never reopened, so waiting on them would deadlock.
- Missing/unknown dep ids and empty arrays stay claimable, matching `agent/planner_order.OrderIntents` ("absent from batch = met").
- Ordering (noise asc, priority desc, id asc) unchanged; only a NOT EXISTS predicate was added.
- ClaimIntent unchanged: its `state='open'` guard already prevents double-claim.

## Todo 7 -- CLI adapters: agy verified, arkcli surfaced, kiro-cli in UI (2026-10-31)
- agy has no `auth status`, but `agy models` fetches the account catalog: a tab-delimited model row proves a live session. Added `agyStatus` to the cheap ladder (`models`, 3s bound, no model turn); it runs through the existing 60s discovery cache.
- `checkStatus` returning `definitive+loggedIn` sets Configured=true, so `CheckUsable`/`NewProvider` now pass for agy; `AutoProvisionProviders` reaches it because it calls CheckUsable (Deep:1) after a Deep:0 presence scan.
- arkcli was already `extendedCandidates`-only (generic unadapted hint). Added it to `unsupportedProbes` so the discover row carries an explicit, stable reason: Ark API/tooling CLI, not a coding-agent runner -> use an OpenAI-compatible HTTP profile. `KnownAdapter` becomes true but `Supported` stays false, so it is never routed.
- kiro-cli existed in backend spec/readiness/db allow-set but not the UI guide; added `cli-kiro` to `GuideProvider`, `CLI_ADAPTERS`, `CLI_OPTION_KEYS`, and `kiroCli` to all five message files (i18n parity check compares against ko.json).
- Fake CLI gained a `models` subcommand in TestMain/statusFakeEntry; logged-out path uses the existing `fakeLoggedOutMark`.
- Live evidence: agy present+configured+verified=true; arkcli present+known+supported=false with the reason hint; kiro-cli present but needs_probe (no cheap status command bound yet).
- Todo 3 typed-goal seam: `runTypedGoalEngine` in `server/typed_goal.go` gates on a single-token literal goal (ip/domain/url), ensures a `task_phases` scope row without clobbering resumed progress, then runs `server/autopilot` with `db.DB` as both phase.Store and EventLog. Free-text goals fall through unchanged.
- Typed goals also route through `launchTypedGoalLadder` from `startAdmittedTask` (resume) and `restoreTaskRuntimes` (process restart), because those bypass `startTaskEngine`; both call `Resume`/deadline coordinator as the legacy path does.
- The default `typedPhaseRunner` is deliberately evidence-only and LLM-free until recipes land (todos 26-29); injected via `Server.phaseRunnerFn`/`phaseLoopOpts` in tests.
- Remaining intake hook for todo 25: intake still stores the default goal text, so `classifyTypedGoal(t.Goal)` will not fire for intake-created tasks until intake passes the typed literal (or reuses `classifyTypedGoal`) as the task goal.

## Todo 11 -- English built-in agent seeds
- `db/db.go` builtinAgents: names/descriptions/prompt-var labels+examples English; `ON CONFLICT DO UPDATE` already refreshed name/description and prompt vars, so re-open fixes existing DBs.
- `server/finding_retests.go` retester seed: the old `flag == true` early return skipped the row entirely, so existing installs kept Korean labels. Now flag-true path runs an `UPDATE agents SET name,description` only (no INSERT), preserving a user-deleted retester; first-seed path keeps `ON CONFLICT DO NOTHING` + label UPDATE for a pre-existing key.
- Tests: db `TestSeedRefreshesEnglishLabelsOnlyForBuiltins` mutates planner + its Goal var to CJK, creates a Korean user agent, re-opens, asserts builtin English and user row untouched (defer-delete must run before pool close, not t.Cleanup). server `TestRetestValidationSeedingAndScope` now also mutates retester to Korean before reseed and asserts English labels + prompt preserved.
- Live proof on temp 8797 returned English for all built-ins (reporter already English).

## Todo 9 -- English-only locale removal
- Frontend: LOCALES=["en"], resolveLocale() constant en, locale-store reduced to a constant hook (setActiveLocale deleted), request/intl provider load only messages/en.json, datetime returns en-US, app-config meta en-only; settings page language card + switcher removed; settingsPage.language keys dropped from en.json.
- Deleted messages/{ko,zh,ja,es}.json; i18n key checker baseline switched to en (todo 10 will replace with extracted-key comparison).
- Backend pin without touching config.SupportedLanguages (kept for todo 14): server.loadOutputLanguage() always returns config.DefaultLanguage; putSettings accepts only NormalizeLanguage=="en", else 400.
- Verification: npm run check exit 0 / 115 warnings; check:i18n exit 0; build:static exit 0; TestOutputLanguagePinnedToEnglish PASS against forge-postgres-1 (55432), asserting ko/zh/es/ja/fr -> 400 + no persisted setting.

## Todo 14 -- non-ASCII log ratchet + localized tests
- `server/testdata/nonascii_log_baseline.txt` was already comment-only at HEAD; `TestLogLinesAreASCII` passes with zero entries and fails on any new CJK `log.*` line (verified by a temporary `//go:build ignore` probe file, then removed).
- `config.SupportedLanguages` (explicitly left for todo 14 by todo 9) is now `["en"]`; `NormalizeLanguage` rejects ko/zh/es/ja, so FORGE_LANG and stale settings rows resolve English. Catalogs (`errCatalog`, `cfgCatalog`, `logCatalog`, `judgeActionLabels`) remain as the translation mechanism but only `en` is reachable.
- Turns out the Korean source constants are still the catalog keys, so catalog tests cannot assert "no Hangul in the source"; they now assert the resolved/default output is English and every catalog key has a Hangul/Han-free `en` value.
- Untranslated user-facing strings found by the localized tests: `sidequestion` error/answer text, `llmpool.ErrExhausted`, and `db` retest finish reasons (incl. `ErrRetestNotRunning`) were Korean/Chinese; translated to English and pinned by their tests. Agent-brain prompts (sidequestion instruction/summary, wrapup prompts) stay Chinese by policy.
- `agent/prompt_test.go` expected FORGE_LANG=zh to yield a Chinese output directive; it now expects English for legacy codes because config no longer normalizes them.
- Evidence: `.omo/qa/14-ratchet.txt`, `.omo/qa/14-ratchet-neg.txt`.
- Also translated the remaining user-visible db/finding_retests.go strings missed by todo 13 (SQL fallback '未分类' -> 'Unclassified', retest conversation title/activity/user message, verdict/summary size errors) and fixed the stale `agent/finding_recorder_test.go` expectation that still asserted the old Chinese tool result ("未登记" -> "finding not registered").
- Todo 12: agent labels on exposure lists now go through `useAgentLabels`/`useAgentNameByKey` (mcp visibility, skills visibility + callers, tools bind editor/bound badges/custom dialog). Only remaining raw `.name` is the non-render sort comparator at `skills/page.tsx:117`.
- Evidence: `.omo/qa/12-names.txt`, `.omo/qa/12-names-neg.txt`; `npx tsc --noEmit` and `npm run build:static` pass.

## Todo 10 -- English-baseline i18n key checker
- `check:i18n` now parses `t("...")` calls and resolves each key's namespace from the nearest enclosing function's `useTranslations`/`getTranslations` binding (file-wide name maps are wrong: `tasks/detail/page.tsx` has both `taskDetail.llm` and `taskDetail` in different components).
- Fails on keys used in code but absent from `messages/en.json`; 478 catalog keys with no static call are INFO, not failure, because ~105 call sites build keys dynamically (`t(\`status.${s}\`)`). Verified: extracted 2152 keys, 0 missing.
- `extract-i18n.ts` no longer AST-scans Han literals or writes zh/ko/sources; it lists keys used by code (`--json` supported). Removed the Han-regex coverage report.
- Unit test keeps fixture coverage (scoped namespaces, Han literal ignored); full-tree assertion is `npm run check:i18n` (importing full `src/` in vitest timed out at 5s).
- Evidence: `.omo/qa/10-i18n.txt` (EXIT=0), `.omo/qa/10-i18n-neg.txt` (temporary probe component -> EXIT=1, probe removed).

## Todo 15 - web CJK literals
- AST scan (TS compiler API) is the reliable way: grep counts ~1.1k CJK lines but ~99% are comments. Scan string/template/JSX-text nodes only, excluding regex literals.
- Remaining CJK literals are backend wire format only: chat mention kind labels (server/chat_mentions.go) and the `[模型]` model-decision prefix (db/intercept.go). Not UI copy; keep them.
- Mock reasons now use `[Model]`; approval source checks accept both `[模型]` and `[Model]`.
- Cleared a stale untracked `web/tsconfig.tsbuildinfo` that referenced a deleted probe file and broke `next build`; it is a build artifact.

## Todo 17 -- LLM Providers adapter list (2026-10-31)
- `api.cliDiscover()` types live in `web/src/lib/api.ts` (`CLIDiscovery` / `CLIAutoProvision` / `CLIDiscoverResult`); page state fetches discovery in `Promise.allSettled` beside profiles+pool so one failure never blanks the page.
- Adapter state derivation is pure in `llm/_components/adapters.ts`: nine required names always exist; missing row -> not_installed; `!supported` -> not_adapted; `needs_probe` -> needs_probe; verified/ready -> ready; else needs_setup; failed/absent discovery -> unknown. Only supported extra discoveries are appended.
- `pgCliDiscover` now returns `auto_provision {skipped, reason, profile_count}` from `autoProvisionInfo` (disabled > env_key > profiles_exist). No credential/env value is echoed.
- QA: static `web/out` served with a local fixture API on 8799; Playwright intercept forced discovery 500 for the unknown-state shot. Evidence `.omo/qa/17-adapters.png`, `.omo/qa/17-adapters-neg.png`, `.omo/qa/17-adapters-neg.txt`.
## todo 18 -- profile dedup by fingerprint
- Fingerprint feeds on api_key_hint (last4), so tests that create profiles with fixed model+short key collide; fixtures must use unique models/names across runs.
- db tests using `defer d.Close()` together with `t.Cleanup(delete)` silently leak rows (defer runs first); switched those to `t.Cleanup(close)` registered first.
- Discovery auto-ingests an LLM profile on GET /api/system/creds/discover, so the explicit redeem tests must delete that auto-created profile before POST or dedup refuses the second identical profile.

## todo 19 -- profile kind card + edit clobber (2026-10-31)
- Pure helpers live in `llm/_components/adapters.ts`: `profileKindFields()` returns the exact `kind`/`cli_adapter` pair spread into the save payload, and `cliProfileReadiness()` maps an adapter to discovery readiness (failed/absent -> unknown, never HTTP `health.noKey`).
- The clobber was the missing two payload fields: `server_mgmt.go:pgSaveProfile` normalizes empty kind to `http`. Verified via a real POST body from the static-export fixture: `{"kind":"cli","cli_adapter":"codex",...}` survives a rate edit.
- `healthOf` moved below the discovery state so its `useCallback` deps include `discovery` + `discoveryError`; CLI cards reuse `providers.status.*`/`providers.hint.*`, and the discovery hint/remediation is the badge title.
- CLI sheet: adapter is a disabled read-only input; format/base URL/proxy/session header/API key/model discovery/test connection are hidden. New profiles stay HTTP.
- Evidence: `.omo/qa/19-kind.png`, `.omo/qa/19-kind-neg.txt`; commit `95663564`.
- Todo 23: feed no longer sends `Name:"feed"`; intake derives `<target> -- <goal-kind>` from `rules.ClassifyGoal(goal)` inside the per-target loop, so multi-target intake names each task individually. Explicit `req.Name` still only trimmed, never suffixed.
- Pinned the default naming with `TestFeedNamesTaskByTargetAndGoal` (real DB, `137.132.21.12 -- recon`) and explicit preservation with `TestIntakeKeepsExplicitTaskName` (`"  Custom Engagement  "` -> `Custom Engagement`, no ` -- `).
- Evidence: `.omo/qa/23-name.json`, `.omo/qa/23-name-neg.txt`; commit `6a0ef6c4`.

## Todo 21 -- MCP server status cards (2026-10-31)
- Status is derived by a pure helper `web/src/app/(main)/system/mcp/_components/mcp-status.ts`: missing/empty/unrecognised status -> unknown (never ok); ok -> `tools.length`; error -> trimmed `status_message`. The page maps status to static i18n keys and tone classes, so `check:i18n` stays green.
- Retry calls `api.refreshMcpServer(id)` then `load()`; the button stops propagation so it never opens the edit sheet; failure reuses the existing `mcpPage.refreshFailed` toast. Verified against a fixture returning 502.
- `MCPServer.status` is required in TS, so the mock fixture rows got `status: "ok"`; runtime rows with missing fields are still tolerated by the helper.
- Evidence `.omo/qa/21-mcp.png` (ok 4 tools, error + Retry, unknown) and `.omo/qa/21-mcp-neg.png`; fixture `/tmp/forge-21-fixture.mjs` served `web/out` on 8831.

## Todo 22 -- skills library visibility (2026-10-31)
- Code was already correct: /api/skills lists every dir under the resolved skill dir, the page fetches /api/visibility/skill/{name} per skill, and AgentBindingCounts counts enabled agent_skill_visibility rows into skill_count. No behaviour change needed; added `server/skills_visibility_flow_test.go`.
- New tests: toggle via POST /api/visibility/skill/toggle then fresh GET /api/agents/{key}/visibility (persistence), resource-side SkillAgents agreement, and skill_count == enabled row count on GET /api/agents; plus an unassigned-agent assembly test over the real 32-pack skills/ dir (no Skill meta-tool, no pack-name leak).
- DB-backed runs need FORGE_PG_DSN pointing at forge-postgres-1 (password from `docker inspect`, NOT .env FORGE_POSTGRES_PASSWORD, which differs); without it all DB visibility/assembly tests skip silently.
- Screenshot evidence used the static export + /tmp/forge-22-fixture.mjs (serves web/out on :8832, in-memory 32 skills/agents/visibility); set localStorage forge_token then reload to get past the auth gate.
- Parallel wave agents share the workspace/index; committed with `git commit -- <path>` so their staged files stayed out of this commit.

## Todo 24 -- FORGE favicon
- `web/.gitignore` ignores `*.png` globally (line 104), so `apple-icon.png` cannot be tracked without `-f`; shipped ICO(16/32/48)+SVG only and dropped the apple metadata entry to avoid a 404 asset.
- Host has no ImageMagick/PIL/rsvg; a stdlib-only Python rasteriser (4x supersample, rounded-rect + F polygon, BMP DIB entries + zlib PNG) produced a genuine multi-size ICO. Script stays in /tmp, not the repo.
- Accent taken from the tangerine preset `--primary: oklch(0.64 0.17 36.44)` = #DF5E3A (mid-tone, passes 3:1 non-text contrast on white and dark).
- Next 16 emits both file-convention and explicit `metadata.icons` tags for the same assets; duplicate `<link rel=icon>` is harmless.
- Wave-3 siblings edit `web/src` concurrently (types.ts/mcp/messages), so tsc/build can fail for reasons outside the task. Verify in a detached `git worktree` at HEAD + only your files. Turbopack rejects a symlinked `node_modules` ("points out of the filesystem root"); use `cp -al` on the same filesystem.
- Static-export check: serve `web/out` and `curl -sI /favicon.ico /icon.svg` (200 + image/vnd.microsoft.icon + image/svg+xml).
- Brand mark: `SidebarMenuButton` ships `[&_svg]:size-4` (0,1,1) which beats a child `.size-5` (0,1,0); pass `size-5!` in the sidebar so the mark stays 20px when expanded (collapsed verified 20px, wordmark hidden).

## Wave 3 -- MCP / skills / task names / favicon (2026-10-31)
- MCP status lives in a pure helper `_components/mcp-status.ts`: missing/empty status must map to unknown, never ok; ok shows tools.length, error shows the trimmed status_message; Retry calls refresh then reload and must stopPropagation.
- Skills code was already correct after todos 6/12; the missing piece was DB-backed proof. Added `skills_visibility_flow_test.go` (toggle persistence, /api/agents skill_count parity, 32-pack assembly invisibility). `skills/scopesentry/SKILL.md` has no parsable frontmatter (pre-existing content defect, description empty).
- Task names: feed drops `Name:"feed"`; intake defaults to `<value> -- ClassifyGoal(proseGoal)`. Keep the name derived from the prose goal if the task goal is changed to a typed literal for todo 25.
- Favicon: repo gitignores `*.png`, so no `apple-icon.png`; use a real 16/32/48 BMP ICO + `icon.svg`. No ImageMagick/PIL on this host; a stdlib Python ICO writer works. Turbopack rejects symlinked node_modules; hardlink-copy (`cp -al`) or build in-tree.
- Next metadata emits BOTH the auto file-convention favicon link and the explicit `metadata.icons` links; duplicate tags are harmless.

## Brand mark (owner side request)
- `web/src/components/brand/forge-mark.tsx` is the single inline SVG source (same path/fill as `icon.svg`).
- Sidebar needs `size-5!`: `SidebarMenuButton`'s `[&_svg]:size-4` wins without `!`.
- Placements: sidebar brand, top navbar link to `/dashboard`, dashboard title. Screenshot `.omo/qa/brand-mark.png`.

## Todo 30 -- autopilot ladder scheduler (2026-10-31)
- `autopilot.Options` now carries `Behavior *behavior.Profile`, `LoudPhases`, `LoudPhasePause`. Zero values keep old tests unchanged (no extra sleeps); production `runTypedGoalEngine` injects `newBehaviorProfile()`.
- Pacing is `pacingDelay(phase)`: off-hours adds one sampled `InterHostPause`, and loud phases (default vuln+exploit) add a pause (explicit `LoudPhasePause` else sampled inter-host). No blocking, no new config surface.
- Resume across a new `Loop` verified by `TestRunResumesAcrossNewLoop`; work-hours waits pinned with `inter_host_pause_min_ms == max_ms` and a local-time fixed clock; loud pause pinned with explicit `LoudPhasePause`.
- QA: `.omo/qa/30-autopilot.txt` (all green), `.omo/qa/30-autopilot-neg.txt` (breaker: 2 calls, phase_failedx2 + blocked, no retry storm). `.omo/` is gitignored, so evidence stays local.

## Todo 25 -- typed-goal intake wiring (2026-10-31)
- `normalizeIntakeTarget` returns kind `ip` or `root_domain` (URLs are reduced to hostname), so gate the typed literal on `classifyTypedGoal(value)` rather than the normalized kind string.
- Intake now keeps `explicitGoal` (trimmed, byte-for-byte) and derives `proseGoal` for the name/description/manifest; the task `Goal` becomes the literal only when no explicit goal was supplied. Name stays `<value> -- ClassifyGoal(proseGoal)` (todo 23 preserved).
- Feed passes no goal, so targets inherit the literal and enter the ladder; `TestFeedNamesTaskByTargetAndGoal` now also asserts the stored goal is the literal.
- `startAdmittedTask("bootstrap")` runs `startTaskEngine` in a goroutine, so intake tests must use a live `s.ctx` and poll `PG().Load(taskID)` for the 7 phase rows; `newCreationTestServer` ships a cancelled ctx.
- QA: `.omo/qa/25-typed.json` (goal literal, 7 rows, llm_calls=0) and `.omo/qa/25-typed-neg.txt` (explicit prose: 1 decomposition call, 0 phase rows).
- Todo 26: typed recon runs through a dedicated `typed-recon-recipes` pack (ip-recon/domain-recon) via `Engine.recipeInvoker`, so guard/pacing/HTTP realism are reused. `skills/` is gitignored; new skill files need `git add -f`.
- Connector `not_configured` appears as a successful tool call, so classify it from the JSON payload as `skipped`; `ptr_correlate` writes assets globally, so the typed runner re-upserts confirmed pairs with `TaskID` to make them task-scoped.
- `typedGoalFixture` leaves the task origin fact in KindFact; recipe tests must filter by `recipe_id`.
- Correction: do not add a 33rd skill pack for typed recon. `ip-recon`/`domain-recon` live in the shipped `recon-recipes` pack (32 total); `TestReconRecipesPack` now allows the typed tools and exempts those two ids from the planner-handoff assertion.

## Todo 27 -- TCP + UDP scan recipes (OPSEC-first)
- `nmap-service-enum` rule + recipe lost `target-authorization-confirmed`; the sweep is RECON-only (top-1000, `-sV --version-light`, `-T2`, `--max-rate 50`, `--scan-delay 200ms`, `--max-retries 2`, `--randomize-hosts`) and keeps the planner handoff. `-sC` was dropped so no NSE/exploit step remains.
- New `nmap-udp-scan` recipe/rule: `-sU --top-ports 20 -T2 --max-rate 20 --scan-delay 500ms --max-retries 2 --randomize-hosts`, recipe `noise: 4`; no auth prerequisite.
- Starvation trap: two rules with identical recon/ip matches mean `MatchBest` always returns the same winner and `tryRuleRecipe` reports the applied recipe as handled, so the loser never runs. Setting `recipe_multi: true` on the TCP rule uses `nextUnappliedRecipe` to advance TCP -> UDP in id order; the standalone UDP rule still documents a direct dispatch path.
- nmap randomizes port order by default (`-r` disables it), so no local port shuffle was needed; `--randomize-hosts` is accepted by nmap 7.95 even though `--help` omits it.
- `agent/recipes/metadata_test.go` treats a pack as metadata-declaring via an explicit allowlist; adding `service-enum-recipes` there is the intended exemption, and `server/scan_recipes_test.go` now asserts the noise values.
- Pacing test injects `behavior.New` with a recording `Sleep` and a fixed clock into `recipeToolInvoker`, so both recipes run through the real invoker seam with no network: maxActive=1, off-hours delays add the 50ms inter-host pause.
- Evidence: `.omo/qa/27-scan.txt`, `.omo/qa/27-scan-neg.txt`; commit `d0896d01`.

## Todo 28 -- branched enumerate phases (2026-10-31)
- `typedReconRunner.RunPhase` now dispatches `PhaseRecon` to the existing recon and `PhaseEnumerate` to the new `server/typed_enumerate.go`; non-ip/domain goals keep the evidence-only stub.
- Enumeration reads open ports from recon facts (`output`/`detail`/structured `open_ports`/`ports`/`values`) plus IP asset `OpenPorts`; closed/filtered lines are ignored and ports are deduped/sorted and capped at 32.
- Branch order is deterministic: per-port `port-service-enum` recipe (`nmap -sV --version-light`), then `http-fingerprint` (WebFetch) only for 80/443, then `nuclei-service-cve` only for banners with corpus candidates. All run through `recipeInvoker`, so guard/pacing/realism apply; `llm_calls=0`.
- `banner_cve`/`banner_exploit_confirm` are host tools not present in the recipe invoker; reuse `bannerCandidates` + `parseServiceBanner` + `recordConfirmedNuclei` in Go instead of a banner_cve recipe step.
- Three new recipes live in existing packs (`port-service-enum`, `http-fingerprint`, `nuclei-service-cve`), so the pack count stays 32 and the ignored skill files need `git add -f`.
- No open ports returns successfully after a `no_open_ports` decision row; zero findings, no invoker calls (todo 29 owns the planner handoff).
- Evidence: `.omo/qa/28-branch.txt`, `.omo/qa/28-branch-neg.txt`; commit `7df32226`.

## Todo 29 -- ladder-to-planner handoff (2026-10-31)
- `runTypedGoalEngine` no longer marks the task done. After the autopilot loop it requires a persisted `report/done` row (`typedLadderComplete`), then queues the single handoff intent and starts `Engine.Run` so the worker claims it and the planner takes over.
- Handoff admission is shared: `Engine.enqueueHandoffIntent` backs both the rule recipe path (`enqueueRecipeHandoff`) and the typed ladder. Typed payload uses `decision_source=recipe`, `recipe_id=typed-ladder` (or the recon/enumerate recipe id), `handoff=true`, `llm_calls=0`.
- One handoff per task: `typedHandoffIntentID` scans intent payloads for `handoff+recipe`; recon/enumerate handoffs and the ladder tail share it.
- Budget=0 still completes the ladder and queues the handoff, but `handOffTypedLadder` records the budget decision and skips `Engine.Run`; the open intent is consumed on a later resume once budget allows.
- `typedEnumRunRecipe` now returns the whole `recipes.Result` so a `needs_llm` step in an enumerate recipe is not dropped; recon already had `Result` in scope.
- Tests: `TestTypedLadderHandoffEnqueuesPlannerIntent`, `TestTypedLadderHandoffSkipsPlannerWithoutBudget`, `TestTypedReconHandoffEnqueuesPlannerIntent` (all match `-run Handoff`).

## Todo 31 -- ladder progress events (2026-10-31)
- Phase lifecycle is a thin `progressRunner{inner: typedGoalRunner}` wrapped inside `runTypedGoalEngine`; autopilot is untouched. It emits `worker=recipe kind=phase` rows with `decision_source=recipe`, `phase`, `status=entered|done|failed`, `noise=0`, and `duration_ms`/`evidence_count` on done/failed. Because it wraps the same runner the test seam returns, full-ladder tests get the rows for free.
- Step starts use the new `recipes.StepStartHook` (`RunWithTransportHook`), invoked after the handoff check so a `needs_llm` step never gets a start row. Recon uses the hook; enumerate emits one start per actual recipe call site. Existing completion rows are kept and now also carry `phase` + `noise`.
- Noise is assigned in exactly one place: `enqueueHandoffIntent(..., noise)` sets `extra["noise"]=clampLadderNoise(noise)`. Rule handoffs pass `rec.Noise`, recon/enumerate handoffs pass `rec.Noise`, the ladder tail passes 0. Origin `recipe` no longer relies on `agent.EnqueueIntent` rule-noise resolution.
- `clampLadderNoise` lives in `server/progress.go` and is shared by phase rows, step rows, and handoff intents.
- Tests: `server/typed_progress_test.go` (7 entered + 7 done, SSE broadcaster parity, recon/enumerate start+done, recon handoff noise), `agent/planner_order_test.go` pure ordering, `agent/planner_order_db_test.go` persisted Frontier ordering. Evidence `.omo/qa/31-progress.txt` / `.omo/qa/31-progress-neg.txt`.
- Full `go test ./server` once panicked in a stale planner goroutine (`planner.todoFor` nil map, DB closed) ~100s in; it passed on the next full run and also passed without the new test file. The panic is a pre-existing engine-teardown race in older typed-goal tests that do not call `StopTask`; the new progress test does call `defer s.engine.StopTask`.

## Todo 31 fixup -- planner teardown flake (2026-10-31)
- `Planner.todoFor` now lazily creates `p.todos` under `todoMu`; zero-value `&agent.Planner{}` values used by budget/rule/service tests no longer panic when the fallback planner reaches `Plan`.
- Added `StopTask` defers to the typed-goal ladder tests (`TestTypedGoalPhaseLadderCreatesRowsWithoutLLM`, both engines in `TestTypedGoalPhaseResumesAfterRestart`, and `TestTypedLadderHandoffSkipsPlannerWithoutBudget`).
- `TestIntakeTypedTargetEntersPhaseLadderWithoutLLM` is async (`startAdmittedTask` goroutine), so a bare `StopTask` defer races the handoff: `StopTask` clears its delete barrier at the end, and the async `Engine.Run` can start afterwards. Wait for `s.engine.Started(task.ID)` before returning, then the defer stops the registered runtimes.
- Verified: 10/10 extra stress runs + the required 5 consecutive `go test ./server -run 'Activity|Progress|Typed|Handoff|Autopilot'` runs exit 0; full `go test ./server` exits 0 (228s). Fixup commit `c8a30cbc`.

## Todo 32 -- tracked-junk cleanup (2026-10-31)
- `.gitignore` gained a precise "Repo hygiene" block: `*.local.json`, `/imports/`, `forge_toolkit.egg-info/`, `reports/`, `/nuclei-templates/`. Used `/imports/` because `imports/` holds only generated feed data (`*.local.json` plus `target-feed.json` / `target-feed.snapshot.json`); no tracked files live there, so ignoring the whole dir keeps `git status` quiet without hiding source.
- Root-anchored `/nuclei-templates/` so only the root download cache is ignored; the tracked `report/` package is unaffected by plural `reports/`.
- Deleted the four literal-backslash `./\tmp\pytest-of-bryan\pytest-{434,436,437,438}\...\tools` dirs (empty) and the root `nuclei-templates/` helpers stub referenced as GAP-9.
- `tools/__pycache__/` and `logs/` were already covered by `__pycache__/` and `*.log`; no duplicate rules added.
- Evidence: `.omo/qa/32-lsfiles.txt` (no tracked matches + status), `.omo/qa/32-lsfiles-neg.txt` (check-ignore proof incl. `*.local.json`). `git ls-files` was already clean for junk; the remaining work was ignore rules + working-tree deletion.

## Todo 34

- `docs/` matches `.gitignore:159` (`docs/`) even though 18 docs files are already tracked. Moving untracked files into `docs/` therefore needs `git add -f`; the tracked-file update also needs `-f` on this git version. Did not edit `.gitignore` (out of scope).
- Moved `competitive-sources.txt` + `competitive-upgrade-report.md` together to `docs/research/` (report references the sources by bare filename, so sibling placement preserves it). `forge-throughput-plan.md` -> `docs/`. `add-cli-i18n.mjs` -> `scripts/` via `git mv`.
- Only tracked old-path reference was `docs/repo-layout.md` row, updated to `scripts/add-cli-i18n.mjs`. Left the legacy Chinese row text untouched per plan; did not adjust the stale "N tracked files" counts (out of scope).
- Evidence: `.omo/qa/34-root.txt`, `.omo/qa/34-root-neg.txt`. Historical tracked `.omo/qa/16-docs.txt` still mentions old paths but is prior QA evidence, not a live link.

## Todo 35 -- design tokens

- One font: registry.ts now only exports `geist` + `geistMono`; all per-font CSS blocks removed from globals.css. `data-font="geist"` is still set by the boot script so old cookies cannot switch fonts; stale non-geist cookie values simply fall back to the :root Geist stack.
- One accent: `oklch(0.64 0.17 36.44)` now drives `--primary/--ring/--sidebar-primary/--sidebar-ring` in globals :root/.dark and in all three presets. `--destructive` and chart palettes untouched.
- `theme.ts` is generated: edit preset/globals CSS then run `npm run generate:presets`; do not hand-edit the generated block.
- `PREFERENCE_DEFAULTS.theme_preset` is now `tangerine`; the `default` preset option still exists and now also previews the accent.
- Typography: added `--text-2xs: 0.6875rem` under `@theme inline`; replaced 111 arbitrary `text-[8|9|10px]` utilities (15 files) with `text-2xs` (112 occurrences including one pre-existing).
- Replacing a longer arbitrary class with `text-2xs` makes some JSX lines fit the print width, so run `npx biome format --write` on the touched files or `npm run check` gains format errors.
- Data-viz hexes now live in `src/lib/theme/graph-colors.ts` (IOC/coverage/exploration palettes, canvas chrome, `GRAPH_CANVAS_CLASS`). `forge-mark.tsx` uses `fill-primary`.
- Baseline correction: `app-sidebar.tsx` had a pre-existing `organizeImports` error; fixed to keep `npm run check` at the stated 1 error / 115 warnings.
- `exploration-graph.tsx` contains a NUL byte (git sees it as binary); edit with the Edit tool or perl/python in byte-safe mode.

## Todo 36 -- Progress tab + surface states

- `ProgressTab` reads history with paged `api.activity(taskId, { since, limit: 500 })` (loops to `cursor`), then opens the task SSE at `since=<max seq>`; merge by `seq` so history/SSE dedup and reconnect cannot duplicate rows. `EventSource` is guarded and closed on unmount.
- Ladder mapping is pure (`ladderFromActivities`, `phaseStatus`, `progressConnection`) so vitest covers phase grouping, step status, dedup, and the reconnect state without a live backend.
- Reconnect banner is `role="status" aria-live="polite"`; the last rows stay mounted. Empty card explains the typed ladder and shows the task goal.
- Adapter cards use `aria-disabled` + `tabIndex={0}` with a focus ring instead of native disabled; the read-only CLI adapter input is focusable the same way.
- MCP and skills pages now surface `api` failures with `Alert` + Retry instead of silently keeping an empty list.

## Todo 37 -- consistent user flows

- MCP add now chains `saveMcpServer` -> `refreshMcpServer(id)` -> `load()`; the verification toast is `mcpPage.foundTools` ("Discovered {count} tools"), errors use `refreshFailed`.
- `retryServer` shares the same discovery toast; `toggleEnabled` toasts `enabledToast`/`disabledToast` ("Enabled/Disabled: {name}") and reloads.
- LLM save, skills visibility, and tasks create were audited and already had the state change + toast, so they were left untouched.
- Full-page MCP tests live in `system/mcp/page.test.tsx`; they mock `@/lib/api` + `sonner` and must call testing-library `cleanup()` manually because vitest globals are off (no auto-cleanup, duplicate-role failures otherwise).
- Mock handler POST `/api/mcp` returns id 3 without mutating the list or defining tools for id 3; playwright route stubs are documented in `.omo/qa/37-flows.txt` for screenshots.

## Todo 38 -- a11y + visual-qa gate

- `npm run check` baseline error was only `src/lib/mock/handler.ts` format; `npx biome format --write` fixed it (0 errors / 115 warnings).
- The theme is cookie-driven (`theme_mode`/`theme_preset` are client-cookie preferences), not localStorage; Playwright visual QA must set `document.cookie` per mode before navigation or light/dark captures are byte-identical.
- Sonner used `next-themes` (not this app's provider) so dark screenshots still got light rich-colour toasts; switching the Toaster to `usePreferencesStore(resolvedThemeMode)` + `richColors` fixed theme-aware success/error colours without touching call sites.
- Controlled `Sheet` opened by a plain button (not `SheetTrigger`) closes with focus on `body` because Radix Dialog's default `onCloseAutoFocus` does `preventDefault()` and only focuses `triggerRef` (absent). Fix belongs in `SheetContent`: capture `document.activeElement` in `onOpenAutoFocus`, then `preventDefault()` + focus it in `onCloseAutoFocus`.
- Contrast audit must resolve colours with a canvas: Tailwind v4 emits `lab()`/`oklab()` and a naive `rgb()` regex silently skips most text.
- Tangerine preset override made destructive (0.64 L) fail in both themes and primary-foreground white on orange was 3.62:1. Token fixes (destructive default L values, primary-foreground near-black, muted-foreground 0.52 light) took the audit to 0 violations.
- Mock visibility GET previously always returned `{agents: []}`, so toggling a skill checkbox showed the toast but did not flip. Added a module-level `mockVisibility` map + `/visibility/*` GET/POST routes; useful for keyboard QA and demo.
- Keyboard evidence `.omo/qa/38-visualqa-neg.txt`; screenshots/report `.omo/qa/38-visualqa/` (gitignored).
