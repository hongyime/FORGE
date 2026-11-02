# Learnings

## P4 free connectors (server/connectors)
- Shared `httpClient` owns timeout/UA/body cap/per-source gap; `preflight` enforces OfflineStrict before any key/config check.
- Body cap: read maxBytes+1, reject with `errResponseTooLarge` rather than decode a partial payload.
- Common Crawl has no latest alias; discover collection id from `collinfo.json` and cache, else `ErrCollectionIDRequired`.
- URLScan and GitHub have no Env base-URL field; base lives on the struct so httptest can override without new env vars.
- Rate gaps zeroed in tests via `hc.gaps[...]=0`; tests never touch live network.

## P3 Autopilot (server/autopilot)
- Engine keeps its Store private, so Loop rebuilds lower phase records as Done before calling CanEnter; Current only returns the frontier or a higher Active phase, so the gate stays meaningful without a new phase API.
- Jitter RNG lives on Loop.seed (set in New), tests set l.seed=1; Sleep is injected so waits are recorded, not slept.
- Event actions: advance, phase_failed, blocked, complete. Human/record block returns nil; breaker logs blocked then returns the wrapped runner error.
- db.List(limit>0) returns the most recent N in chronological order (inner DESC, outer ASC).

## P6 Reporting (report/html.go, markdown.go, report.go, report_test.go)
- Existing `report.Markdown(Input)` stays intact; new shared `Report`/`Finding`/`EvidenceFile` model renders via `RenderHTML(*Report)` and `RenderMarkdown(*Report)`.
- HTML uses `html/template` (auto-escapes target-controlled findings); badge class comes from a fixed severity enum, never the raw string.
- Determinism: findings sorted severity-then-ID (string), evidence sorted by path; zero-value severity folds to "other"/INFO.
- `gofmt -l report` lists pre-existing files because core.autocrlf=true gives them CRLF; new files are LF and gofmt-clean (repo-wide baseline: 473 files).

## P7 Recipe transport contract
- `Step.Transport` normalizes to `local`; validation accepts only local/target/proxy. Existing recipes omit it and stay local.
- `Run` keeps its 4-arg signature (server untouched) and delegates to new `RunWithTransport`; nil transport pre-checks all target steps before any call and returns `recipe step N requires a target transport`.
- `target` steps dispatch only to `TargetTransport.Run(ctx, command)`; `proxy` and `local` still go through `ToolInvoker.Call`. Handoff steps need no transport.
- Seeded post recipes now mark `transport: target` (credential-discovery-baseline, credential-store-inventory, privesc-sudo-suid-posture, edr-process-inventory) and network probes mark `proxy`.
- Pack tests inject a passthrough transport that forwards to the recording invoker, preserving the old call-count assertions; the credential integration test's bash stub now implements `Run` too.

## R1 recipe dispatch + real authorization
- Rule model already had `action.skill`; dispatch was inert only because no seeded rule used it. Added `nuclei-exposure-scan` (priority 95) rather than inventing mappings for the three tool rules.
- `ruleState(goal, assets, authorized)` adds `target-authorization-confirmed` only from `HasApproval(taskID, target_authorization)`; asset/scope presence never grants it.
- `task_approvals` is `unique(task_id, kind)` with an upsert grant; kinds are target_authorization, exploit, credential_access.
- `POST/GET /api/tasks/{id}/approvals` sit behind the global `requireAuth`; `FORGE_SAFE_MODE` returns 409 via the existing `feedSafeMode()`.
- The nuclei recipe takes `{targets_file}`; `Engine.recipeTargetsFile` writes one URL/host per line to `<data>/recipes/<task>/targets.txt` (0600) for recipes that declare the var.
- Test split: YAML load + match is DB-free (`TestSeededNucleiSkillRuleAndRecipeLoad`); gated dispatch and endpoint behavior use the repo skip convention.

## P7 Distributed execution (server/bus, server/distributed)
- RESP client is stdlib-only: bounded `readLine` via `bufio.ReadSlice`, 1 MiB bulk cap, 4096 array cap, depth 8; context cancellation is an `AfterFunc` that sets an immediate conn deadline (no goroutine leak).
- `Conn` has a mutex so one conn can be shared by coordinator+worker; `Do` returns string/int64/[]any/nil or error for RESP errors.
- URL is parsed only for scheme/host/creds; nothing retains the raw URL, and dial/auth errors name only `host`, so passwords never leak.
- `distributed.New` returns `(nil,nil,nil)` before any dial when disabled or URL empty; bad scheme/host errors also avoid the URL.
- nil-receiver `Coordinator.Enqueue/Start` and `Worker.Run` are no-ops with one ASCII log line, which is how the disabled path stays provably side-effect free.
- Lease is `forge:lease:<id>` SET NX EX 600; release uses `context.WithoutCancel` + 2s timeout so shutdown still frees claims.
- Executors are injected later (New leaves them nil); coordinator Start errors without one, worker Run logs and leaves the task queued rather than dropping it.
- Tests use `net.Pipe` fake RESP and an in-memory Queue; no live Redis and no new go.mod entry.
- Lease release is compare-and-delete: `bus.CompareAndDelete` sends one `EVAL` (GET==ARGV[1] then DEL), so an expired/re-acquired lease is never freed by its old owner. `release` takes the owner token and logs only when it did not delete.
- `distributed.New` dials twice (coordinator + worker connections) because `Conn.Do` holds its mutex across a 5s `BRPOP`; sharing one conn would block `Enqueue`.
- Local `-race` is unavailable on this box: no gcc/clang, and Go's race detector requires cgo. Non-race suites pass; run race in CI or a machine with a C toolchain.


## Offensive recon/enum recipe packs
- Added 4 executable packs: service-enum-recipes, web-discovery-recipes, dns-intel-recipes, url-intel-recipes (4 recipes each), all `transport: proxy`, `prior_state: [target-authorization-confirmed]`, timeout <= 300, `continue_on_error: true` except the final planner handoff.
- Recipe runner Run (server/recipe_layer.go) supplies no TargetTransport, so any `transport: target` step would fail closed there. All network recipes are proxy; nothing executes on the victim.
- Free sources are one request each: crt.sh single JSON query, Wayback CDX limit=500, Common Crawl collinfo + index limit=500, GitHub repo search (optional GITHUB_TOKEN).
- Built-in wordlists live beside the pack (wordlists/common.txt, wordlists/names.txt) and are referenced as /app/skills/... to match the Docker image layout.
- Rule layer picks one rule per round via MatchBest, so rules share a (goal_type, asset_type) trigger only when the planner can take over between rounds; rules without a unique state (zone transfer, nikto, wayback, commoncrawl, github) were left out.
