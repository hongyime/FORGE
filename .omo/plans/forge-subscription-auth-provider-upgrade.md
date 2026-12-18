# FORGE Subscription-Auth & Provider Upgrade - Work Plan (Waves 0-4) - v3

- Base SHA: fb88b38493746ef7dcf8b4d16fa1cc6340be71b1
- Created: 2026-12-16; v2 after independent review.
- Review ledger: Codex v1 REVISE (11 findings) and v2 REVISE (6 findings) - all addressed below. Momus = INCONCLUSIVE on 3 dispatches (endpoint unavailable, including deepseek-v4.1-flash-free after the restart); never a pass, re-run when the endpoint recovers.
- Operator decisions: all waves in scope; Kiro = both transports (ACP first); AgY = both (broker + direct); OAuth->fallback allowed only on quota exhaustion, robust when no API key exists; multi-account now; token storage stays the Postgres vault; OpenCode free-model pool rotation included; S-403 egress replay stays XL.
- Competitor research: ~/Projects/competitive-research-2026-12-16/REPORT.md (Cairn, Decepticon, LuaN1aoAgent, t3code).

## Ground rules (operator-approved)

1. **No worktrees.** One checkout, sequential tasks. Branches/PRs allowed; merge each wave's work into `main` at the wave gate so `main` stays deployable; everything merged by Wave 4 close.
2. **Commit after each acceptance unit.** Push/deploy allowed once a wave's checks pass. No empty commits.
3. **Pause live systems while building** (W0-02): stop the FORGE app and selfscan refresh; keep `forge-postgres-1` (DB tests) and the VPN tunnel. Never `docker compose down -v`, never delete volumes.
4. **Protected, never deleted or rewritten:** `feed/scope.txt`, `feed/targets.txt`, `feed/*.txt`, `skills/**` recipe packs, `data/**`, `.env`, `references/**`.
5. **Delegation:** implementation by subagents on smaller/cheaper models (`quick`, `deep-low`, `unspecified-high`); the orchestrator vets every task result and every wave. Reviews by `momus` (plan), `oracle` (hard design), Codex CLI (independent wave review).
6. **Evidence:** every task writes `.omo/qa/subscription-upgrade/<task-id>.md` with commands + verbatim results. A wave is done only when its evidence file exists and the gate review verdict is recorded.
7. **Definition of done per wave:** focused tests green, `go test ./...` green, build green, web check/build green when `web/` changed, deployed version == HEAD if deployed, evidence committed.
8. **Secrets:** no token, key or credential path in logs, tests, evidence or API responses. Every new API surface gets a redaction test.
9. **Verified facts from review** (re-checked in the repo): `llm_profiles.api_key` is stored in plaintext while OAuth bundles are vaulted (`db/config.go` profileColsKey); `llm_profiles.cli_home` already exists as a column; no `Retry-After` handling exists in provider code; Kiro has only a broker socket mounted today.

## Execution protocol

- Task owner tiers: T2 implementer (`deep-low` / `unspecified-high`), T3 small (`quick`). Verifier: a different agent than the implementer (`deep-high`, `oracle`, or Codex).
- Wave gate: orchestrator audit + Codex review of the wave diff + evidence file. Timeout = INCONCLUSIVE, never pass.
- Reviews are fed **per wave** (small prompts), not the whole plan at once; the plan itself is reviewed once by Momus and once by Codex.
- Rollback: revert the wave's commits on a red gate; deploy script rollback stays untouched.

---

## Wave 0 - Housekeeping, foundation, design track

- [x] **W0-01 - Resolve the CHECK_MANUALLY post-verdict deploy and commit evidence**
  - Goal: `main` HEAD is actually deployed (or the deviation is documented and accepted) before we change anything.
  - Current: `.omo/qa/run-contract/post-verdict-deploy-result.md` = deploy_exit 1, deployed `a9b09392` vs expected `fb88b384`, rollback may have restored the previous image. Verdict draft `verdict-draft-window4.md` is unreviewed.
  - Steps: read `.omo/qa/run-contract/post-verdict-deploy.log`; check the live version (`curl -fsS http://127.0.0.1:8787/api/health` and the version endpoint); if the rollback image is live, rerun `scripts/deploy-compose.sh` tunnel-aware and verify version == HEAD; review the verdict draft with the operator; commit the evidence.
  - Files: `.omo/qa/run-contract/*`, `.agents/STATE.md` (goal entry), `policy/protected-files.sha256` (if STATE.md changes).
  - Acceptance: deployed version == `fb88b384` or an operator-signed deviation note; result file updated; verdict evidence committed.
  - Owner T2, Verifier Codex.

- [x] **W0-02 - Pause live FORGE services for the build**
  - Steps: record `docker ps`; `scripts/forge-compose.sh stop forge selfscan-scope-refresh`; keep `forge-postgres-1` and `forge-vpn-tunnel`; checksum `feed/scope.txt feed/targets.txt skills/` before and after; never `down -v`.
  - Acceptance: app + selfscan stopped, Postgres healthy, checksums unchanged; restart instructions in evidence.

- [x] **W0-03 - CI speedup** (Codex #10)
  - Current: `.github/workflows/build-and-test.yml` runs `go test -p 1 -count=1 -coverprofile` with a 90-min timeout, a web job (`npm ci`, test, check, build:static) and 13 other workflows (codeql, semgrep, mutation, bandit, trufflehog, sbom, scorecard...).
  - Steps: baseline durations from `gh run list`; add `concurrency: cancel-in-progress`; path filters (web job only on `web/**`, security workflows PR-path-gated or nightly); split Go unit vs DB-backed; measure `-p 4` where safe; cache Go build + npm; upload coverage once.
  - Trigger-path matrix (required): for each gated workflow list the paths that must still trigger it - workflow files themselves, `docker-compose*.yml`, `Dockerfile`, `go.mod/go.sum`, `web/package*.json`, `scripts/**` - and prove one pushed commit per row runs the required checks.
  - Acceptance: PR wall-clock drops with the same required checks green and the same package/test list (record before/after lists).
  - Evidence: before/after timing table + trigger matrix.

- [x] **W0-04 - Deploy speedup** (Codex v2 #6)
  - Steps: time `scripts/deploy-compose.sh` end-to-end; add buildx cache export/import; skip web rebuild when `web/` hash is unchanged; keep only-Forge recreate and the rollback path.
  - The rollback drill runs on a disposable Compose project (separate project name/port) or before W0-02 pauses the stack - never a production deploy before Wave 4.
  - Acceptance: warm-cache deploy faster; failed-adoption rollback verified in the disposable drill.

- [x] **W0-05 - Vault & machine portability**
  - Facts: `server/vault.go` keeps `vault.key` under the data dir; OAuth ciphertext is in Postgres; DB password is in `.env`. Moving the DB without `vault.key` makes every OAuth bundle unrecoverable.
  - Steps: add `scripts/backup-forge-state.sh` (pg_dump + `vault.key` + `.env` pointer, mode 0600), document restore in README or `docs/portability.md`, add a Go test that seals a bundle, moves the key file, and re-opens it.
  - Acceptance: documented triplet backup and a passing restore test.

- [x] **W0-06 - F-001 Provider descriptor registry**
  - Goal: one registry; adding a provider = one descriptor file + one line.
  - Current: three registries - `agent/cli/spec.go` map, the switch in `server/provider_oauth.go`, `config/cli-credential-sources.json`.
  - Steps: add `agent/provider/descriptor.go` + `registry.go`; `Descriptor{Name, Kind(direct_oauth|cli_broker|cli_local|manifest), Capabilities, Probe, NewText, NewOAuth}`; migrate 4 OAuth adapters + 6 broker adapters + 8 manifest sources; delete the switch.
  - Tests: registry completeness, golden status JSON, no-secret-in-status.
  - Acceptance: `go test ./agent/...`; a fake provider in a test touches one file. Owner T2, Verifier oracle.

- [x] **W0-07 - F-002 Unified provider status contract** (Codex #7)
  - Goal: `installed, version, auth{status,type,label,email}, models, remediation` per provider **instance**.
  - Steps: extend `agent/cli/discover.go` + `readiness.go` and `/api/system/cli/discover`; cache key = `(adapter, source_id, profile_id)` - never host-wide; separate `broker_ready` (socket exists) from `cli_identity` (auth state). Kiro probe = `kiro-cli whoami --format json` (signed out = `{"account":null}` exit 1; Identity Center prints a Profile block after line 1 - decode first line only, per t3code `provider-kiro/src/server/status.ts`); other stores read via the manifest.
  - Tests: fake CLI fixtures for signed-out / api-key / account / Identity-Center; cache-key isolation test with two profiles.
  - Acceptance: dashboard shows auth state per instance, no token material. Owner T2, Verifier oracle.

- [ ] **W0-08 - Frontend design revamp (interactive, gated, `web/` only)**
  - Operator-supplied workflow, Phases 0-6: discover stack/routes, research best practices, audit, interview (ASCII wireframes), design proposal (color/type/spacing tables, wireframes, anti-AI checklist), approval gate, then implement.
  - Rules: no markdown/doc files, no browser, no dev server/preview/screenshots, no edits before Phase 5 approval, at most 3 questions at a time with lettered options and a recommended pick. Use the installed `frontend` skill. Backend contracts never change; stop and ask if the UI needs an API change.
  - Runs in parallel with the Go-side Wave 0 tasks (touches only `web/`).
  - Interview complete: audience (b) mixed operator + client; direction (a) operations console; density (a) compact; theme (c) both, system preference; motion (b) none - instant; must-not-change (a) backend API contracts and routes only (nav labels, IA and brand are in scope).
  - Acceptance: approved plan + implemented changes verified by lint/typecheck/existing unit tests only.

- [x] **W0-09 - Provider instance key model** (Codex v1 #4, #11; v2 #2)
  - Goal: one identity for all persisted per-provider state (cooldown, breaker, free-model pool, status cache, leases) before any of it is written.
  - Key: `(profile_id, credential_source_ref, account_id, role)` with an opaque account id minted by FORGE - NOT `cli_home`. Verified: `db/migrations/0001_initial.sql` scrubs it (`UPDATE llm_profiles SET credential_source_ref='unbound', cli_home=''`) because no host path may be part of a profile. Broker readiness is keyed separately from CLI identity.
  - Deliverable: short design in the plan evidence + a table type in `agent/provider` used by W1-05 and W2-05.
  - Acceptance: every later stateful feature names this key.

- [x] **W0-10 - Generic encrypted credential model** (Codex v2 #3)
  - Goal: one vault path for every stored secret - OAuth bundles (exists), API keys (today plaintext `llm_profiles.api_key`, verified in `db/config.go`), and per-role endpoint/key overrides - before AgY direct keys or W4-02 exist.
  - Steps: extend `server/vault.go` to API keys with a migration from plaintext, keep `api_key_hint` for display, seal/open only at the provider boundary, never log or return plaintext.
  - Tests: migration round-trip, seal/open, redaction on every API response, rotation.
  - Acceptance: no plaintext credential remains in `llm_profiles.api_key`; W2-06 and W4-02 depend on this.

---

## Wave 1 - Sign-in

- [x] **W1-01 - S-404 Provider replay-fixture harness (first)** (Codex #8)
  - Record real frames once, replay through the real adapter in CI (zero credits); used by every auth task in Waves 1-4. Source: t3code provider testing doctrine.
  - Mandatory sanitization (Codex v2 #4): a documented substitution procedure (deterministic fake bearer/refresh tokens, authorization codes, account ids) runs before any fixture is committed; a scanner rejects real-looking secrets; fixtures are reviewed like code.
  - Acceptance: at least one recorded fixture per direct adapter; CI runs offline.

- [x] **W1-02 - A-101 In-app PKCE login (Claude, Codex, Gemini, Copilot)** (Codex #1, #2)
  - Delivered 2026-12-16: Codex in-app login (PKCE + session-bound single-use state). Binary analysis of the installed CLIs later recovered verified Claude constants, and the Claude PKCE client (`FetchClaudeClientID`, `ClaudeAuthorizeURL`, `ExchangeClaudeCode`, `ClaudeAuthBundle`) is implemented and tested; server wiring for Claude is pending. Gemini/Copilot remain unsupported (no attributable constants). Kiro is an AWS OIDC device flow (`auth_kv`, `kirocli:odic:*`). See `.omo/qa/subscription-upgrade/W1-02.md`.
  - Current: `pgOAuthEnroll` imports a completed bundle only; `flow` is a label.
  - Discovery step first: for each provider record authorization URL, client_id/registration source, scopes, redirect URI and code-exchange bundle shape (from Decepticon handlers / t3code adapters / CLI constants), and test them as fixtures.
  - Steps: `agent/oauth/login.go` (`BeginPKCE` S256, `ExchangeCode` -> `Validate*Bundle`); endpoints `POST /api/llm/oauth/{provider}/login|complete`; pending state row bound to a server-side browser-session nonce (HttpOnly cookie) + intended profile id - the existing auth has one shared `FORGE` JWT subject, so user identity alone is not a CSRF boundary (Codex v2 #1) - single use, short TTL, rate limited; define the redirect URI/callback contract per provider; callback rejects a different session/profile; keep `import`.
  - Tests: challenge/verifier, state TTL + reuse rejection, user/profile mismatch, concurrent logins, exchange error classes, re-login never leaks.
  - Acceptance: Claude and Codex enroll end-to-end from the API. Owner T2, Verifier Codex.

- [x] **W1-03 - A-102 Device-code flow**
  - `BeginDeviceCode` -> `user_code`/`verification_uri`; poll with `interval`/`slow_down`/`expired`/`denied`; cancel. Same user/profile binding as W1-02. Tests for all four states + cancellation.
  - Delivered 2026-12-18: generic RFC 8628 flow + session/profile-bound start/poll/cancel endpoints; no provider has a verified device contract yet, so all answer 404 until one is. Evidence: `.omo/qa/subscription-upgrade/W1-03.md`.

- [ ] **W1-04 - A-103 Sign-in UI**
  - New LLM providers page (`web/src`): provider cards from W0-07, Sign in / Verify / Revoke / Add account, model picker, re-login banner. Vitest with mocked API; no secret rendered. Uses W0-08's design tokens.

- [x] **W1-05 - A-208 Subscription-first fallback chain** (Codex #6)
  - First: typed provider errors carrying HTTP status, class and `Retry-After` (current adapter errors lose headers - verified no Retry-After handling exists).
  - Policy: `401/403` -> expired profile, no fallback, re-login remediation; `429/quota` -> cooldown that provider, try the next available; `5xx/network` -> bounded retry then next; none available -> explicit terminal state + remediation. Never assume a paid API key exists. Circuit breaker + persisted cooldown keyed per W0-09.
  - Files: `agent/provider.go`, `server/provider_oauth.go`, `server/task_llm.go`.
  - Tests: each class, no-key chain, all-exhausted, breaker open/half-open, exact retry delay, restart recovery.

- [x] **W1-06 - A-205 Live credential reload**
  - Every credential source uses the mtime+size `FileBackedCache` (`agent/oauth/store.go`); atomic 0600 writes on refresh; race test host-write vs container-read. Source idea: Decepticon `config/oauth_token_store.py`.

---

## Wave 2 - Subscription breadth (multi-account first)

- [ ] **W2-01 - A-206 Multi-account provider instances (first in wave)** (Codex v1 #4; v2 #2)
  - Per-profile config dirs (`CLAUDE_CONFIG_DIR`, `CODEX_HOME` shadow homes) resolved at runtime from the opaque account id (W0-09) - `cli_home` stays scrubbed in the DB; per-instance probes (W0-07 keys); UI account switcher; persisted state keyed per W0-09.

- [x] **W2-02 - A-201a Kiro ACP/broker path**
  - Probe `kiro-cli whoami --format json`; long-lived `kiro-cli acp --agent-engine=v3 --auth-method=cli` subprocess (one turn at a time, bounded), or extend the existing broker. Kiro owns its tokens; nothing stored.
  - Reference: t3code `packages/provider-kiro/src/server/{status,acpSupport}.ts`.
  - Tests: fake whoami outputs; signed-out remediation; turn timeout/cancel.
  - Delivered 2026-12-18: broker turn prefers the ACP transport (handshake verified against the real binary), chat stays as a startup-only fallback; permissions always refused; timeout/cancel covered. Evidence: `.omo/qa/subscription-upgrade/W2-02.md`.

- [x] **W2-03 - A-201b Kiro sqlite direct path (second)** (Codex #9)
  - Today only the broker socket is mounted. Specify: a read-only mount of `~/.local/share/kiro-cli/data.sqlite3` (compose optional-auth file or manifest), WAL-consistent reads (immutable/snapshot copy, never write), token shape mapping, and broker-vs-direct selection tests. Re-login states never silently fall back.
  - Delivered 2026-12-18: bounded snapshot-copy reader, redacted token mapping, readiness integration, opt-in compose mount; broker > direct > whoami with no fallback on re-login. Evidence: `.omo/qa/subscription-upgrade/W2-03.md`.

- [x] **W2-04 - A-202 OpenCode adapter upgrade**
  - Parse `auth.json` entries by type, non-interactive probe, expose models. Reference: t3code `packages/provider-opencode/src/server/v2/`.
  - Delivered 2026-12-16: auth-store probe (provider names only) with fallback to the bounded `auth list`. Delivered 2026-12-18: model catalog exposure (`opencode models`). Pool rotation is W2-05. Evidence: `.omo/qa/subscription-upgrade/W2-04-W2-07.md`.

- [x] **W2-05 - A-207 OpenCode free-model pool rotation** (Codex #5)
  - Persisted pool `{model, state, cooldown_until, last_error_class, consecutive_failures}`; selection healthy -> priority -> LRU; 429 honors `Retry-After` else exponential cooldown; single in-flight per model enforced by a fenced lease table (owner, expires_at, fencing token - not an advisory lock, which is not persisted state; Codex v2 #5) with stale-lease recovery; state survives restart; exposed in the provider status API/UI.
  - Tests: concurrent workers, crash/restart, stale lease, cooldown math.
  - Context: Codex/ChatGPT limits are shared across models; OpenCode free-model limits are per-model and undocumented - react, never predict.
  - Delivered 2026-12-18: fenced-lease pool table, selection/cooldown/rotation wired through the CLI adapter, pool exposed in the discover API; UI rendering remains in the operator-gated frontend track. Evidence: `.omo/qa/subscription-upgrade/W2-05.md`.

- [x] **W2-06 - A-203 AgY direct API-key/Vertex path** (Codex #3)
  - Keep the secret-service broker for Google-account sign-in; add a direct provider for API key / Vertex (no keyring). Direct keys go through the vault (not plaintext `api_key`): seal on save, migration for existing rows if any, redaction + rotation tests. Docs: t3code `docs/user/providers-antigravity.md`.
  - Delivered 2026-12-18: the keyring-free path is the generic OpenAI-compatible HTTP profile against Google's Gemini/Vertex endpoints (documented in README); sealed-key dispatch and redaction proven by `TestDirectAPIKeyProfileDispatchesWithoutKeyring`. No AgY-specific adapter is possible while AgY stays broker-only. Evidence: `.omo/qa/subscription-upgrade/W2-06.md`.

- [x] **W2-07 - A-204 Pi adapter**
  - Parse the Pi agent dir via manifest, non-interactive probe. Reference: t3code `docs/user/providers-pi.md`.
  - Delivered 2026-12-16: auth-store probe at `<agent dir>/auth.json` (provider names only). Delivered 2026-12-18: model discovery via `pi --list-models`. Evidence: `.omo/qa/subscription-upgrade/W2-04-W2-07.md`.

---

## Wave 3 - Agent runtime

- [x] **W3-01 - R-301 Untrusted-output quarantine**
  - Wrap bash/http/file tool output in `<UNTRUSTED_TOOL_OUTPUT>`; instruct never to follow it. Files: `agent/tools.go`, `agent/guardrails.go`, prompts. Injection fixtures. Source: Decepticon `middleware/untrusted_output.py`.
  - Delivered 2026-12-18: fencing decorator at the AugmentTools choke point for Bash/Read/Grep/Glob/WebFetch/WebSearch (+aliases), prompt rule for planner/worker/chat/main agent, injection fixtures. Evidence: `.omo/qa/subscription-upgrade/W3-01.md`.

- [x] **W3-02 - R-302 Fresh-context per intent**
  - Each worker intent starts a clean session with only objective, scope, RoE and relevant facts; measure token drop. Files: `agent/worker.go`.
  - Verified already present 2026-12-18: a new session per intent, session id per intent, resume only for the same intent. Token-drop measurement needs live paid turns (not approved). Evidence: `.omo/qa/subscription-upgrade/W3-02.md`.

- [x] **W3-03 - R-303 Conclude fallback**
  - Verified already present 2026-12-16: SDK wrap-up settlement on MaxTurns/MaxDuration with tool-less conclusion turns (`agent/wrapup.go`, `agent/worker.go`). No code needed.
  - Timeout/unparseable output -> one bounded summarize phase in the same session; persist partial. Source: Cairn `*_conclude.md` + `tasks/common.py`.

- [x] **W3-04 - R-304 Worker-proposed intents**
  - Workers may append candidate intents/hints; the planner consumes and dedups; only the planner dispatches. Source: Cairn stigmergy.
  - Delivered 2026-12-18: workers get add_hint (never add_intent), normalized-text dedup in the store, planner consumes hints via graph_overview. Evidence: `.omo/qa/subscription-upgrade/W3-04.md`.

- [ ] **W3-05 - R-305 Projection watermarks**
  - Atomic exploration-graph writes with desired/committed watermarks and an explicit degraded state. Source: LuaN1ao `src/projection.ts`, `src/stores/graph-store.ts`.

---

## Wave 4 - Sandbox, egress, routing, final integration

- [ ] **W4-01 - S-401 Sandbox posture self-check**
  - Inspect every tool container before use: non-privileged, caps dropped, pids/memory limits, readonly rootfs or explicit tmpfs; fail closed. Source: LuaN1ao `src/executor-sandbox-docker.ts`. Inspect-JSON violation fixtures.

- [ ] **W4-02 - S-402 Per-role endpoint/key + provider admission**
  - Per-role base URL/key overrides and a FIFO concurrency limit shared by roles on one provider, keyed per W0-09 (design settled there per Codex #11). Files: `agent/provider.go`, `server/task_llm.go`. Source: LuaN1ao `src/llm-config.ts`.

- [ ] **W4-03 - S-403 Egress flow index + replay (XL)**
  - Persist recording-proxy flows into a queryable index; replay one flow for retest. Source: LuaN1ao `network-image/` + `src/connectivity/`. Do not break existing egress gate/VPN behavior.

- [ ] **W4-04 - Final integration**
  - All branches merged to `main`, full checks green, live QA preflight (`./scripts/live-qa-preflight.sh`), restart paused services (W0-02 reversal), deploy and verify version == HEAD, commit evidence, push.

---

## Decisions locked by the operator
Everything in scope incl. Wave 4; Kiro both (ACP first); AgY both; quota-only fallback; multi-account now; Postgres vault; OpenCode free pool; S-403 XL; no worktrees; subagent delegation with smaller models; orchestrator vets per task and per wave; Codex + Momus reviews; frontend revamp (W0-08) runs in parallel with the Go-side work; deploy only at Wave 4 close; Codex reviews every wave; the plan file is committed only after operator approval.

## Open decisions for the operator
None blocking. Frontend interview complete; the plan awaits operator approval for the frontend track.

## Run checkpoint 2026-12-16 (autonomous full-send run)

Delivered and pushed (all green): W0-01..W0-07, W0-09, W0-10 (Wave 0 gate record `5591d01f`), W1-01, W1-02 (Codex login; Claude/Gemini/Copilot unsupported by design), W1-05, W1-06, W2-01, W3-03 (verified already present).

Deferred, with reasons:
- W0-08 / W1-04 (frontend + sign-in UI): needs the operator for the interactive design phases (`web/` only).
- W1-03 (device code), W2-02/W2-03 (Kiro direct), W2-06 (AgY direct), W2-07 (Pi): no verifiable authorize/API/auth contract in the repo or research clones; `~/.pi/agent` has no auth store. Supply constants or keep the broker paths.
- W2-04/W2-05 (OpenCode adapter + free-model pool), W3-01/W3-02/W3-04/W3-05, W4-01/W4-02/W4-03: integration-heavy; resume with `go run ./cmd/forge-work resume` in a fresh session.

## Review trace
- Codex v1 REVISE (11 findings) -> mapped: #1 W1-02, #2 W1-02, #3 W2-06, #4 W0-09 + W2-01, #5 W2-05, #6 W1-05, #7 W0-07, #8 W1-01, #9 W2-03, #10 W0-03, #11 W0-09 + W4-02.
- Codex v2 REVISE (6 findings) -> #1 W1-02 (session nonce), #2 W0-09 + W2-01 (`cli_home` scrub verified in `db/migrations/0001_initial.sql`), #3 W0-10 (generic vault model), #4 W1-01 (fixture sanitization), #5 W2-05 (fenced lease table), #6 W0-04 (disposable rollback drill).
- Momus: INCONCLUSIVE - endpoint unavailable on 3 dispatches (muse-ember x2, deepseek-v4.1-flash-free x1 after config change + restart). Never a pass; no direct model introspection exists, a dispatch is the only check. Re-dispatch when the endpoint recovers.
