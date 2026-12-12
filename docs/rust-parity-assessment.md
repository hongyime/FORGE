# FORGE Rust Parity Assessment -- READ-ONLY

**Date:** 2026-10-13 (Asia/Singapore)
**Repo HEAD examined:** `5e3518d3` -- "docs: finalize autopilot phase runner handoff"
(2026-10-13 23:03:14 +08), on 3410 at `~/Projects/forge`
**Method:** Static read-only inspection only. No code changed, no commits made,
no tests executed, no services started/stopped, no live-loop process touched.
All line counts, route counts and status values below were read from the tree
at the HEAD above. A reviewer can re-derive every claim with the
"Reviewer re-checks" section at the end.
**Scope:** The 13 Rust crates under `native/crates/` vs the Python tree under
`forge/` (615 `.py` files, 309,937 lines, excluding `__pycache__`), plus the
live autopilot loop (`forge/autopilot/loop.py`, `forge/automation_cycle.py`).

## Verdict (one paragraph)

**Full cutover to Rust is not possible today, and deleting Python now would
delete behaviour, not duplication.** The Rust workspace is real but narrow:
`forge-domain` has genuine contract coverage; `forge-storage` has a real
SQLite schema + audit chain and a Postgres workflow-state store; `forge-server`
is a real axum skeleton; the other crates are predominantly *models, enums,
pure functions and in-memory fixtures* for behaviour that still only executes
in Python. The live autopilot loop has **no Rust executor at all** -- no crate
owns `loop.py` / `automation_cycle.py`. The optimistic cutover plan
(`docs/rust-cutover-plan.md`, "fully shadowed", "~3-4 weeks") is contradicted
by the code and by `docs/RUST_CUTOVER_REMAINING.md` ("~10-15%", "skeleton HTTP
shadow"). This assessment sides with the code and with the REMAINING document.
The honest remaining work is measured in **waves (W7-W18 scale), not days**,
with the autopilot loop -- not the Compose API flip -- on the critical path.

## What "parity" means here (and why the spec does not settle it)

There is **no single per-crate coverage manifest** that defines parity for all
13 crates. What exists is a patchwork, and the pieces disagree:

| Source | What it actually says | Trust |
|---|---|---|
| `native/crates/forge-domain/tests/fixtures/manifest.json` ("task-3 coverage manifest") | Fixture **provenance** manifest: file names, byte counts, SHA-256, capture hashes for ~10 fixture files. It does **not** list coverage, crates, or acceptance criteria. | Fixture integrity only |
| `native/migration/domain-contracts.json` | 118 domain-contract entries. `complete_t3: true`. **But only 52 are `implemented_fixture_verified`; 66 are `reference_only`** (64 owned by T7, 1 by T11, 1 by T12), with residual text such as "Storage/runtime implementation belongs to owner". | Partial |
| `docs/rust-cutover-plan.md` | Claims "118/118 `implemented_fixture_verified`" and "fully shadowed". | **False against the ledger file** (52/118). Do not rely on its S1/S8. |
| `native/migration/domain-contracts.json` entry residuals (implemented ones) | "Source-derived JSON-boundary parity ... **Not a claim of exhaustive input-space equivalence**." | Binding: parity here = JSON-boundary parity, not behavioural parity |
| `docs/RUST_CUTOVER_REMAINING.md` | "~10-15%", "domain crates are real. Everything above them ... is not." Lists W7-W18 waves. | Consistent with the code |
| `native/xtask/src/*_verify.rs` | In-memory canary checks over Rust types (e.g. "ProgressEvent must not leak secret", "JwtClaims workspace isolation"). No network, no DB, no Python cross-execution. | Type-level, not behavioural |
| `.agents/STATE.md` | "T3-T36 complete", "T1/T2 partial remain". T3-T36 acceptance was for the *model/scaffold* waves, not for end-to-end behaviour. | Milestone bookkeeping, not parity proof |

**Working definition used in this assessment.** A crate is "done" only if a
Python behaviour that a user/operator can observe (a CLI verb that runs, an
HTTP route that returns real data, a pipeline step that calls a real tool, a
row that is written/read back) has a Rust implementation that does the same
thing against the same inputs. Type/enum/pure-function parity is recorded as
"DONE (model)" and never counted as behavioural parity. Where this assessment
could not verify a claim statically, it says "unverified" rather than "done".

## Scale context

| Side | Size |
|---|---|
| Python `forge/` | 615 files, 309,937 lines |
| Rust `native/crates/` (all 13 crates, src + tests) | ~27,650 lines total (see per-crate counts) |
| Python route decorators (`forge/webui/*.py` + `forge/api/routes/*.py`) | 108 `@router` / `@app` decorators |
| Rust `forge-server` routes | 5 API routes + 2 web UI routes (see S11) |
| Python CLI | `forge/cli.py` 13,839 lines + `forge/cli_registry.py` 356 lines + ~20 registrar modules |
| Rust `forge-cli` | 410 lines total; binary exits `UserError` for every recognised command |
| Rust workspace test claim in older docs | "779 tests green" / "792 passed" (2026-10-10) -- **not re-run here** (read-only); counts are historical, not re-verified |

## Per-crate assessment

### 1. `forge-domain` -- DONE (model + JSON-boundary contracts). REMAINS: behavioural parity, config load parity.

- **Size:** 10,311 lines, ~70 `.rs` files, ~30 integration test files.
- **DONE:**
  - Enums, scalars (`JsonInt/JsonBool/JsonFloat`, bounded ints), IDs, timestamps,
    secrets (`SecretString`), JSON-boundary helpers (`json_boundary.rs`,
    `python_repr.rs`), graph types (`graph/`), config types (`config/`:
    budgets, counts, flags, strings, string-lists, snapshot), models
    (`models/`: commands, credentials, descriptors, discovery, findings,
    hash/source credentials, reference, reports).
  - 52/118 `domain-contracts.json` entries `implemented_fixture_verified`
    (all T3-owned): enum wire round-trips, boundary rejection
    (case/whitespace/unicode/non-string), graph parity/coercion fixtures.
- **REMAINS:**
  1. The other 66 ledger entries are `reference_only`, owned by T7/T11/T12
     (storage/runtime). They are **not** domain gaps, but they are not done
     either -- they are deferred to those crates (see S5/S6).
  2. Parity is JSON-boundary only per the ledger residual. No claim of
     exhaustive input-space equivalence; pydantic validator behaviour beyond
     the fixture cases is unverified.
  3. Full `ForgeConfig` load/validation/env-precedence parity vs
     `forge/config.py` was **not proven** by this read (config *types* exist;
     the loader path was not traced end-to-end). Treat as unverified.
- **Cutover-blocking?** No for types; yes if any later crate assumes config
  loading is ported (it is not proven).

### 2. `forge-policy` -- DONE (model: opsec scope pure functions + RBAC sets). REMAINS: stateful governance gate, auth, policy engine.

- **Size:** 938 lines (`lib.rs`, `rbac.rs`, `scope.rs`).
- **DONE:**
  - `scope.rs` ports `forge/opsec/scope_gate.py` pure functions: `normalise`,
    `matches_scope_entry` (exact, URL-host, `*.example.com` wildcard, CIDR),
    `scope_entries_from_list`, `assert_in_scope`, `email_address_in_scope`.
    CIDR uses `std::net::IpAddr` parsing.
  - `rbac.rs` permission sets match `forge/webui/rbac.py` constants
    (`VIEWER/OPERATOR/OWNER`, `LEGACY_PERMISSIONS`, `DEFAULT_ROLES`),
    `permissions_for_roles`, `permission_matches`.
- **REMAINS:**
  1. `forge/governance/scope_gate.py` `ScopeGate` class: **no Rust
     equivalent** -- pre-parsed CIDR networks, `from_env`, `is_in_scope` /
     `validate` with correlation IDs, `_url_in_scope` / `_ip_in_scope` /
     `_domain_in_scope`, audit decision emission, `load_scope_from_db`.
  2. `scope_entries_from_payload`, `url_scope_filter`, `assert_url_in_scope`
     (opsec module): no Rust equivalent.
  3. `forge/webui/auth.py` `Principal`, `mint_token`, `verify_principal`,
     `verify_token`, `validate_jwt_secret`: no Rust equivalent (see S11 --
     server middleware is presence-only).
  4. `forge/webui/auth_dependencies.py`, `route_authorization.py`,
     `workspace_access.py`: no Rust equivalent.
  5. `forge/governance/policy_engine.py`, `safe_mode.py` (SafeModeEnforcer):
     no Rust equivalent.
- **Cutover-blocking?** Yes -- the governance gate + JWT auth are on the
  critical path (Stage 1). The pure opsec functions alone do not enforce
  scope for a running service.

### 3. `forge-crypto` -- DONE (model: connector-secret envelope). REMAINS: store layer, key sourcing, opsec envelope, JWT signing.

- **Size:** 490 lines (`lib.rs`, `connector_secrets.rs`) + 1 cross-language test.
- **DONE:**
  - AES-256-GCM + PBKDF2 envelope compatible with
    `forge/connectors/secrets.py`: `derive_key`, `encrypt`, `decrypt`,
    `key_fingerprint`, `secret_context`. Cross-language fixture test vs
    pycryptodome vectors. `Zeroizing` key material. No I/O (callers supply
    key material).
- **REMAINS:**
  1. SQLite store layer in `forge/connectors/secrets.py`: `store_connector_secret`,
     `list_connector_secrets`, `get_connector_secret`,
     `resolve_connector_secret_value`, `connector_secret_readiness`,
     secret audit, secret-ref validation/redaction -- **none in Rust**.
  2. Key-material sourcing: `_master_key_material`, `_persistent_key_hint`,
     persistent-env reload commands, Windows persistent env -- none in Rust.
     Rust callers must supply key material; there is no sourcing story.
  3. `forge/opsec/crypto.py`: `encrypt_string` / `decrypt_string` /
     `is_encrypted`, v1-compat derivation, passphrase sourcing -- no Rust
     equivalent.
  4. JWT signing/verification: no Rust implementation (jsonwebtoken or
     equivalent). `forge-server` only checks Bearer presence (S11).
  5. Engagement-key handling (`FORGE_ENGAGEMENT_KEY`, v2 invariant V17):
     no Rust equivalent.
  6. Hash-chain itself lives in `forge-storage` audit (S5), not here -- do not
     double-count it as crypto done.
- **Cutover-blocking?** Yes for any service that mints/verifies tokens or
  reads connector secrets from the DB (Stage 1).

### 4. `forge-adapters` -- DONE (model: plugin registry + process runner + fake adapter). REMAINS: every real connector and tool wrapper.

- **Size:** 1,066 lines (`lib.rs`, `plugins.rs`, `process_runner.rs`,
  `tool_adapter.rs`).
- **DONE:**
  - `NativePlugin` trait, `PluginRegistry`, `CapabilityManifest`
    (`handles`, `validate_plugin_id`), `TaskSpec` / `TaskResult`.
  - `ExternalPluginRunner`: tokio subprocess spawn, 1 MiB output cap,
    60 s default timeout.
  - `ToolAdapter` trait + `DeterministicFakeAdapter` (new / unavailable /
    failing) for tests.
- **REMAINS:**
  1. **No real connector adapters.** `forge/connectors/` (registry, runner,
     discovery, identity, CTI, validation_import, strix_findings, secrets,
     binaries, opengraph, CLI) has no per-connector Rust adapter.
  2. No connector catalog manifests, no plugin validator, no secret-store
     integration for connectors.
  3. No real OSINT tool wrappers: subfinder / httpx / katana / nuclei,
     theHarvester, Sherlock, GHunt, Maigret, Holehe/Epieos, PhoneInfoga,
     SearXNG -- none have Rust runners (the process runner is generic; no
     tool-specific parsing exists).
  4. No Playwright/crawler adapter (see cutover-plan GAP-2).
  5. No MCP / skills / binary-discovery (`FORGE_HOST_CONNECTOR_BIN_DIR`)
     wiring.
- **Cutover-blocking?** Yes -- discovery and the autopilot scan phases need
  real adapters (Stage 3).

### 5. `forge-storage` -- DONE (model + real SQLite/Postgres pieces). REMAINS: main data-plane CRUD, migration equivalence, retention persistence.

- **Size:** 4,559 lines (`audit.rs`, `control.rs`, `direct_connect.rs`,
  `engagement_ids.rs`, `schema.rs`, `platform/`).
- **DONE:**
  - SQLite schema `SCHEMA_VERSION = 48`, `apply_schema`,
    `statement_count`, `table_names` (incl. TDD tests for idempotency,
    CHECK constraints, FK self-references).
  - Control DB: `ensure_control_schema`, workspace upsert/membership/
    existence, `normalize_workspace_id`.
  - Audit hash chain: `append_control_audit_event`,
    `verify_control_audit_chain`, `list_control_audit_events`,
    `control_audit_hash`, `canonical_json`.
  - Engagement-ID allocation (`allocate_engagement_id`, sequence peeking).
  - `direct_connect` / `direct_connect_memory` SQLite helpers.
  - Postgres workflow state (T9, sqlx): `PgPool` factory, schema init,
    health probe, `WorkflowStateStore` (checkpoints, heartbeat, history,
    `mark_corrupted`), row types for 3 tables.
- **REMAINS:**
  1. **Main application data-plane CRUD is missing**: no Rust equivalent
     for findings / evidence / seed / engagement-row read/write beyond
     schema-apply + control/audit + workflow-state. No per-engagement
     SQLite data access layer.
  2. Migration equivalence unproven: Python has 2 Alembic versions
     (`alembic/versions/`) vs Rust `SCHEMA_VERSION = 48` -- different
     migration systems; no verified statement that Rust schema == Python
     schema for all tables (the cutover plan asserts this; this read did
     not verify it).
  3. No retention / legal-hold persistence (types exist in
     `forge-operations`; no storage implementation).
  4. No Supabase sync / remote state.
  5. No backup/restore.
  6. Postgres integration tests are gated on a live Postgres (`BLOCKED`
     receipts when unavailable) -- not proven in this read.
- **Cutover-blocking?** Yes -- every stateful cutover needs the data plane
  first (Stage 2). This is the most genuinely-implemented crate after
  `forge-domain`, but it is not a full storage parity.

### 6. `forge-runtime` -- DONE (model: in-memory bus + workflow state machine). REMAINS: real dispatch, durable bus, worker runner.

- **Size:** 1,740 lines (`bus.rs`, `coordinator.rs`, `engine.rs`,
  `message.rs`, `redis_bus.rs`, `scheduler.rs`).
- **DONE:**
  - `LocalBus` / `EventBus` (tokio broadcast), `AgentMessage` /
    `BusEnvelope` encode/decode, `ALLOWED_TOPICS`, queue-depth constant.
  - `WorkflowEngine`: `start_workflow` / `advance_stage` / `fail_stage` /
    `get_run` / `active_workflow_ids`.
  - `WorkflowScheduler`: lock, stale-threshold, max-per-tick.
  - `RedisBus` struct + URL helpers + `next_backoff_ms`.
- **REMAINS:**
  1. **`TaskCoordinator` dispatch is a stub.** `coordinator.rs` contains
     the comment "Stub execution (real dispatch: T11)" and fabricates a
     `{"status": "completed"}` result without calling any plugin. No task
     ever executes.
  2. No plugin execution path (coordinator -> adapters) -- the T11 handoff
     was never implemented.
  3. No durable/distributed bus semantics proven: RedisBus exists as a
     struct; no end-to-end publish/subscribe execution against a live Redis
     was verified here.
  4. No worker runner (`forge/core/runner.py`), no task fan-out /
     backpressure, no watchdog / resume execution.
  5. No orchestration (`forge/orchestration/`, `forge/bus/`) parity.
- **Cutover-blocking?** Yes -- the pipeline cannot run without dispatch
  (Stage 3). This is the single most load-bearing stub in the workspace.

### 7. `forge-discovery` -- DONE (model + pure helpers + fixture pipeline). REMAINS: all real discovery (no network in the crate).

- **Size:** 3,441 lines (`artifacts.rs`, `enrichment.rs`, `feed.rs`,
  `lib.rs`, `pipeline.rs`, `resume.rs`, `scoring.rs`, `seed.rs`,
  `snapshot.rs`, `validation.rs`).
- **DONE:**
  - Artifact classification + limits (1 MiB head read, 10k zip entries,
    50 MiB uncompressed), zip-bomb check, KOLY/DMG detection.
  - Identity normalisation (email / username / phone / company / social URL).
  - Target-feed importer: `FEED_SCHEMA_VERSION = "target-feed.v1"`,
    64 MiB / 100k-item caps, `FeedImportResult`.
  - In-memory pipeline: `PipelineState`, `StageResult`,
    `run_pipeline_fixture` over fixture inputs; scoring, validation,
    enrichment, seed, snapshot, resume types.
- **REMAINS:**
  1. **No network.** Crate deps are `serde` / `serde_json` / `zip` only --
     no `reqwest`, no DNS, no HTTP, no subprocess. No discovery step can
     touch the network from this crate.
  2. No real discovery: DNS / port scan / subdomain enumeration / crawler /
     Playwright, subfinder / httpx / katana / nuclei -- none implemented.
  3. No breach lookups (HIBP / Dehashed / local breach / Xposed), no
     key-scanner execution, no login probes.
  4. No cloud auto-scan (AWS/Azure/GCP/Supabase/Firebase audits in
     `forge/phase4/`).
  5. No phase A-M dispatch, no `phase0`-`phase4` execution. The pipeline
     runs fixture inputs only; it is a state machine, not an engine.
  6. No live feed fetching (GitHub/Supabase scans, seed drops) -- the
     autopilot's `feed_fetch` / `connected_services_scan` phases have no
     Rust executor (see S14).
- **Cutover-blocking?** Yes -- kill-chain and autopilot discovery need real
  collectors (Stage 4).

### 8. `forge-reporting` -- DONE (model: graph + template report + raw exports). REMAINS: all non-template providers, dashboard, review workflow.

- **Size:** 1,362 lines (`graph.rs`, `lib.rs`, `reports.rs`).
- **DONE:**
  - `AttackGraph`: entities / relationships / ownership claims, tier-zero
    keys/candidates, `export_attack_graph` (formats).
  - `ReportFamily` (6 families), `ProviderCascade`
    (`template_only` / `auto` / `full`), `ReportContext`,
    `SeveritySummary` / `FindingSummary`, `ReportArtifact`.
  - Deterministic template renderer (`render_template_report`, always
    succeeds), raw JSON/CSV export, `checksum_sha256_hex`.
- **REMAINS:**
  1. **Only the template provider executes.** `llama_cpp`,
     `openrouter_free`, Kiro/Claude/Codex CLI detection are enum variants
     with no clients (cutover-plan GAP-4). `auto`/`full` cascades cannot
     actually call a non-template provider.
  2. No `forge/phase6/` parity: `report_synthesizer.py`,
     `aggregate_stats.py`, `artifact_inventory.py`, `llm_validator.py`.
  3. No dashboard renderer (`forge/reporting/dashboard.py` -- the
     autopilot's `dashboard` phase target), no static dashboard.
  4. No Maltego export, no report review workflow, no HTMX/React report
     views.
- **Cutover-blocking?** Partial -- template reports could ship early, but
  dashboard + review + LLM cascade are blocking for full reporting parity
  (Stage 4).

### 9. `forge-operations` -- DONE (model: monitoring / ops / parity-ledger / remediation types). REMAINS: all execution (no HTTP, no scheduler run, no ticket sync).

- **Size:** 1,571 lines (`lib.rs`, `monitoring.rs`, `operations.rs`,
  `parity.rs`, `remediation.rs`).
- **DONE:**
  - Monitoring: `MonitoringPolicy` (`is_due`), `Alert` (+ `suppress`),
    `ExposureMetric` (observe/close), `MonitoringSnapshot` (diff,
    `is_stable`, `diff_fingerprint`).
  - Operations: retention preview/apply/blocked + `LegalHold`,
    `WorkspaceMember` (+ `can_write`), `AuditEvent` append helper,
    `AutostartGate` (`all_pass` / `blockers`).
  - Parity ledger: `ParityReceipt`, `LedgerCheck` (wave4/full),
    `service_parity_summary`, `wave4_receipts`.
  - Remediation: `RemediationStatus`, `RiskAcceptance`
    (+ `state(now)`), `TicketKind` (GitHub/Jira/ServiceNow/Tines/Splunk/
    Torq), `TicketEvent` (mark delivered/failed), `RemediationItem`
    (accept-risk / retest / overdue).
- **REMAINS:**
  1. **No ticket clients.** No HTTP in the crate (deps: serde/serde_json
     only). No Jira/ServiceNow/GitHub/Tines/Splunk/Torq API calls; ticket
     events are in-memory state transitions only.
  2. No monitoring runner / scheduler execution, no scheduled snapshots,
     no alert delivery.
  3. No automation: `automation_cycle.py`, `automation_policy.py`,
     `automation_priority_scoring.py`, `automation_self_heal.py`,
     `automation_secret_auto_feed.py`, `automation_target_feed.py` -- no
     Rust equivalents.
  4. No autopilot loop (see S14) -- this crate has the *types* an autopilot
     would use, not the loop.
  5. No CTI refresh, no inbox/queue processing, no remediation execution /
     retest runs.
- **Cutover-blocking?** Yes -- the autopilot loop + monitoring + remediation
  execution live here conceptually and are unimplemented (Stage 5).

### 10. `forge-cli` -- DONE (model: command routing enums). REMAINS: every command handler.

- **Size:** 410 lines (`cli.rs`, `lib.rs`, `bin/forge.rs`).
- **DONE:**
  - `CommandKind` (public commands incl. `kill-chain`, `automation`,
    `doctor`), `HiddenCommandKind` (incl. `recon`, `evasion`, `exploit`,
    `auth`, `post`), `route_command`, `ExitCode` (0/1/2),
    `requires_roe` / `is_read_only` / `from_str`. The cutover plan's
    "25 public + 9 hidden" routing surface is modelled.
- **REMAINS:**
  1. **The binary is an explicit skeleton.** `bin/forge.rs` header:
     "SKELETON -- command execution not yet implemented (Phase 2 target)."
     Every recognised command prints "not yet implemented in Rust",
     suggests the Python fallback, and exits `UserError(1)`.
  2. Zero handlers: no `kill-chain`, no `doctor`, no `automation`, no
     `monitoring`, no `remediation`, no `graph`, no `connectors`, no
     `workspaces`, no `retention`, no `autopilot`, no `targets`, no
     `feeds`, no `dashboard`, no `exploitation`, no `menu`/TUI.
  3. No flag/argument parsing beyond `argv[1]`; no `--help` per command;
     no `--version` (help text only).
  4. Hidden-command execution paths (cutover-plan GAP-1: offensive
     primitives, `rust_core` FFI) are unimplemented in Rust.
- **Cutover-blocking?** Yes for operator cutover -- but **last**, not first:
  handlers depend on every other crate (Stage 7). Do not port CLI handlers
  before the crates they call exist.

### 11. `forge-server` -- DONE (model + axum skeleton: 5 API routes, presence-only auth). REMAINS: the entire business API.

- **Size:** 1,213 lines (`api.rs`, `lib.rs`, `platform.rs`,
  `bin/forge-server.rs`).
- **DONE:**
  - Real axum binary on :9000 (API) + :9080 (web UI), `TraceLayer`.
  - Routes: `GET /health`, `GET /ready`, `GET /metrics`,
    `GET /ws/progress` (echo), `POST /ready/refresh` (returns 202
    "refresh scheduled (Phase 4 placeholder)"); web UI: `GET /health`,
    `GET /` (root placeholder).
  - `JwtClaims` / `AuthRole` / `check_permission`, `EngagementFilter`,
    `ProgressEvent`, `FORGE_PROGRESS_SUBPROTOCOL`.
  - `PlatformHealth` / `check_readiness` / `WorkerHeartbeat` /
    `MetricsSample`.
  - Phase-4 code-prep: real Redis TCP dial probe (500 ms, 5 s refresh)
    for `bus_connected`; Bearer **presence-only** middleware on write
    routes (header exists + starts with `Bearer ` -> pass).
- **REMAINS:**
  1. **All business routes missing.** Python has 108 route decorators
     across `forge/webui/*.py` + `forge/api/routes/*.py` (engagements,
     findings, workspaces, audit reviews, retention, remediation,
     active-validation, connectors, monitoring, seeds, tasks, runs,
     artifacts, command-center, shells, sigma graphs, ...). Rust exposes
     none of them.
  2. **No JWT signature verification.** Presence-only is not auth; a
     forged `Bearer x` passes. No `/api/token` mint endpoint. No
     `verify_principal` / `verify_token` (see S2/S3).
  3. No workspace/engagement CRUD, no RBAC enforcement on routes
     (only a `check_permission` helper), no `auth_dependencies` /
     `route_authorization` / `workspace_access` parity.
  4. `GET /ready` uses hardcoded healthy stub components (`db`, `bus`
     always healthy) -- not a real readiness probe.
  5. `/ws/progress` is an echo skeleton, not a progress fan-out.
  6. No static/template serving, no HTMX fragments, no React SPA proxy.
- **Cutover-blocking?** Yes -- the API flip is meaningless until business
  routes + real JWT exist (Stage 6). The current shadow proves only that
  axum serves `/health`.

### 12. `forge-ui` -- DONE (model: route + view structs). REMAINS: all rendering.

- **Size:** 258 lines (`lib.rs`, `ui.rs`).
- **DONE:**
  - `UIRoute` (6 routes) + `path_template()` / `requires_auth()`,
    `EngagementStatus` (5 states), `OverviewView` (`empty`,
    `page_count`), `DetailTab` (8 tabs, `from_str` / `as_str`),
    `EngagementDetailView`, `WorkspacePanel`, `EngagementSummary`.
- **REMAINS:**
  1. **No rendering.** No `askama` / `maud` / `Html` in the crate (deps:
     serde/serde_json only). No HTML output of any kind.
  2. No HTMX fragments, no templates (`forge/webui/templates/`),
     no React bundle / SPA proxy, no login page, no engagement data
     loading (views are empty structs), no workspace admin behaviour.
- **Cutover-blocking?** Yes for WebUI cutover (Stage 6), no for API/loop
  cutover. UI is the most separable surface -- it can land last.

### 13. `forge-release` -- DONE (model: packaging/deploy/cutover state machines). REMAINS: real packaging, signing, release QA.

- **Size:** 302 lines (`lib.rs`, `release.rs`).
- **DONE:**
  - `PackagingTarget` (5), `DeploymentProfile` (4) +
    `requires_tls()` / `requires_jwt()`, `ReleaseManifest::new` (FNV-1a
    hash) + `sign()`, `CutoverState` (`can_rollback` / `is_complete`),
    `PreCheckResult` + `all_prechecks_pass`.
- **REMAINS:**
  1. **`sign()` only sets a boolean.** The "hash" is FNV-1a (non-
     cryptographic, non-keyed). There is no HMAC / Ed25519 / Sigstore
     signature, no verification path. Do not treat a signed manifest as
     authenticated.
  2. No packaging: no Docker image build, no Helm chart, no systemd unit,
     no binary release, no checksum publication.
  3. No version-stamp verification, no release QA gates, no rollback
     *execution* (only a state machine that says rollback is possible).
- **Cutover-blocking?** No for behaviour cutover; yes for the final
  "ship Rust-only" step (Stage 7). Do not let release state machines
  masquerade as release engineering.

## Minimal cutover order (what must land, in what sequence)

This order is **dependency order**, not the cutover plan's Phase 0-6
(Compose flip) order. The Compose flip assumes business routes exist; they
do not. The live autopilot loop is the actual production workload (see S14),
so it -- not the :8000/:8080 flip -- defines the critical path.

| Stage | Crates / work | Must deliver before next stage | Why this order |
|---|---|---|---|
| **0. Spec freeze** | No code. Freeze the parity definition + resolve S15 contradictions. | One written parity spec: JSON-boundary vs behavioural vs route parity, per crate; corrected ledger (52/118, not 118/118); explicit GAP-1-GAP-6 dispositions (sidecar vs Rust vs scoped-out). | Without this, every later "done" is arguable. |
| **1. Foundation** | `forge-domain` (close config-loader gap) + `forge-policy` (governance `ScopeGate`, `policy_engine`, safe-mode) + `forge-crypto` (JWT sign/verify, key sourcing, opsec envelope, engagement key). | Scope gate that actually gates; tokens that actually verify. | Everything else trusts scope + auth. |
| **2. Data plane** | `forge-storage` (findings/evidence/seed/engagement CRUD, main-schema equivalence proof vs Python, retention persistence, backup). | Rust reads/writes the same rows Python does, proven by dual-read tests. | Stateful cutover is impossible without this. |
| **3. Execution** | `forge-adapters` (real connector adapters + tool wrappers) + `forge-runtime` (real `TaskCoordinator` dispatch -> plugins, durable bus, worker runner, watchdog). | One end-to-end task executes via Rust: submit -> dispatch -> plugin -> result -> bus event. | Pipeline needs a real engine. |
| **4. Pipeline** | `forge-discovery` (real collectors for the autopilot subset first: feed fetch/scan, scope, import; then kill-chain phases) + `forge-reporting` (template parity + dashboard data; LLM cascade later). | Autopilot's 8 phases have Rust executors for at least the feed/scan/import/monitoring/dashboard subset. | This is where behaviour starts. |
| **5. Autopilot loop** | `forge-operations` (autopilot loop orchestrator -- **currently unowned by any crate** -- + monitoring runner + remediation execution). | A Rust loop that runs the 8 phases, writes events, survives a phase failure, and matches Python loop output on fixtures + shadow traffic. | **Critical path.** This is the live workload. |
| **6. API + UI** | `forge-server` (all `/api/*` business routes, real JWT, WS fan-out, real readiness) + `forge-ui` (HTMX rendering + React bundle serving). | Route-by-route parity harness green on live-shaped traffic; forged tokens rejected; WS progress flows. | Only now is a Compose flip meaningful. |
| **7. Operator + release** | `forge-cli` (all handlers) + `forge-release` (real packaging + cryptographic signing + release QA). | Every Python CLI verb has a Rust handler; `forge --version` is the Rust binary; release artefacts verify. | Operator surface last. |
| **8. Soak + delete** | Dual-write / shadow soak, parity harness on live traffic, rollback tag, Python deletion (Phase 5/6 of the old plan). | Soak window with zero parity failures; rollback rehearsed; then `forge/` deleted. | Deletion is the last step, not the first. |

**Critical path:** Stage 0 -> Stage 1 (governance gate + JWT) ->
Stage 2 (storage CRUD) -> Stage 3 (runtime dispatch) -> Stage 4 (autopilot
subset of discovery) -> Stage 5 (autopilot loop) -> Stage 6 (API/UI) ->
Stage 7 (CLI/release) -> Stage 8 (soak/delete).

**What is NOT on the critical path and must not gate the loop:**
`forge-ui` rendering, `forge-reporting` LLM providers, `forge-release`
packaging, full kill-chain exploitation (phase5) -- all can land after the
loop cuts over, provided they are explicitly scoped as post-loop work and
not silently assumed done.

**Parallel-implementation rule (Bryan's directive):** Where Python and Rust
implementations exist in parallel today, they are **not** duplicates -- Rust
is the model, Python is the behaviour. Keep **both** until the Rust side
passes the Stage-gate parity harness for that behaviour. Delete Python
only at Stage 8, per behaviour, with the rollback tag in place. Deleting
Python earlier deletes the only working implementation.

## The live autopilot loop -- the workload the cutover must actually replace

The running loop is `autopilot-loop.sh` -> `forge-autopilot.sh --loop` ->
`ForgeAutopilot` (`forge/autopilot/loop.py`, 1,552 lines) + `automation_cycle.py`
(2,955 lines). Its 8 phases (`_PHASE_DISPATCH`) and Rust coverage:

| # | Phase | Python implementation | Rust coverage today |
|---|---|---|---|
| 1 | `feed_fetch` | `forge/feeds` `FeedFetcher` | **None** (no fetcher) |
| 2 | `connected_services_scan` | `forge/onboard/service_connections`, `github_spider`, `supabase_scanner` | **None** |
| 3 | `feed_build` | `forge/automation_target_feed.py` | **Partial** -- `forge-discovery::feed` importer (parses a feed; does not build one from live sources) |
| 4 | `auto_scope` | `forge/onboard/auto_scope.py` | **Partial** -- pure scope-match functions only (S2); no auto-scope expansion |
| 5 | `import_targets` | `forge/targets_import.py` | **None** (no importer executor) |
| 6 | `resume_candidates` | `forge/targets_resume_candidates.py` | **Types only** (`forge-discovery::resume`) |
| 7 | `monitoring` | `forge/monitoring/runner.py` | **Types only** (`forge-operations::monitoring`) |
| 8 | `dashboard` | `forge/reporting/dashboard.py` | **None** (no dashboard renderer) |

Plus: `AutopilotEventWriter` (`forge/autopilot/events.py`), defaults, CLI
(`forge/autopilot/cli.py`, `--only-phase` / `--fixture-file` /
`--allow-live`), cooldown/backoff, and the `automation_cycle` status/summary
machinery. **No Rust crate owns any of this.** A "cutover" that flips
Compose ports but leaves this loop in Python has not cut over the
production workload. Stage 5 above must create the Rust loop (recommended
home: `forge-operations` orchestrator + `forge-runtime` dispatch, or a new
`forge-autopilot` crate -- a decision for Stage 0, not an assumption here).

Also in scope for full retirement but **outside** the loop: `forge kill-chain`
(engagement orchestrator, 32,469 lines), `phase0`-`phase6`, `exploitation/`
+ `post_exploitation/` + `phase5/` (v2 goal-lock: exploitation is
first-class -- Rust has **no** exploit execution), `forge/api/` + `forge/webui/`
(108 routes), `forge/tui/`, `forge/mcp/`, `forge/skills/`, `forge/dashboard/`,
`forge/hardening/` (doctor), `forge/standards/` (STIX/CVSS/CWE/CPE/EPSS/KEV/
ATT&CK), `forge/retention/`, `forge/audit/`, `forge/active_validation/`.
None of these have Rust executors today.

## Spec gaps and ambiguities found

1. **No per-crate coverage manifest.** The "task-3 coverage manifest" is a
   fixture-provenance file, not a coverage spec. There is no manifest that
   says, per crate, "these Python modules/functions are in scope, these
   fixtures prove them, this is the acceptance bar". Stage 0 must produce it.
2. **Ledger contradiction.** `docs/rust-cutover-plan.md` claims 118/118
   `implemented_fixture_verified`; the ledger file shows 52/118, 66
   `reference_only`. The plan's S1, S8 (3-4 weeks) and S10 ("fully
   shadowed") are unreliable. `RUST_CUTOVER_REMAINING.md` matches the code.
3. **"Parity" has three meanings in the docs** (JSON-boundary, in-memory
   canary, route-shape) and they are used interchangeably. Stage 0 must pick
   one per crate and stop letting type-level canaries stand in for
   behavioural parity.
4. **T1/T2 partial vs T3-T36 complete.** STATE.md says T1/T2 are partial but
   never states what T1/T2 are or why they block anything. If T1/T2 are
   foundational (e.g. repo/toolchain/baseline), their partial status may
   gate Stage 0 -- the docs do not say.
5. **`rust_core/` vs `native/` -- two Rust codebases.** The older `rust_core/`
   FFI boundary (phase3/phase5 offensive primitives, Win32 job objects) is
   distinct from `native/crates/` and was **not** assessed here (cutover-plan
   GAP-1). Any "Rust-only" claim must state which Rust codebase it means.
   The v2 exploitation contract (END_GOAL.md / SPEC.md V15-V19) has no Rust
   implementation in either tree that this assessment verified.
6. **GAP-2/GAP-4 mitigations are undecided.** Playwright (GAP-2) and
   `llama_cpp` (GAP-4) have three mitigation options each (sidecar /
   Rust replacement / scoped-out). No decision is recorded. Until decided,
   kill-chain phases D/E/K/L/M and Phase 6 LLM reporting cannot be
   declared in or out of scope.
7. **Compose flip != loop cutover.** The cutover plan's Phases 2-4 flip
   `:8000`/`:8080`. The live workload is the autopilot loop, which is not
   a Compose service. The plan has no phase for loop cutover. Stage 5
   above fills that hole.
8. **Schema equivalence is asserted, not proven.** "Rust uses the same
   Postgres schema" (cutover plan S6) and "migration ledger confirms 100%
   domain parity" (RISK-1) are assertions. This read found no
   machine-checked schema-diff proof in the tree (Alembic 2 versions vs
   Rust `SCHEMA_VERSION = 48` are different systems).
9. **Test counts are historical.** "779/792 tests green" is dated
   2026-10-10 and was not re-run (read-only constraint). Do not quote it
   as current without re-running `cargo test --workspace`.
10. **Live-loop state at assessment time.** This assessment did not query
    loop liveness (read-only constraint + do-not-touch-live-loop rule).
    The parent orchestrator owns the statement "cycle 4 running"; this
    file makes no independent claim about loop state.

## What was deliberately NOT done (read-only constraint)

- No code changes, no commits, no `cargo test` / `cargo build` runs.
- No services started/stopped; no loop process inspected beyond reading
  its (static) source files.
- No `.agents/STATE.md` / `.agents/JOURNAL.md` updates (the read-only
  constraint takes precedence over the usual working-agent bookkeeping;
  the parent orchestrator may append a pointer to this file).
- No Python deletion, no Rust promotion, no rollback-tag creation.

## Reviewer re-checks (read-only commands, run from repo root on 3410)

```sh
# Per-crate sizes
for d in native/crates/*/; do echo -n "$d "; find "$d" -name "*.rs" | xargs wc -l | tail -1; done
# Ledger truth (52 vs 118)
python3 -c "import json,collections; d=json.load(open('native/migration/domain-contracts.json')); print(collections.Counter(x['status'] for x in d['entries']))"
# CLI skeleton (must print 'not yet implemented')
grep -n "SKELETON" native/crates/forge-cli/src/bin/forge.rs
# Runtime stub
grep -n "Stub execution" native/crates/forge-runtime/src/coordinator.rs
# Server routes (count the .route( lines)
grep -n "\.route(" native/crates/forge-server/src/bin/forge-server.rs
# Server auth (must read 'presence-only')
grep -n "presence-only\|JWT signature" native/crates/forge-server/src/bin/forge-server.rs
# Discovery has no network deps
cat native/crates/forge-discovery/Cargo.toml
# Release signing is a boolean
grep -n "fn sign" -A 3 native/crates/forge-release/src/release.rs
# Autopilot phases (Python)
grep -n "_PHASE_DISPATCH" -A 10 forge/autopilot/loop.py
# Python scale
find forge -name "*.py" -not -path "*__pycache__*" | xargs wc -l | tail -1
```

## Sources consulted (all read from the tree at HEAD `5e3518d3`)

- `native/Cargo.toml`, `native/crates/*/Cargo.toml`, `native/crates/*/src/**/*.rs`
  (lib + bins), `native/crates/forge-domain/tests/fixtures/manifest.json`
- `native/migration/domain-contracts.json` (118 entries, statuses counted)
- `docs/rust-cutover-plan.md` (1,272 lines), `docs/RUST_CUTOVER_REMAINING.md`,
  `docs/cutover-status-consolidated.md`, `docs/cutover-phase-*.md`
- `FORGE_RUST_HANDOFF.md` (2026-08-31, older `rust_core` FFI -- historical)
- `forge/autopilot/loop.py`, `forge/autopilot/cli.py`,
  `forge/automation_cycle.py`, `forge/cli_registry.py`, `forge/cli.py` (headers),
  `forge/opsec/scope_gate.py`, `forge/governance/scope_gate.py`,
  `forge/webui/rbac.py`, `forge/webui/auth.py`,
  `forge/connectors/secrets.py`, `forge/opsec/crypto.py`,
  `forge/api/`, `forge/webui/` (route counts), `forge/phase0/`-`phase6/`
  (directory listing), `alembic/versions/` (2 versions)
- `.agents/STATE.md` (milestone bookkeeping only; not treated as parity proof)
