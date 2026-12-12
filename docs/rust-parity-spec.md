# FORGE Rust Parity Specification -- Stage 0 Freeze

**Status:** Frozen for agy review; Stage 0 is not complete until the exit criteria below pass.
**Scope:** Specification only. No code or live service changes are authorized by this document.
**Basis:** `docs/rust-parity-assessment.md` at HEAD `5e3518d3` (606 lines), checked against the ledger, cutover plan, state, and schema sources named below.

## 0. Terms and cutover rule

The end state is a complete Rust rewrite with FORGE moved off Python. Where a Python and Rust implementation coexist, retain both until Rust passes the Stage-gate parity harness for that specific behaviour. Delete Python only at Stage 8, one behaviour at a time, after the rollback tag is in place and rollback has been rehearsed. No earlier Python deletion is scheduled. This applies to every GAP disposition and to all crates. (Assessment: `docs/rust-parity-assessment.md:468-473,455`.)

Parity has three distinct meanings. Later status reports and acceptance records must name the applicable meaning rather than use the word alone:

1. **JSON-boundary parity:** On the declared wire boundary, Rust round-trips the same serialized schema/values and rejects the captured invalid boundary inputs where Python rejects them. This is based on named source-derived cases. It does **not** claim exhaustive equivalence over all possible inputs or all Python runtime objects.
2. **BEHAVIOURAL parity:** For the same inputs and declared environment, Rust has the same user/operator-observable behaviour as Python. Examples include a CLI verb running and returning compatible output/exit status, an HTTP route returning real data, a pipeline step invoking a real tool and producing its result, and a database row being written and read back. The harness compares observable output, errors, side effects, and persisted results against Python using identical inputs. Use shadow traffic for safe repeatable operations and differential or dual-read checks where appropriate.
3. **ROUTE-SHAPE parity:** A route or command exists with the expected method/path or verb/argument/response shape, but its handler may be a stub. This is a scaffold inventory only; it is **not BEHAVIOURAL parity** and can never satisfy a crate's cutover gate.

In-memory xtask canaries, type-level checks, route presence, a fixture-only pipeline run, presence-only authorization, and a `sign()` method that only changes a boolean are not substitutes for BEHAVIOURAL parity. `forge-domain` is the only crate with genuine contract coverage today: its T3 ledger entries support JSON-boundary parity. For cutover accounting, every other crate remains model/scaffold or partial implementation until its required BEHAVIOURAL harness passes. (Assessment: `docs/rust-parity-assessment.md:31-52`.)

## 1. Per-crate parity contracts

The acceptance harnesses below are requirements for later stages; naming one here does not claim it already exists or passes. A crate is not cutover-ready until every applicable bar in its row is green. Evidence references point to the assessment's DONE/REMAINS analysis.

| Crate | Required parity meaning and what counts as DONE | What does not count | Later acceptance harness | Assessment basis |
|---|---|---|---|---|
| **forge-domain** | **JSON-boundary parity** for declared domain records/enums: captured valid values round-trip with matching fields, defaults, order, and wire representations; captured invalid case/whitespace/Unicode/non-string/boundary values reject compatibly. Apply **BEHAVIOURAL parity** to the configuration loader before claiming the config path complete: load, validation, and environment precedence match Python. | The 52 T3 entries do not cover the other 66 contracts, exhaustive Pydantic/runtime equivalence, or end-to-end config loading. Type existence alone is not contract proof. | Source-captured Python<->Rust differential fixture harness for JSON parse/dump and rejection cases; separate loader differential using identical config files/environment. Keep the non-exhaustive boundary explicit. | `docs/rust-parity-assessment.md:68-92`; ledger residual at `native/migration/domain-contracts.json:42` and other parsed entries. |
| **forge-policy** | **BEHAVIOURAL parity** for governance `ScopeGate`, policy engine, safe-mode enforcement, scope loading, audit decisions, RBAC/route authorization, and workspace access: same target/request/context yields the same allow/deny result and corresponding audit/authorization effects. | Pure scope helpers, matching RBAC constant sets, model tests, or a route that merely calls a policy-shaped stub do not prove enforcement. | Differential decision harness against Python for in-scope/out-of-scope targets, URL/IP/domain cases, env/DB-loaded scope, safe-mode, roles, route permissions, and audit output; then shadow the same safe requests. | `docs/rust-parity-assessment.md:94-121`. |
| **forge-crypto** | **BEHAVIOURAL parity** for connector-secret lifecycle, key-material sourcing, opsec envelope formats, engagement-key handling, and JWT mint/verify: same keys/claims/plaintexts yield compatible bytes/results and invalid or forged material is rejected. | A cross-language envelope vector alone does not cover database storage, key sourcing, opsec compatibility, or JWT verification. A bearer-presence check is not authentication. | Cross-language cryptographic vectors plus Python<->Rust secret-store write/read/redaction and key-reload tests; token differential for signing, expiry, invalid signature, and claims. | `docs/rust-parity-assessment.md:123-150`. |
| **forge-adapters** | **BEHAVIOURAL parity** for each in-scope connector/tool adapter: the same request reaches the real adapter/tool, applies compatible timeout/output/error handling and parsing, and returns equivalent results and effects. | Registry models, a generic process runner, `DeterministicFakeAdapter`, catalog presence, or an unparsed subprocess result do not prove a real connector/tool works. | Per-adapter differential harness against the Python connector/wrapper with identical credentials/config and a controlled endpoint or real tool installation; record calls, parsed output, failures, and side effects. | `docs/rust-parity-assessment.md:152-177`. |
| **forge-storage** | **BEHAVIOURAL parity** for migration, data-plane CRUD, audit, retention, and any claimed Postgres operation: Python and Rust see equivalent schema and records, and rows written through either implementation can be read back by the other with equivalent results. | DDL presence, `CREATE TABLE IF NOT EXISTS`, schema version constants, schema-apply idempotency alone, control/audit pieces, or asserted schema similarity are not migration or data-plane parity. | Stage 2 machine-checked SQLite schema diff plus Python<->Rust dual-read/write tests over representative rows and constraints; run migration/repair upgrade cases. Reconcile the separate Postgres/Alembic dimension before claiming it. | `docs/rust-parity-assessment.md:179-215`. |
| **forge-runtime** | **BEHAVIOURAL parity** for task submit->dispatch->adapter->result->bus event, durable/distributed bus behaviour, worker execution, retries/resume/watchdog/backpressure, and orchestration in scope. | In-memory state machines, a `RedisBus` struct/URL helper, fabricated `completed` results, or a coordinator that never calls a plugin are not execution parity. | End-to-end differential task harness with an actual adapter, persistent result/event checks, failure/retry/resume cases, and Redis integration/shadow messages using identical task inputs. | `docs/rust-parity-assessment.md:217-242`. |
| **forge-discovery** | **BEHAVIOURAL parity** for each in-scope discovery/feed/pipeline step: it fetches or receives the same source, enforces scope, invokes real collectors/tools, persists/imports the same findings, and returns comparable status/results. | Pure helpers, parsed fixture feeds, in-memory state machines, or a fixture-only pipeline run do not prove a live collector, tool call, or phase executor. | Per-phase differential harness on identical safe feeds/targets, with controlled network endpoints and real tool invocation; compare calls, persisted rows, findings, errors, and phase results. | `docs/rust-parity-assessment.md:244-274`. |
| **forge-reporting** | **BEHAVIOURAL parity** for in-scope report generation, provider selection, validation, dashboard data/rendering, and review workflow: real findings produce equivalent artifacts/views and provider failures/fallbacks match the agreed provider scope. | Report/context types, a deterministic template alone, raw export, provider enum variants, or checksums do not prove the Python report pipeline or `auto`/`full` provider cascade. | Python<->Rust report differential over the same stored findings; compare artifact content/metadata and dashboard output. For an agreed external provider, exercise the actual provider boundary and fallback/error behavior. | `docs/rust-parity-assessment.md:276-300`. |
| **forge-operations** | **BEHAVIOURAL parity** for monitoring/scheduling/remediation/ticket effects and the complete autopilot loop: execute phases, survive/report failures, write/read event rows, respect cooldown/backoff, and produce equivalent summaries on identical feeds. | Monitoring or remediation types, in-memory transitions, `AutostartGate` booleans, or claiming that `forge-operations` already owns the loop do not prove execution. | Stage 5 differential harness over all eight phases with fixture and safe shadow traffic; compare phase results, event rows, target decisions, cooldowns, failures, and summaries against Python. | `docs/rust-parity-assessment.md:302-334,475-499`. |
| **forge-cli** | **BEHAVIOURAL parity** is required for each public and hidden verb: parse supported flags/arguments, execute the same operation, and match meaningful output, exit status, errors, and side effects. **ROUTE-SHAPE parity** may inventory verbs/argument shapes during scaffolding only. | Command enums, recognized names, help text, `argv[1]` routing, or an explicit "not yet implemented" fallback do not count as a running command. Hidden command names do not prove hidden execution. | Invoke every in-scope Python and Rust verb in isolated environments with the same arguments; compare stdout/stderr, exit status, results, and side effects. Audit recon/evasion/exploit/auth/post execution paths as part of GAP-1. | `docs/rust-parity-assessment.md:336-360`. |
| **forge-server** | **BEHAVIOURAL parity** is required per business route: same method/request/auth/context yields equivalent real data, status, body, errors, persistence, and WebSocket events. **ROUTE-SHAPE parity** is only an inventory checkpoint for method/path/response envelope. | Axum startup, a health route, placeholder 202, echoed WebSocket, hardcoded readiness, route presence, or Bearer-header presence are not business/API/auth parity. | Route-by-route differential harness on live-shaped shadow traffic; dual-read stored data; verify JWT signatures, workspace isolation, forged-token rejection, real readiness, and progress fan-out. | `docs/rust-parity-assessment.md:362-398`. |
| **forge-ui** | **BEHAVIOURAL parity** for every in-scope page/fragment: render equivalent HTML/HTMX or SPA content from real data, enforce login/authorization, and preserve navigation and workspace actions. **ROUTE-SHAPE parity** can track route templates only as an intermediate checklist. | Route/view structs, empty views, route presence, or a root placeholder are not rendering or UI parity. | Browser-level Python<->Rust route harness over seeded real records, comparing rendered content, navigation, login/access decisions, and fragment behavior. | `docs/rust-parity-assessment.md:400-415`. |
| **forge-release** | **BEHAVIOURAL parity** for packaging, version stamping, cryptographic signing and verification, release QA, publication metadata, and rollback execution: built artifacts are runnable and signatures validate under the declared trust model. | A packaging state machine, `sign()` boolean, FNV-1a digest, "can rollback" state, or an unbuilt artifact does not prove a release. | Build the agreed target artifacts; verify signed manifests independently; exercise install/launch/QA and rollback on supported targets. Compare release outputs to the Python release path until the Stage 8 per-behaviour retirement gate. | `docs/rust-parity-assessment.md:417-436`. |

## 2. Ledger correction and evidence

The source ledger is `native/migration/domain-contracts.json`. Its header declares `complete_t3: true` and `inventory_count: 118` (`:3-5`). Recounting every entry with Python's JSON parser and `collections.Counter` yields:

```text
inventory_count: 118
entries: 118
status: implemented_fixture_verified=52, reference_only=66
kind: domain_record=35, enum=17, sql_table_reference=64, runtime_class=2
status/kind:
  implemented_fixture_verified/domain_record=35
  implemented_fixture_verified/enum=17
  reference_only/sql_table_reference=64
  reference_only/runtime_class=2
reference_only owner_task: T7=64, T11=1, T12=1
verified owner_task: T3=52
complete_t3: true
```

Re-derivation command (run from the repository root):

```sh
python3 -c "import json,collections; d=json.load(open('native/migration/domain-contracts.json')); e=d['entries']; print('inventory_count:',d['inventory_count'],'entries:',len(e)); print('status:',collections.Counter(x['status'] for x in e)); print('kind:',collections.Counter(x['kind'] for x in e)); print('status/kind:',collections.Counter((x['status'],x['kind']) for x in e)); print('reference_only owner_task:',collections.Counter(x['owner_task'] for x in e if x['status']=='reference_only')); print('verified owner_task:',collections.Counter(x['owner_task'] for x in e if x['status']=='implemented_fixture_verified')); print('complete_t3:',d['complete_t3'])"
```

Therefore 52/118 = **44%** are verified; the remaining 66 are `reference_only`, not completed work. The 52 verified entries are all T3-owned domain records/enums and prove only the captured JSON-boundary contract described in their residuals: declared values round-trip and selected captured invalid inputs are rejected, without claiming exhaustive input-space equivalence. The 66 references are deferred to owner crates (64 T7, 1 T11, 1 T12); their residual text says storage/runtime implementation belongs to the owner (example: `native/migration/domain-contracts.json:4266-4267`). They are not evidence of completed storage/runtime behavior.

The independent assessment records the same 52/118 split and corrects the plan (`docs/rust-parity-assessment.md:38-44,516-523`). `.agents/STATE.md:123-137` shows the 52/118 (44%) inventory and the T1/T2 partial versus T3-T36 accepted bookkeeping; those milestone labels are not parity proof. The record for cutover readiness is this assessment, the parsed ledger, and the 52/118 state--not the older cutover plan.

The following cutover-plan claims are **FALSE or UNRELIABLE against the ledger and assessment**:

- `docs/rust-cutover-plan.md:7,137,1266` says 118/118 are `implemented_fixture_verified`; the ledger says 52 verified and 66 `reference_only`. The 118/118 statement is false.
- `docs/rust-cutover-plan.md:38-41` says the Rust rewrite fully shadows Python and uses the 118/118 claim; "fully shadowed" is unreliable and contradicted by the assessment's per-crate REMAINS and live-loop analysis (`docs/rust-parity-assessment.md:17-29,244-274,475-508`).
- `docs/rust-cutover-plan.md:1037` estimates `~3-4 weeks`; this estimate is unreliable given unimplemented execution, API, UI, loop, storage, and open gap decisions. Do not use it as a schedule baseline.

Do not rely on cutover-plan S1 or S8 for readiness or schedule. Its S10 "fully shadowed" claim is also unreliable per the assessment (`docs/rust-parity-assessment.md:516-519`).

## 3. Schema versions and Stage 2 proof requirements

| Source | Version and actual state | Evidence |
|---|---|---|
| Python migration chain | `forge/db/migrations.py` has 53 ordered `_MIGRATIONS` entries; `TARGET_VERSION = max(...) = 53`. This versioned runner is authoritative for upgrades. It applies pending migrations in version order, records each version, rolls back a failed migration, and calls current-schema drift repair (`run_migrations`). | `forge/db/migrations.py:2842-2902,2910-2949` |
| Python SQLite DDL snapshot | `forge/db/schema.py` has `SCHEMA_VERSION = 52`. It is the fresh-install DDL snapshot at v52, one version behind the migration chain. Its DDL already includes structural results through 52; the guarded/idempotent v49-v52 migrations upgrade older schemas and no-op where the current snapshot already has those changes. Version 53 then adds `autopilot_cycle_events` and its indexes. | `forge/db/schema.py:8-9,81-90,160-182,381-383,1012-1024,1601`; `forge/db/migrations.py:2459-2464,2600-2615,2694-2755,2758-2808,2811-2835` |
| Rust `forge-storage` | `native/crates/forge-storage/src/schema.rs` declares `SCHEMA_VERSION = 48`, omits migration effects 49-53, and its comment that it "Matches Python's `SCHEMA_VERSION`" is stale. Storage currently applies raw idempotent `CREATE TABLE/INDEX/TRIGGER IF NOT EXISTS` DDL; it has no incremental migration engine. | `native/crates/forge-storage/src/schema.rs:1-7,20-31,1575-1580`; `docs/rust-parity-assessment.md:183-206,543-547` |

The Python migration steps Rust lacks are:

| Version | Migration | Required schema effect |
|---:|---|---|
| 49 | `asset_graph_remediation_source` | Rebuild `remediation_items` CHECK to include `asset_graph` where missing. |
| 50 | `active_session_relationship_check` | Rebuild `asset_relationships` CHECK to include `active_session` where missing, preserving indexes and checking foreign keys. |
| 51 | `recursion_intents` | Add the table and its two indexes. |
| 52 | `api_spec_seed_type` | Extend `engagement_seeds.seed_type` CHECK with `api_spec` where missing. |
| 53 | `autopilot_loop_events` | Add `autopilot_cycle_events` and its two indexes. |

The migration implementations document conditional/idempotent repair behavior, including fresh-schema no-ops (`forge/db/migrations.py:2459-2464,2600-2615,2764-2772`). "Python schema version 52" must not be used to imply parity with the v53 migration chain.

**Stage 2 must deliver all of the following before storage parity can be claimed:**

1. Bring Rust `forge-storage` to schema v53, including all five migration effects above.
2. Build a Rust incremental migration engine with versioned and ordered application, safe repeated invocation, per-migration failure/rollback handling, and drift-repair semantics equivalent to Python `run_migrations` and `_repair_current_schema_drift`. It must recognize the current version, apply pending versions only, repair supported additive drift even when a database already records the target version, preserve data/indexes/foreign-key integrity during table rebuilds, and fail visibly on unsupported/corrupt state. This is a specification, not an implementation.
3. Produce a machine-checked SQLite schema diff after migrations: Rust DDL versus Python SQLite after migrations, comparing tables, columns and their constraints/defaults, CHECK expressions, indexes, and foreign keys. Add Python<->Rust dual-read/write tests proving rows written by either side can be read by the other. An assertion or handwritten claim of equivalence is not proof.
4. Reconcile the Postgres dimension. Python has two Alembic revisions under `alembic/versions/`; Rust has its own schema versioning. These are different systems and no mapping has been verified. Stage 2 must define and machine-check the required Postgres schema/behavior relationship; this specification does not assert a mapping.

## 4. Open decisions -- options and required evidence

These are deliberately **OPEN**. This specification records choices and decision inputs; it selects no mitigation. Stage 0 can freeze the decision register without resolving GAP-1, GAP-2, GAP-4, or T1/T2. Python remains available for each behaviour until its Stage-gate harness passes, with deletion only at Stage 8 under the rollback rule in S0.

### Decision D1 -- GAP-1: `rust_core/` FFI boundary versus `native/`

- **Question:** What does "Rust-only" mean across the separate older `rust_core/` FFI tree and the `native/crates/` rewrite, and where do phase3/phase5 offensive primitives and Win32 process-containment work live?
- **Options:**
  1. Port the required primitives and safe API into `native/`, retiring the old boundary only after parity gates pass.
  2. Keep `rust_core/` as an explicit FFI dependency with a documented safe API and ownership/build boundary.
  3. Scope out selected primitives only through an explicit product-scope decision that names the lost behavior.
- **Impact:** Consolidation into `native/` makes one Rust source tree but requires port and compatibility work. Keeping `rust_core/` preserves a second Rust codebase and requires a maintained FFI/build boundary. Scoping out removes those abilities from the claimed end state. The older FFI and Win32 boundary are separate from `native/` (`docs/rust-cutover-plan.md:934-955`; `docs/rust-parity-assessment.md:528-533`).
- **Required evidence / owner:** Bryan/architecture decision with the Rust crate owners; inventory every hidden `recon`, `evasion`, `exploit`, `auth`, and `post` command's actual execution path, including subprocess/FFI dispatch (`docs/rust-cutover-plan.md:941-950`). Trace approved safe API/unsafe boundary and package builds. The v2 exploitation contract in `END_GOAL.md` / `SPEC.md` V15-V19 has no verified Rust implementation in either tree (`docs/rust-parity-assessment.md:532-533`); its parity harness and scope must be identified before claiming exploitation parity.

### Decision D2 -- GAP-2: Playwright crawler

- **Question:** How will the Rust pipeline provide the SPA rendering, cloud-regex scanning, and HTML mining currently backed by Python Playwright?
- **Options:** (A) minimal Python `playwright-worker` sidecar with an internal REST API; (B) Rust headless-browser implementation such as `chromiumoxide`; (C) scope the crawler-dependent steps out and emit `module_not_available` findings.
- **Impact:** A preserves current browser behavior but retains a Python component until its Stage 8 gate; B consolidates implementation in Rust but adds browser/runtime work; C leaves the affected steps unavailable. Cutover-plan impact is kill-chain phases D/E/K/L/M degrading to passive-only without Playwright (`docs/rust-cutover-plan.md:956-972`).
- **Required evidence / owner:** Discovery and browser-runtime owners plus Bryan; compare safe phase D/E/K/L/M differential results, browser packaging/resource needs, network policy, and sidecar boundary/security. No option is selected here.

### Decision D3 -- GAP-4: `llama_cpp` / local GGUF inference

- **Question:** What will provide local GGUF inference in Rust reporting, if that capability remains in scope?
- **Options:** (A) Rust-native GGUF inference; (B) a separate inference service/sidecar; (C) scope local inference out and retain template-provider-only behavior, with `auto`/`full` cascades unavailable unless another provider is implemented.
- **Impact:** A keeps inference in the Rust deployment but brings native model/runtime and resource work; B adds a separately operated service boundary; C explicitly drops local inference and the current `auto`/`full` cascade capability. **Today only the template provider executes**; `llama_cpp`, OpenRouter, and CLI provider variants have no clients, so `auto`/`full` cannot call a non-template provider (`docs/rust-parity-assessment.md:276-300`). The plan's template-only fallback proposal is at `docs/rust-cutover-plan.md:985-995`.
- **Required evidence / owner:** Reporting and model-runtime owners plus Bryan; provider quality, model distribution/licensing, hardware/resource profile, packaging, error/fallback behavior, and output differential results for agreed report families.

### Decision D4 -- T1/T2 "partial" scope and Stage 1 gate

- **Question:** What do T1 and T2 cover, what are their acceptance criteria, and does their partial status gate Stage 1 foundation work?
- **Current record:** `.agents/STATE.md:132,142` marks T1/T2 partial and T3-T36 accepted, but does not define T1/T2 scope, their acceptance bar, or their dependency/gating relationship. The assessment also flags this ambiguity (`docs/rust-parity-assessment.md:524-527`). This spec does not infer task definitions.
- **Options:** First recover and review the authoritative T1/T2 task definitions; then decide whether Stage 1 is blocked pending completion, may proceed after proving independence, or may proceed with an explicit residual-risk acceptance. Do not choose among these until the task scope and dependencies are known.
- **Impact:** If they cover a Stage 1 dependency, starting without closure can undermine the foundation gate; if independent, a documented rationale may permit Stage 1. Their labels alone cannot decide.
- **Required evidence / owner:** Bryan/project owner to identify the canonical T1/T2 tickets/spec/acceptance artifacts; relevant foundation owners to map dependencies. This scope-and-gate decision must be recorded before Stage 1 begins. It is not required to resolve every T1/T2 item for Stage 0 exit.

### Decision D5 -- GAP-3: OSINT tool environments and external subprocesses

- **Question:** Which OSINT tools remain external subprocess binaries, and does the existing mounting/invocation pattern satisfy the Rust end-state boundary?
- **Options:** (A) confirm `FORGE_HOST_CONNECTOR_BIN_DIR` as an external-tool contract with Rust wrappers and keep Go/Python tool binaries outside the FORGE Python package; (B) replace/port selected tools or use non-Python external binaries; (C) explicitly scope selected integrations out with unavailable findings.
- **Impact:** A is a working mitigation pattern already described by the cutover plan and avoids depending on `forge/`, but still operates external Python tool environments where applicable; B reduces that dependency at additional implementation/maintenance cost; C removes corresponding OSINT capabilities. The plan says the adapters are subprocess tools and can remain outside `forge/` (`docs/rust-cutover-plan.md:974-983`).
- **Required evidence / owner:** Adapter/discovery owners and Bryan; enumerate tools, binaries, versions, licenses, invocation/config, output parsers, and live-safe differential harness. Confirm which Python-based external binaries are compatible with the "off Python totally" end-state directive.

### Decision D6 -- GAP-5: guarded autostart and service home

- **Question:** What Rust process and supervisor will replace guarded autostart after the Rust loop and CLI pass their gates?
- **Options:** (A) a Rust `forge` command under an explicitly supervised service/unit; (B) a Rust loop process with a non-Python supervisor retaining startup-delay/backoff/resource gates; (C) explicitly retire guarded autostart only if its behavior is accepted as out of scope. The cutover plan proposes `forge automation cycle --apply --live` but this command is not currently implemented (`docs/rust-cutover-plan.md:997-1009`; `docs/rust-parity-assessment.md:336-360`).
- **Impact:** A/B preserve managed startup behavior subject to porting and service integration; C loses automated startup. Identify the authoritative deployment location: `.agents/STATE.md:18` describes the loop as host systemd `forge-autopilot.service`, while the cutover plan describes a Compose `forge-guarded-autostart` service; the assessment describes the loop chain and notes that it is outside the Compose API/UI flip (`docs/rust-parity-assessment.md:475-499`; `docs/rust-cutover-plan.md:997-1009`).
- **Required evidence / owner:** Operations/platform owner plus Bryan; inspect tracked unit/Compose definitions (not the running process), startup gates, restart/backoff/resource policy, shutdown semantics, and Stage 5/8 service rehearsal plan. Keep the Python service intact until the Rust behavior gate passes and Stage 8 authorizes per-behaviour deletion.

### Decision D7 -- GAP-6: installed `forge` entry point

- **Question:** How will the Python `pyproject.toml` entry point be replaced while preserving the `forge` command contract?
- **Options:** (A) install the Rust CLI binary directly as `forge`; (B) provide a packaging compatibility shim that dispatches to Rust and is not a Python runtime dependency at final cutover; (C) explicitly change the installed command contract with a migration plan.
- **Impact:** A is direct but waits for all required Rust handlers and packaging; B can preserve invocation compatibility but adds shim maintenance; C affects scripts/operators. The current Python entry point and old plan's replacement intent are documented at `docs/rust-cutover-plan.md:70-76,1011-1022`; the Rust CLI currently has no handlers (`docs/rust-parity-assessment.md:336-360`).
- **Required evidence / owner:** CLI/release owners plus Bryan; package-manager install/upgrade/uninstall tests, PATH collision behavior, command/flag compatibility, and rollback rehearsal. Keep the Python entry point until the corresponding Rust commands pass and Stage 8 permits replacement.

### Decision D8 -- Autopilot-loop crate ownership

- **Question:** Where will the Rust owner for the eight-phase autopilot loop, event writer, defaults, cooldown/backoff, CLI/service orchestration, and summary machinery live?
- **Options:** (A) `forge-operations` owns orchestration and delegates execution to `forge-runtime`; (B) create a `forge-autopilot` crate with explicit operations/runtime interfaces.
- **Impact:** A uses existing conceptual ownership but risks broad coupling in operations; B isolates the loop but adds a crate/API boundary and integration work. The assessment records both as undecided and the loop as currently unowned (`docs/rust-parity-assessment.md:475-499`).
- **Required evidence / owner:** Architecture/Bryan and operations/runtime owners; dependency graph, event/storage boundaries, testability of isolated phases, failure ownership, and integration path to service/CLI. Decide before Stage 5 implementation; no home is selected here.

## 5. Stage 0 exit criteria and Stage 1 gate

Stage 0 is complete only when each check below is evidenced:

1. This spec is reviewed by agy and accepted as the single parity definition for the migration; review findings are reconciled in this file.
2. The ledger count has been independently re-derived and the 52 verified / 66 reference-only / 118 total record is corrected here and referenced by later status updates. Do not change the ledger based on this count alone.
3. All 13 crate rows above remain present, assign the parity meaning and cutover bar, name a later acceptance harness, and state what cannot count as DONE. Harness requirements are frozen before implementation begins.
4. The open-decision register is frozen with an owner and evidence needed for every decision. GAP-1/GAP-2/GAP-4 and T1/T2 do **not** need final decisions for Stage 0 exit; they must remain explicitly framed as decisions with options and impacts. The same applies to GAP-3/5/6 and autopilot-loop ownership.
5. Stage 2 schema work is scoped to v53, an incremental Rust migration/repair engine, machine-checked SQLite schema equivalence, dual-read/write proof, and a separately reconciled Postgres/Alembic dimension.
6. The stage plan preserves both Python and Rust implementations until the relevant Rust Stage-gate harness passes; deletion is reserved for Stage 8 per behaviour with the rollback tag in place.
7. No later "done", "complete", "ported", or cutover-ready claim may use a weaker meaning than the row assigns. JSON-boundary or ROUTE-SHAPE parity cannot be relabeled as BEHAVIOURAL parity.

**Before Stage 1 begins:** resolve D4 enough to establish what T1/T2 cover and whether the partial status gates Stage 1. Stage 0 exit does not itself require closing T1/T2, but Stage 1 cannot begin while that gating question is unknown. Do not invent T1/T2 definitions.

Stage 0 exit does **not** require deciding GAP-1, GAP-2, GAP-4, or the final T1/T2 outcome. It requires a reviewed, concrete decision register; the T1/T2 scope-and-gating question must be answered before Stage 1 foundation work starts.
