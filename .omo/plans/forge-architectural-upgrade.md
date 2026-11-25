# FORGE Architectural Upgrade Roadmap

## Summary

Deliver the full reference-audit roadmap in gated releases: direct OAuth for all
eight current CLI adapters, fast wire health checks, automatic role-aware model
selection, evidence verification, sandboxed transparent networking, durable
event mirrors, benchmark tiers, shell/wrap-up hardening, and a repository-wide
English migration.

- Direct OAuth replaces CLI model execution for `codex`, `claude`, `gemini`,
  `opencode`, `pi`, `agy`, `copilot`, and `kiro-cli`. Existing HTTP API-key
  profiles remain supported, but OAuth profiles never silently fall back to CLI
  or API-key execution.
- OAuth profiles remain in `llm_profiles`; add `kind=oauth`, non-secret
  connector metadata, and a separate encrypted token-bundle table. Preserve
  agent -> task/conversation -> pool precedence and all existing failover
  semantics.
- Each adapter is contract-gated: capture and fixture its enrollment, refresh,
  discovery, request, streaming, cancellation, and error behavior before
  enabling the all-adapter cutover. OpenCode and Pi are adapter-owned,
  multi-provider protocol surfaces, not generic upstream APIs.

## Core implementation

### 1. Direct OAuth, health, and role pool

- Reuse FORGE's AES-GCM vault for encrypted adapter token bundles; never expose
  raw tokens through profiles, APIs, logs, prompts, exports, model records, or
  diagnostics.
- Add a file-backed credential cache using `(mtime,size)` invalidation, atomic
  `0600` writes, expiry checks, and exactly one force-refresh replay after a
  `401`.
- Provide explicit browser-PKCE and device-code enrollment endpoints, plus
  non-secret status, revoke, catalog-refresh, and verify actions.
- Replace expensive `agentcore` connection tests with format-specific,
  proxy-equivalent 10-token HTTP probes; report only 2xx as healthy and clip
  sanitized errors.
- Automatically discover model capabilities and assign planner/goals (16K,
  high reasoning), worker (8K, off/low reasoning), and verifier (4K, medium
  reasoning) profiles. Retain a prior eligible model; otherwise choose the
  best catalog candidate. No manual upstream wiring is required.
- Migrate eligible mounted legacy credentials into the vault while preserving
  profile IDs and bindings; remove CLI process execution only after all eight
  connector suites pass.

### 2. Evidence integrity and asynchronous verifier

- Require every task-originated finding to have a valid task, at least one
  asset, and either non-empty raw evidence or prepared traffic evidence.
  Translate all finding-path errors to English.
- Record new findings as `needs_validation`, enqueue durable verification after
  commit, and add a built-in verifier with evidence-only tools--no target
  network or exploit tools.
- Have the verifier set the existing verdict axis to `confirmed` or `rejected`,
  retaining its evidence-based rationale and leaving triage status independent.
- Preserve historic records and explicit administrative/migration paths; never
  upgrade old evidence to verified implicitly.

### 3. Task sandbox, transparent gateway, and lifecycle

- Run each task in a labeled, least-privilege sandbox with its own workspace and
  network namespace: non-root user, read-only root filesystem,
  `no-new-privileges`, no steady-state capabilities, 4 GB memory, and 2 CPU
  limits.
- Use a short-lived namespace initializer with only `NET_ADMIN` to create and
  configure the TUN, routes, and DNS path; pass the opened TUN descriptor to
  the unprivileged Go/gVisor gateway before exiting.
- Adapt--not import--the reference gateway architecture. Route all sandbox TCP
  through the gateway; capture HTTP/1.1, HTTP/2, TLS-intercepted flows, and raw
  TCP metadata.
- Preserve the target-list boundary. For redirect/callback discoveries backed
  by current-task evidence, synchronously admit the domain/IP, persist
  provenance, authorize DNS answers for bounded TTLs, and continue the initial
  connection without a scanner retry. Arbitrary uncorrelated destinations
  remain blocked.
- Label all runtime containers and networks with task/run metadata. Add a
  lease-based reaper that removes only stale FORGE-managed resources for
  terminal or abandoned tasks.
- Require zero scope bypasses and no more than 20% throughput loss at 500 HTTP
  requests/sec versus the current baseline before enabling transparent
  enforcement by default.

### 4. Execution quality

- Replace all built-in wrap-up prompts and tests with English, use one
  tools-disabled transcript-based conclusion turn, and retain task-timeout and
  per-run semantic differences.
- Upgrade PTY sessions with 60-second auto-backgrounding, completion reminders,
  three-identical-read stale warnings, ANSI-safe output, scan-line compression,
  15 KB inline output, `.scratch` previews for 15--100 KB output, and a 5 MB
  kill limit.
- Drop the proposed local CLI-provider mode; direct OAuth is the provider
  runtime.

### 5. Event storage and benchmarks

- Keep PostgreSQL authoritative. Write phase/autopilot outbox events
  transactionally, mirror them in ordered JSONL task archives, and retain
  mirrors through the normal task archive lifecycle.
- Add an asynchronous projector with triggers at 16 pending observations,
  45 seconds of age, and mandatory drain on terminal task transitions.
- Add `cmd/forge-bench` and an internal `benchmarks/catalog.json`: five smoke
  fixtures for every change, ten core fixtures for normal CI, and 23
  deterministic vulnerability-class fixtures for extended/nightly validation.
  Output a provider/result matrix and verify evidence, findings, and reports
  without bundling third-party benchmark targets.

### 6. Repository-wide English migration

- Translate tracked source, prompts, logs, user-facing text, docs,
  configuration, tests, and fixtures to English; encode unavoidable Unicode
  test inputs as escapes.
- Do not alter `references/`, binaries, dependency locks, or generated
  third-party content.
- Add a CI checker that rejects non-ASCII textual source outside those explicit
  exclusions, preventing reintroduction.

## Public interfaces

- LLM profile APIs gain OAuth enrollment/status/catalog fields and opaque
  connector state; no secret-bearing field is returned.
- Add authenticated OAuth start, complete, revoke, verify, and catalog-refresh
  endpoints.
- Finding responses expose queued verifier state and final verdict rationale.
- Shell tool results add background, stale, and output-artifact metadata without
  breaking existing session IDs or cursors.
- Add sandbox/runtime status and benchmark command output as read-only
  operational surfaces.

## Test and rollout gates

- Unit and integration coverage for cache invalidation, expiry, atomic writes,
  read-only sources, 401 replay, secret masking, all connector contract
  fixtures, malformed streams, cancellation, timeout, and catalog invalidation.
- Focused DB/API tests for finding invariants, verifier queue idempotency,
  verdict transitions, and profile/task/conversation/pool precedence.
- Sandbox integration tests for TUN handoff, DNS TTL admission, inline callback
  admission, uncorrelated egress denial, capability drops, reaper ownership
  checks, and traffic capture.
- Event-mirror restart/replay/projection tests; benchmark smoke/core/nightly
  matrix tests; English-policy CI scan.
- Finish with focused suites, `go test ./...`, `go build ./cmd/forge`, web
  checks/build, Docker sandbox validation, and live-QA preflight before
  authorized live traffic.

## Assumptions and constraints

- Existing dirty recipe changes and the untracked `forge-work` binary are not
  part of this work.
- The direct-only cutover is blocked until all eight connector conformance
  suites pass.
- The existing BYO-auth design and deployment documentation must be updated to
  reflect the approved OAuth ownership and sandbox topology.
