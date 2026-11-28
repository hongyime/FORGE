# Availability testing policy for autonomous FORGE -- research (todo 43)

Date: 2026-11-01. Research/policy only. Decision: **keep the gap for now**
(no availability checks are built in this wave), with a gate design recorded
for a future opt-in slice.

## Principle

Autonomous availability testing sits on the destructive side of the line:
retries, concurrency and payload size are the exact knobs that turn a bounded
probe into a denial-of-service. FORGE's existing gates already model this
distinction (`allow_log_tampering`, `allow_destructive_data_ops` in
`config/config.go`, `agent/guardrails.go`, `skills/*-recipes`), so any future
availability work must be opt-in and default-off.

## Bounded, non-amplifying checks that could exist (not built)

1. **Latency/time-out probe.** N=3 sequential `GET`/`HEAD` requests with a short
   timeout, no retries, recording p50 status/latency only. Executor: a
   worker-bound deterministic tool sibling of `server/http_posture.go`;
   PhaseVuln/`runTypedVuln` recipe step.
2. **Quota-accounting probe.** One authenticated request that reads rate-limit
   headers (`RateLimit-*`, `Retry-After`) without consuming a budget; no
   repeated calls. Same tool/phase.
3. **Feature-level degradation check.** A single request to a documented
   health/capability endpoint; no concurrency, no payload growth.

Explicitly excluded forever: amplification, concurrency ramps, large payloads,
protocol-level floods, third-party reflection, and any test whose request count
is not a constant.

## Gate design (future, default off)

Mirror the existing `allow_*` precedent:

- Config key `allow_availability_probes` (bool, default false) in
  `config/config.go` + `config.example.json`, read through the same `Allow*`
  helper pattern.
- Env override `FORGE_ALLOW_AVAILABILITY_PROBES=1` for one-off ops runs.
- A recipe/tool that declares the gate variable refuses with a typed no-op when
  the gate is off (no request emitted), exactly like `allow_log_tampering`
  recipes do today.
- Hard caps as constants (N requests, timeout, bytes) with no operator-tunable
  amplification.

## Decision

Keep the gap: no availability checks are implemented or scheduled in this wave.
The gate design above is recorded so a future bounded slice starts from a
default-off, non-amplifying contract rather than ad-hoc probing.
