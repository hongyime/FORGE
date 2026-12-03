# Diagnosis: LLM failure blocked deterministic routing

Date: 2026-11-08 | Repo: /home/bryan/Projects/forge | Status: CONFIRMED

## Symptom Contract

- Expected: deterministic route/recipe work continues when every LLM provider is unavailable; an LLM failure does not terminate the task pipeline.
- Observed: the planner loop returned immediately when `snapshotFor` could not resolve a planner, so `runPlannerRound` never evaluated deterministic rules.
- Scope: any task whose planner provider is unavailable or whose configured failover chain is exhausted.
- Repro: exhaust or remove the planner provider, then run a task whose request matches a deterministic rule.

## Evidence

1. `server/engine.go` previously returned from `plannerLoop` when `planner == nil`, before calling `runPlannerRound`.
2. `runPlannerRound` already evaluates deterministic rules before the LLM branch and has a test proving a matching rule creates an intent without an LLM call (`server/engine_rules_test.go:97-127`).
3. The new regression test `TestEngineRuleLayerRunsWhenPlannerUnavailable` passes with a nil planner and verifies one deterministic intent is persisted.
4. Focused tests pass: `go test ./server ./llmpool ./agent/... ./cmd/...`.
5. Runtime logs after deployment show the active HTTP provider failing with HTTP 402 while the pool builds a three-member chain including `cli-codex`; Forge health remains OK.
6. The Docker service previously had no host CLI mounts. After adding read-only mounts and a stable `HOME`/`PATH`, the container resolves `codex`, `agy`, `opencode`, and `copilot`; runtime logs confirm `cli-codex` is admitted to the failover chain.

## Root Cause

Two independent boundaries prevented the intended behavior: the planner loop treated missing LLM configuration as a terminal idle condition, and the Docker deployment did not expose host CLI executables or their account stores to the CLI fallback provider.

## Fix Options

| Option | Changes | Risk | Recommendation |
|---|---|---|---|
| Gate deterministic work on planner availability | Keep the old early return | Deterministic work remains blocked | Rejected |
| Run deterministic work first and retry model availability | Allow nil planner through `runPlannerRound`; schedule bounded wake-up | Low; preserves LLM path and avoids hot looping | Implemented |
| Host CLI bridge service | Add a separate host-side process and IPC protocol | Larger operational surface | Future portability option |

## Verification Plan

Run the focused Go suite, rebuild/recreate Forge, verify the health endpoint, verify CLI executable resolution and failover-chain membership in container logs, and rerun live-QA preflight without changing VPN/Tailscale/RDP state.

## Recurrence Guard

Keep the nil-planner regression test. Keep CLI readiness as a dispatch gate so installed-but-logged-out CLIs are reported and skipped rather than treated as valid providers.
