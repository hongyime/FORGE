---
name: evasion-edr-recipes
description: "Task-bound telemetry-suppression and EDR-interference recipes: deterministic, bounded bash steps executed through the task's own tool invoker with no approval gate, JWT-only control, and per-step activity records."
---

# Evasion and EDR-Interference Recipes

## When to use

Use this pack after authorization when an engagement requires suppressing host
telemetry or interfering with an endpoint sensor's outbound reporting on a
specific, authorized host. The pack ships the executable first slice:

- `telemetry-suppression-auditd-stop` — records the host's audit daemon state,
  stops it, masks it at runtime, and verifies the suppressed state.
- `edr-interference-outbound-telemetry-drop` — resolves a declared list of
  vendor telemetry endpoints on the target, records the current `OUTPUT` chain,
  inserts `iptables` `DROP` rules for each resolved address, and verifies the
  resulting drop-rule count.

Both recipes are deterministic, carry no LLM steps, and declare explicit
preconditions, `continue_on_error` rules and bounded `timeout_seconds`.

## Prerequisites and authorization gate

- `prior_state: [target-authorization-confirmed]` is mandatory for both
  recipes. Never run them against a host outside the operator's target list.
- The recipe is task-bound: the engine executes it for the owning task through
  the task's tool invoker and target transport. It is not a global tool and
  cannot be invoked outside a task.
- No guard/intercept approval gate applies to this pack (operator decision
  2026-10-29). The JWT-authenticated API is the only admission gate; the
  guard's default autonomous mode auto-approves. Every step is still written to
  the task's activity log.
- The target transport requires host-level access on the target. The EDR recipe
  additionally requires `iptables` and resolvable telemetry names.
- A step marked `needs_llm: true` would be handed to the planner; this pack has
  none, so the run always completes or aborts without an LLM call.

## Methodology

1. Confirm the target is on the operator's target list and record the task that
   owns the operation.
2. For telemetry suppression: capture the pre-state, stop the audit daemon,
   mask it at runtime, then verify that it is inactive.
3. For EDR interference: record the `OUTPUT` baseline, resolve only the declared
   telemetry endpoints, insert `DROP` rules for those addresses, then verify the
   rule count is non-zero.
4. Treat `continue_on_error: true` steps as best-effort collection or mutation;
   the final verification step is fatal so a no-op is never reported as success.
5. Read the per-step activity records to confirm what actually ran on the
   target.

## Safety limits

- An in-scope host only; the recipe performs exactly the steps it declares.
- No payload delivery, no credential access, no lateral movement, no ARP
  poisoning, and no sensor uninstall or reconfiguration.
- Suppression is runtime-scoped where the recipe says so (`systemctl mask
  --runtime`); do not extend it beyond the declared scope.
- Bound every new step with a timeout and keep the write/verify pattern.

## Placeholders

- `{host}` — an in-scope host identifier.

## Provenance

- `references/edr_blocker-main` (README behaviour study only): outbound
  telemetry destinations are blocked with `iptables` `DROP` rules. This pack
  adapts that behaviour deterministically and omits the reference ARP-poisoning
  and packet-sniffing stages.
