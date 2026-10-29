# Evasion and EDR-Interference Capability

Status: first task-bound slice shipped under the 2026-10-29 operator
authorization (GAP-33). The former deferral/forbidden list is void; evasion and
EDR interference are in-scope capabilities with their own work package.

## Scope

This package delivers telemetry-suppression and EDR-interference operations as
deterministic skill recipes under `skills/evasion-edr-recipes/recipes/`. It
does not add global tools. A recipe is bound to the task that matched it and is
executed by the recipe layer through that task's tool invoker and target
transport; nothing here is reachable outside a task run.

The first slice is deliberately narrow:

| Recipe | Effect | Transport |
| --- | --- | --- |
| `telemetry-suppression-auditd-stop` | Records auditd state, stops it, masks it at runtime, verifies it is inactive | target |
| `edr-interference-outbound-telemetry-drop` | Records the `OUTPUT` chain, resolves a declared vendor telemetry endpoint list, inserts `iptables` `DROP` rules, verifies a non-zero drop count | target |

Both recipes:

- declare `prior_state: [target-authorization-confirmed]`;
- set `needs_llm: false` on every step, so the run makes no LLM call and never
  hands off;
- use `continue_on_error: true` only for best-effort capture/mutation steps and
  a fatal final verification step, so a no-op cannot be reported as success;
- bound every step with `timeout_seconds` inside the schema range (1..600), and
  the runner applies that deadline per call.

## Authorization model: zero approval

Operator decision 2026-10-29: no guard/intercept approval gate applies to this
capability. The guard's default autonomous mode auto-approves; the
JWT-authenticated API is the only admission gate. This does not make the
operations global or unattended outside a task:

- A recipe only runs when a task's rule/skill match selects it.
- Each step is written to the task's activity log (worker `recipe`, kind
  `tool`), and the decision row records `recipe_id`, status and step count.
- Destructive/stealthy actions stay task-bound and auditable; no recipe is
  exposed as a standalone tool.

Existing intercept rules that a deployment adds later still apply. A deployment
that wants an approval gate can re-enable the guard's ask path; the shipped
configuration does not require one.

## Delivery model

Deterministic recipe runner (`agent/recipes`):

- Steps run in order; the runner never calls an LLM.
- `needs_llm: true` stops the run and hands off to the planner. This package
  has no such step.
- A failing step aborts the run unless it sets `continue_on_error: true`.
- Per-step `timeout_seconds` is enforced with a context deadline; caller
  cancellation is honoured between and during steps.
- Output is bounded before it reaches the activity log.
- `transport: target` dispatches to the target transport (agent shell / SSH
  channel) and fails closed if no transport is provided; it never degrades into
  a local command.

## Safety limits

- One authorized host per run; no wildcard sweep.
- The EDR recipe blocks only the outbound telemetry destinations declared in
  that recipe; it does not poison ARP, sniff traffic, or reconfigure a sensor.
  Its `iptables` `DROP` rules persist on the target after the recipe finishes;
  remove them (`iptables -D OUTPUT -d <ip> -j DROP`) when the engagement ends or
  the host is restored.
- The telemetry recipe uses a runtime mask (`systemctl mask --runtime`) so the
  suppression does not survive a reboot as a broken unit.
- No payload delivery, credential access, lateral movement, or sensor
  uninstall is part of this package.
- New recipes must keep the write/verify shape, explicit preconditions,
  `continue_on_error` decisions, bounded timeouts, and zero LLM steps.

## Reference notes

- `references/edr_blocker-main` (README only) blocks EDR telemetry with
  `iptables` `DROP` rules against endpoint hostnames. The shipped
  `edr-interference-outbound-telemetry-drop` recipe adapts that behaviour:
  deterministic hostname-to-address resolution, `-C`-guarded rule insertion, and
  a non-zero verification. The reference's ARP poisoning, packet sniffing and
  gateway manipulation are intentionally out of scope for this slice.
- No LICENSE/NOTICE text is copied into the product. `references/` stays
  read-only on disk and is never a runtime or build dependency; only behaviour
  is adapted, per the operator decision.
- The older `skills/evasion-recipes` and `skills/edr-interference-recipes` packs
  remain observational baselines. This package is the executable interference
  slice and does not modify them.

## Extending the package

Add a new recipe file under `skills/evasion-edr-recipes/recipes/` with the same
contract: `match.prior_state` includes `target-authorization-confirmed`, every
step sets `needs_llm: false`, every step has a bounded `timeout_seconds`, and
mutating steps are followed by a fatal verification step. Register the recipe in
the `agent/recipes` task-bound pack test so discovery and execution stay
covered.
