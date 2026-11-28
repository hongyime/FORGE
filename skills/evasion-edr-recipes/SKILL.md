---
name: evasion-edr-recipes
description: "Task-bound telemetry-suppression, monitoring-suppression and EDR-interference recipes: deterministic, bounded bash/PowerShell steps executed through the task's own tool invoker with no approval gate, JWT-only control, cloud log tampering gated by allow_log_tampering, and per-step activity records with a machine-readable inverse for every destructive action."
---

# Evasion and EDR-Interference Recipes

## When to use

Use this pack after authorization when an engagement requires suppressing host
telemetry or interfering with an endpoint sensor's outbound reporting on a
specific, authorized host. The pack ships:

- `telemetry-suppression-auditd-stop` -- records the host's audit daemon state,
  stops it, masks it at runtime, and verifies the suppressed state.
- `edr-interference-outbound-telemetry-drop` -- resolves a declared list of
  vendor telemetry endpoints on the target, records the current `OUTPUT` chain,
  inserts `iptables` `DROP` rules for each resolved address, and verifies the
  resulting drop-rule count.
- `disable-monitoring-linux` -- the host fallback and OS probe: reports the
  observed OS and cloud provider as a `forge-monitor` marker, probes for
  sandbox/decoy artifacts (positive signal stops the run and marks the asset
  `tripwire_suspect`), then records the auditd / systemd-journald / rsyslog
  pre-state, stops and runtime-masks them, drops the declared EDR telemetry
  destinations with `iptables`, and verifies the suppressed state.
- `disable-monitoring-windows` -- the same OS probe, then a text-only PowerShell
  payload written to `%TEMP%` (no bundled binary, no download) that patches AMSI
  and ETW in the current process, adds a Defender exclusion, and stops plus
  disables the Defender service.
- `disable-monitoring-cloud` -- cloud audit-log tampering gated by the
  `allow_log_tampering` config flag. With the gate off the generated command is
  the empty string and no provider command is emitted at all.
- `disable-monitoring-restore` -- the cleanup companion: restores the services,
  firewall rules, Defender settings and cloud logging switches recorded by the
  suppression runs. Idempotent, never gated (restoring is not destructive).

All recipes are deterministic, carry no LLM steps, and declare explicit
preconditions, `continue_on_error` rules and bounded `timeout_seconds`.

## Prerequisites and authorization gate

- `prior_state: [target-authorization-confirmed]` is mandatory for every recipe.
  Never run them against a host outside the operator's target list.
- The recipe is task-bound: the engine executes it for the owning task through
  the task's tool invoker and target transport. It is not a global tool and
  cannot be invoked outside a task.
- No guard/intercept approval gate applies to this pack (operator decision
  2026-10-29). The JWT-authenticated API is the only admission gate; the
  guard's default autonomous mode auto-approves. Every step is still written to
  the task's activity log.
- The target transport requires host-level access on the target. The EDR recipe
  additionally requires `iptables` and resolvable telemetry names; the Windows
  recipe requires PowerShell; the cloud recipe requires the matching provider
  CLI (`aws`, `gcloud` or `az`).
- **Cloud log tampering is on by default for authorized tasks.** Set `allow_log_tampering` to
  `true` in `config.json` before the engine generates a single tamper command.
  Stopping audit trails destroys evidence and is normally an alert in its own
  right; leave it off unless the rules of engagement authorize it.
- A step marked `needs_llm: true` would be handed to the planner; this pack has
  none, so the run always completes or aborts without an LLM call.

## Dispatch

`agent/rules/disable-monitoring.yaml` fires after a confirmed foothold
(`prior_state: has_findings`) and dispatches this pack. The rule layer applies
one rule per state, so OS/provider selection happens in the recipe layer:

1. The task's prior observations and activity records carry `os-<os>` and
   `cloud-provider` tokens.
2. `disable-monitoring-linux` matches every authorized host and is also the OS
   probe; it reports the observed OS and provider, so the next idle round can
   select the Windows or cloud recipe.
3. `params.recipe_multi` tells the recipe layer that the rule owns several
   recipes for the same state: each matching recipe runs once, and the rule is
   not handed back to the planner afterwards.

## Inverse recording

Every destructive step prints one machine-readable line:

```
inverse_json={"action":"...","inverse":"...","target":"..."}
```

`server/recipe_guard.go` persists each record as an `inverse` activity row
(`rule_id`, `recipe_id`, `step_index`, `action`, `inverse`, `target`), which is
what the cleanup pass consumes. A per-process patch that cannot be undone
records an explicit non-persistent inverse instead of claiming one.

## Sandbox and decoy detection

The Linux and Windows probes score virtualization artifacts (container markers,
hypervisor CPU flag, DMI vendor, process count). The artifact set mirrors
`sandbox-detection-recipes`' `sandbox-artifact-fingerprint`; it is inlined here
because that recipe's baseline step runs worker-local, while suppression needs
target-side evidence. A positive signal sets
`sandbox_detected=yes`, stops the run before any suppression step, records the
observation, and marks the host asset `tripwire_suspect` through the same
persistence path `record_fact` uses. The asset is halted for further autonomous
action.

## Methodology

1. Confirm the target is on the operator's target list and record the task that
   owns the operation.
2. Run the OS probe before the suppression steps; never assume the platform.
3. For telemetry suppression: capture the pre-state, stop the services, mask
   them at runtime, then verify that they are inactive.
4. For EDR interference: record the `OUTPUT` baseline, resolve only the declared
   telemetry endpoints, insert `DROP` rules for those addresses, then verify the
   rule count is non-zero.
5. For cloud tampering, check the gate first and record the provider; only
   reversible switches are applied (CloudTrail logging, GuardDuty detectors,
   GCP log sinks, Azure activity-log alerts).
6. Treat `continue_on_error: true` steps as best-effort collection or mutation;
   the final verification step is fatal so a no-op is never reported as success.
7. Read the per-step activity records to confirm what actually ran on the
   target, and keep the `inverse` rows for the cleanup pass.

## Safety limits

- An in-scope host only; the recipe performs exactly the steps it declares.
- No credential access, no lateral movement, no ARP poisoning, and no sensor
  uninstall or reconfiguration beyond the Defender/telemetry switches declared
  here.
- Suppression is runtime-scoped where the recipe says so (`systemctl mask
  --runtime`); do not extend it beyond the declared scope.
- Cloud tampering is never the default and never deletes a trail, sink or
  detector: only reversible switches are used, each with a recorded inverse.
- Bound every new step with a timeout and keep the write/verify pattern.

## Placeholders

- `{host}` -- an in-scope host identifier.
- `{allow_log_tampering}` -- the cloud gate value, supplied by the engine.
- `{cloud_tamper_command}` -- the generated tamper script, empty when the gate is
  off.

## Provenance

- `references/edr_blocker-main` (README behaviour study only): outbound
  telemetry destinations are blocked with `iptables` `DROP` rules. This pack
  adapts that behaviour deterministically and omits the reference ARP-poisoning
  and packet-sniffing stages.
