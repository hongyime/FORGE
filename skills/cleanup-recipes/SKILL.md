---
name: cleanup-recipes
description: "Post-operation cleanup pack: reverse-order execution of every recorded inverse action with a per-undo verification probe, silent exit that removes forge payloads and sessions and proves no forge listener remains, a residual audit recorded as a finding, and log wiping only behind the allow_log_tampering gate (off by default)."
---

# Cleanup and Silent Exit

## When to use

Use this pack when a task's objective is met or its LLM budget is exhausted and
the engagement must be wound down before the task is marked done. Cleanup is
task-bound and deterministic: the engine dispatches it through the
`objectives-met-cleanup` rule and executes it through the task's own tool
invoker and target transport. The pack has no LLM steps, so a cleanup run costs
`llm_calls=0`.

## What the pack does

`cleanup-undo` consumes the `inverse` activity rows that destructive recipes
recorded earlier (ticket 21: `disable-monitoring-*`, telemetry suppression and
cloud tampering). The engine renders those rows into a script and passes it to
the recipe as `{cleanup_undo_script}`; the recipe itself never queries the
database.

The rendered script:

1. Executes each recorded inverse in the **reverse of application order**, so a
   setup chain is unwound from its last action back to its first.
2. Follows every undo with a **verification probe**: a restored `systemctl` unit
   is checked with `systemctl is-active`, an iptables drop is checked to be
   absent with `iptables -C`, and a command whose state has no portable probe is
   verified by its own exit status (reported as `mode=exit-status`, never hidden).
3. Reports one `cleanup_undo index=... status=...` and one
   `cleanup_verify index=... status=...` line per recorded action and exits
   non-zero when any undo or verification failed, so a failed restore is a
   residual the engine records, never a silent skip.
4. Fails closed on a partial inverse record: a row missing its action, inverse
   or target produces an explicit `cleanup_inverse_gap=...` line and no undo is
   claimed for it.

The third step is the **silent exit**: it removes forge payload artifacts
(`/tmp/forge*`, `%TEMP%\forge*`), stops forge-named sessions and processes, then
proves that no forge process and no forge-owned listener remains. A remaining
listener or process fails the step and becomes part of the residual audit.

## Log policy

Cleanup **restores and verifies; it never wipes logs by default**. With
`allow_log_tampering=false` (the default) the script only reports
`cleanup_logs=preserved`. Log commands are emitted only when the operator has
set `allow_log_tampering=true`, where the script prints `cleanup_logs=wipe_gated`
and then the bounded journal/audit/auth-log wipe. Destroying the trail is itself
an alert and normally destroys the evidence the engagement exists to collect, so
the gate stays off unless the rules of engagement say otherwise.

## Residual audit

After the recipe runs, the engine parses the undo/verify markers and records a
low-severity `cleanup-residual` finding plus a `cleanup` activity row. Both name
what was touched, what was restored, what remains (failed or skipped undos) and
what could not be verified, so the operator can finish by hand instead of
discovering the gap during the report.

## Safety limits

- An in-scope host only; the script runs exactly the inverses the task
  recorded and adds no new destructive action.
- Every step is idempotent and safe to re-run: deleting an absent rule, payload
  or service state is reported as already restored.
- Cleanup never touches credentials, never re-enumerates the target and never
  starts a new session.
- The recipe carries no approval gate: restoring state is not destructive. The
  JWT-authenticated API remains the only admission gate.

## Dispatch

`agent/rules/objectives-met-cleanup.yaml` declares the pack. The engine's stop
path synthesizes the `cleanup-pending` prior-state token when the objective
predicate is met or the per-task LLM budget is exhausted, so the rule never
fires in the middle of an engagement. The recipe layer dedupes by terminal
recipe, which makes a repeated stop-path evaluation a no-op.
