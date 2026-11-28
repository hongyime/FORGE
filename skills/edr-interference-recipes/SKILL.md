---
name: edr-interference-recipes
description: "Authorization-gated methodology for endpoint-protection analysis: inventory EDR/HIDS/AV coverage, reason about telemetry, and hand any interference decision to the planner without disabling or tampering with security tooling."
---

# EDR Interference Recipes

## When to use

Use this pack when an authorized host-level engagement must first understand
which endpoint protections are present and what they observe, so the planner can
judge whether a proposed technique is detectable or prohibited. The pack
produces a coverage picture. Its executable recipe inventories security
processes, service activity, install directories and kernel drivers read-only;
the baseline stays observational. Nothing in this pack stops, disables, or
reconfigures a sensor.

## Prerequisites and authorization gate

- The operator must have an explicitly authorized target scope covering the
  hosts and actions in question. Host-level work without written authorization is
  prohibited.
- The guard/intercept approval gate applies to every command. Denied approval is
  final.
- Steps marked `needs_llm: true` are handed to the planner and are not executed
  as shell commands.
- Interference is an operator decision made under the rules of engagement, not
  something this pack performs.

## Methodology

1. Confirm the authorization scope and the exact hosts involved.
2. Establish host identity: OS, kernel, architecture, and environment type.
3. Inventory security products read-only: installed agents, running services,
   kernel modules, and visible configuration.
4. Identify the telemetry each product is likely to collect (process creation,
   file writes, network events, memory access) from product documentation and
   visible configuration only.
5. Map the engagement's proposed technique against that telemetry and record
   which events it would generate.
6. Classify the technique as allowed, allowed-with-noise, or prohibited under the
   rules of engagement.
7. Hand the classification and the evidence to the planner with a `needs_llm`
   step; the planner decides whether any further action is authorized.
8. Record the inventory and classification as evidence with timestamps.

## Safety limits

- Both recipes are observational. The executable recipe lists processes, service
  activity, install directories and kernel drivers; it never stops, disables,
  uninstalls, reconfigures, or blinds an agent.
- Never clear, truncate, or alter logs, telemetry, or audit trails.
- Never read credential stores, browser secrets, or token caches as part of this
  pack.
- Never modify firewall, SELinux/AppArmor, or endpoint policy.
- If a product reports an alert, stop and report it; do not retry to see whether
  the alert repeats.

## Placeholders

- `{host}` -- an in-scope host identifier.

## Provenance

- Reference corpus: collection 02 report on server security controls.
