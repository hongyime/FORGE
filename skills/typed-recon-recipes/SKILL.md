---
name: typed-recon-recipes
description: "Deterministic first-pass recon for a typed ip or domain target: bounded PTR/A correlation, DNS A/AAAA/MX/NS/TXT enumeration, and the passive crt.sh, Wayback and urlscan connectors. LLM-free and safe for the typed goal ladder."
---

# Typed Recon Recipes

## When to use

Use this pack when a task's goal is a single literal IP or domain and the
deterministic phase ladder enters `recon`. The runner invokes the recipe by id
through the normal recipe invoker, so guard checks, behavior pacing and HTTP
realism all apply.

| Recipe | Goal | Steps |
| --- | --- | --- |
| `ip-recon` | `ip` | `ptr_correlate` (PTR then forward-confirmed A/AAAA) |
| `domain-recon` | `domain` | bounded `dig` A/AAAA/MX/NS/TXT, then `connector_crtsh`, `connector_wayback`, `connector_urlscan` |

## Constraints

- No LLM: every step is deterministic and the run records `llm_calls=0`.
- Keyed connectors are inert without their key: `connector_urlscan` reports
  `not_configured`, the step is recorded as skipped, and the remaining steps
  still run.
- DNS lookups are bounded by `dig +time=2 +tries=1`; connector requests go
  through the connector registry's own floor, timeout, body cap and cache.
- Nothing discovered in a response is fetched: connector values are recorded as
  observations and asset rows only.
