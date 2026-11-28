---
name: recon-recipes
description: "Use for authorized, passive cloud discovery from public metadata: mapping an IP to AWS/GCP/Azure address ranges, recognising cloud storage DNS conventions, probing bucket exposure for names derived from an asset, and searching GitHub code for leaked state, env and key files."
---

# Cloud Discovery Recipes

## When to use

Use this pack after an asset is on the target list, when the question is "is this
hosted on a cloud provider, and did the owner leak anything around it". The
cloud-discovery recipes are passive or low-noise (N0-N2), deterministic
(`llm_calls=0`) and end in a planner handoff: they collect evidence and the
planner decides what to do with it. The typed-goal recipes are LLM-free end to
end.

| Recipe | Source | Noise | Note |
| --- | --- | --- | --- |
| `cloud-range-map` | AWS `ip-ranges.json`, GCP `cloud.json`, Azure service tags | N0 | local cache, refresh once when missing |
| `cloud-dns-conventions` | DNS/CNAME string matching | N1 | never resolves or requests the name |
| `bucket-exposure-probe` | `cloud_enum` if installed, then fixed S3/GCS HTTPS probe | N2 | bounded names, no redirects |
| `code-leak-search` | GitHub code search | N0 | needs `FORGE_GITHUB_TOKEN`, skips cleanly when unset |
| `ip-recon` | `ptr_correlate` PTR + forward-confirmed A/AAAA | N0 | typed `ip` goal; DNS only, no HTTP |
| `domain-recon` | bounded `dig` A/AAAA/MX/NS/TXT, crt.sh/Wayback/urlscan, bounded `nmap` top-ports | N1 | typed `domain` goal; LLM-free |

## Typed-goal recon

`ip-recon` and `domain-recon` are selected by id when a task's goal is a single
literal IP or domain and the deterministic ladder enters `recon`. They run
through the normal recipe invoker, so guard checks, behavior pacing and HTTP
realism all apply, and the run records `llm_calls=0`.

- DNS lookups are bounded by `dig +short +time=2 +tries=1`.
- Keyed connectors are inert without their key: `connector_urlscan` reports
  `not_configured`, the step is recorded as skipped, and the remaining steps
  still run.
- Connector values are recorded as observations and asset rows only; nothing
  discovered in a response is fetched.

## Range cache

`cloud_range_map` reads a local cache of the three provider datasets:

```
aws.json     https://ip-ranges.amazonaws.com/ip-ranges.json
gcp.json     https://www.gstatic.com/ipranges/cloud.json
azure.json   Azure "Service Tags - Public Cloud" JSON
```

A missing file is fetched once from its fixed public URL. Azure date-stamps its
file, so the pinned snapshot can expire -- when the refresh reports an
`azure.json` warning, download the current `ServiceTags_Public_<date>.json` and
save it as `azure.json`. The cache lives under `<forge base dir>/data/cloud-ranges`
unless `FORGE_CLOUD_RANGE_DIR` points elsewhere. Every entry is bounded (60s,
32 MiB); nothing here touches the target.

## Safety

- Every step requires `target-authorization-confirmed` in the task state.
- Bucket names are derived locally from the asset name. The probe only requests
  the provider's own endpoint, never a hostname or URL discovered in a target
  response (DNS canaries fire on resolution), and it does not follow redirects.
- `bucket-exposure-probe` reports `public-list`, `public`, `private`, `not-found`
  or `error` per candidate. A public listing is an observation, not a finding.
- `code-leak-search` makes three bounded GitHub requests and returns repository
  paths only; it never clones or downloads a file. Without `FORGE_GITHUB_TOKEN`
  it records `skipped=true` and stops -- that is an accepted outcome, not a
  failure.
- The guard approval gate still applies to every command.
