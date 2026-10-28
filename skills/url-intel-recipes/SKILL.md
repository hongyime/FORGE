---
name: url-intel-recipes
description: "Use for authorized URL intelligence from free archives and public metadata: Wayback CDX, Common Crawl index, evidence-only dangling-subdomain checks, and public GitHub organization repository search."
---

# URL Intelligence Recipes

## When to use

Use this pack for an authorized root domain or subdomain when historical or
public-source URLs would deepen the asset map.

| Recipe | Source | Note |
| --- | --- | --- |
| `wayback-url-harvest` | Wayback CDX | 500 rows, collapsed URL keys |
| `commoncrawl-url-harvest` | Common Crawl index | newest collection, 500 rows |
| `subdomain-takeover-check` | CNAME plus HTTP fingerprint | evidence only |
| `github-org-recon` | GitHub repository search | no token required |

## Safety

- Every step requires `target-authorization-confirmed` in the task state.
- Archive queries are single, bounded requests and results are reduced to URLs.
- The takeover recipe reports the CNAME chain, address records and one HTTP
  response. It never claims a takeover; a human-approved planner step decides.
- The GitHub recipe asks only the public search API and prints repository name,
  homepage and description. `GITHUB_TOKEN` is optional and raises the quota.
- The guard approval gate still applies to every command.
