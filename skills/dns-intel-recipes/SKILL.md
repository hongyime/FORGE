---
name: dns-intel-recipes
description: "Use for authorized DNS intelligence with free sources: crt.sh certificate transparency, a small built-in label brute force, apex NS zone-transfer checks, and SPF/DMARC/DKIM mail posture reads."
---

# DNS Intelligence Recipes

## When to use

Use this pack for an authorized root domain or subdomain asset. All sources are
free and require no API key.

| Recipe | Source | Note |
| --- | --- | --- |
| `crtsh-subdomain-discovery` | crt.sh JSON | one request, 5/min ceiling |
| `dns-bruteforce` | local resolver | 60 labels, far below 500 lookups |
| `dns-zone-transfer-check` | apex NS | one bounded AXFR attempt |
| `dns-mail-posture` | SPF, DMARC, DKIM selectors | TXT records only |

## Safety

- Every step requires `target-authorization-confirmed` in the task state.
- The crt.sh recipe issues a single query and respects the published rate
  ceiling. The brute-force recipe uses a small built-in list, never a public
  resolver as a scanning backend.
- The zone-transfer check reads at most 200 record lines and stops.
- Mail posture reads public TXT records only. No mail is sent, no account is
  touched. The guard approval gate still applies to every command.
