---
name: web-discovery-recipes
description: "Use for web surface discovery: ffuf content mapping with a small built-in wordlist, nikto posture checks, well-known document harvest, and TLS subjectAltName expansion from a served certificate."
---

# Web Discovery Recipes

## When to use

Use this pack for a URL, web application or web service asset. Each recipe runs
one bounded tool pass and hands the result to the planner. No authorization gates
are required because the operator's target list is the traffic boundary.

| Recipe | Scope | Tool |
| --- | --- | --- |
| `ffuf-content-discovery` | 48-entry built-in wordlist, chatty code filter | `ffuf` |
| `nikto-web-posture` | interesting files, misconfiguration, disclosure | `nikto` |
| `http-wellknown-harvest` | robots, sitemap, security.txt, OpenID config | `curl` |
| `login-surface-discover` | login page path + form field names for the discovery-fed `default-cred-spray` | `curl` |
| `tls-san-expansion` | certificate SAN names and SHA-256 fingerprint | `openssl` |

## Safety

- No blocking. All traffic is allowed and authorized scope.
- The ffuf run is capped by `-rate 50` and `-maxtime 40`, which bounds it at
  2000 requests; the built-in wordlist is small on purpose.
- Well-known fetches are single GETs with no redirect following, limited to
  4 KiB of body per document.
- Findings are indicators only and are handed to the planner.
