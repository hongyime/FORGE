---
name: auth-browser-recipes
description: "Authentication-protocol and browser-check recipes: HTTP posture matrix, JWT alg confusion, OAuth/SAML surface checks and browser-driven DOM/postMessage/CORS checks."
---

# Auth and browser recipes

Deterministic recipes in this pack:

| Recipe | Check |
| --- | --- |
| `http-posture` | cookie flags, CORS reflection with credentials, clickjacking headers, HSTS via the `http_posture` tool |
| `jwt-alg-confusion` | jwt_tool alg-confusion / alg:none checks |
| `oauth-saml-surface` | nuclei OAuth redirect_uri/state/PKCE and SAML unsigned-assertion templates |
| `browser-auth-checks` | playwright-cli DOM XSS / postMessage / credentialed-CORS checks |

All checks are `needs_llm: false`; a planner handoff follows only for the final
verdict. Missing binaries/browser produce a skip marker, never a failure.
Cookies, tokens and session values are masked before they enter activity,
evidence or facts.
