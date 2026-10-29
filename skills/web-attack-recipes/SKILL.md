---
name: web-attack-recipes
description: "Phase 2 web pack: deterministic, bounded surface sweeping, login-portal detection and auth, and recorded-parameter SQL-injection checks. Every recipe starts with a binary-presence guard, keeps enumeration separate from credentialed or state-changing actions, respects the target list, and ends in a planner handoff. No approval gate applies: the JWT-scoped API and the target list are the only boundary."
---

# Web Attack Recipes

## When to use

Use this pack when an authorized asset already carries a URL or web service and
the next question is how the web surface is laid out, whether a login portal
exists, whether that portal accepts a default credential, or whether a recorded
parameter is injectable. The recipes are deterministic until their final
`needs_llm: true` step: the runner never calls an LLM, and the handoff returns
control to the planner.

The pack does not replace the existing web discovery rules. It consumes their
output and deliberately avoids repeating what they already cover:

| Existing source | What it owns | Sweep behaviour |
| --- | --- | --- |
| `crtsh-subdomain-discovery`, `dns-bruteforce`, `tls-san-expansion` | Subdomain and SAN expansion | never re-run; vhost candidates start from the pack wordlist |
| `ffuf-content-discovery` | broad 48-entry path wordlist | not repeated; the sweep checks only named portal paths |
| `web-url-fingerprint` | root header and technology fingerprint | not repeated; the sweep fingerprints forms for a login-portal verdict |
| `nuclei-exposure-scan` | read-only exposure templates | not repeated; named in the handoff for confirmed hosts only |

## Recipes

| Recipe | Purpose | Bounds | Noise |
| --- | --- | --- | --- |
| `domain-surface-sweep` | vhost candidates → portal-path status → login-form fingerprint | ffuf `-rate 50 -maxtime 40`, curl `-m 15`, named paths only | N2 |
| `sqli-check` | sqlmap over the parameters already recorded on the URL | first 2 parameters, level 1, risk 1, one thread, `--timeout 10`, no crawl/forms | N3 |
| `default-cred-spray` | hydra http-post-form against a confirmed login portal | 8 fixed default pairs, `-t 1 -W 3 -c 3 -f`, lockout preflight, 240s cap | N4 |

### `domain-surface-sweep`

The chain is ordered and bounded. Step 1 records tool availability. Step 2
fuzzes vhosts with the pack's small wordlist (`Host: FUZZ.<domain>`, 50
requests/second, 40-second maximum). Step 3 issues one bounded GET to each named
portal path and records only the status code. Step 4 repeats the same named
paths, reads a bounded prefix of each response, and reports
`portal_path=<path> status=<code> form=<yes|no> password=<yes|no>`; a path with
`password=yes` is the confirmed login portal. Step 5 hands the verdict to the
planner and names the existing discovery rules to run on confirmed in-scope
hosts only. A hostname discovered by vhost fuzzing is never requested in this
recipe: it is a candidate for the planner, not a URL to resolve.

### `sqli-check`

sqlmap receives the asset URL exactly as recorded, but the command first
isolates the query string and keeps only the first two parameters. If the URL
has no query string the recipe prints `sqlmap_skipped=no-recorded-parameters`
and stops, so a crawl or a forms scan never substitutes for recorded input. The
sqlmap invocation is non-interactive (`--batch --smart`), capped at
`--level 1 --risk 1 --threads 1 --timeout 10 --retries 0`, limited to the
boolean/error/union techniques, and wrapped in `timeout 240`. Output is filtered
to parameter/DBMS summary lines; the recipe requests no dump, OS shell or file
write.

### `default-cred-spray`

Hydra is reached only after the recipe fetches `{url}{login_path}` and confirms
a password field. A page that shows a lockout signal (`too many attempts`,
`account locked`, `temporarily blocked`) is skipped before any credential is
offered. The list is a fixed 8-entry default-credential table, not a wordlist
download. Attempts are serial (`-t 1`), spaced between connections (`-W 3`) and
between login attempts (`-c 3`), and stop at the first success (`-f`) inside a
240-second timeout. Hydra writes to a file; the recipe prints only
`credspray_hits=<n>` and the accepted usernames. Raw passwords never enter
stdout, the activity log, the planner context or a report.

## Advanced web recipes (reserved ids)

The advanced web pack adds these ids to the same pack contract. They are
reserved here so dispatch, documentation and tests can name them before the
implementation lands:

| Reserved id | Purpose |
| --- | --- |
| `ssrf-oast-check` | SSRF probing with an out-of-band callback, including cloud metadata targets |
| `ssti-xxe-deser-jwt-cors` | nuclei templates plus `jwt_tool` and OAST for SSTI, XXE, deserialization, JWT and CORS |
| `api-idor-bola` | OpenAPI/Swagger surface discovery and IDOR/BOLA parameter probing |
| `web-vuln-followup` | confirmed web finding → targeted exploit recipe, `llm_calls=0` |

The three shipped recipes above plus these four ids are the pack's stable
public surface. Adding an advanced recipe must keep the guard, timeout,
handoff and metadata rules below.

## Dispatch

`agent/rules/login-portal-found.yaml` matches an exploit goal on a service asset
that already has a URL and mints one goal naming `default-cred-spray`. The rule
executes nothing itself; the planner supplies the confirmed portal path and form
field names. `domain-surface-sweep` and `sqli-check` are selected by their recipe
`match` state when the planner or a rule dispatches the pack. `sqli-check`
requires a recorded query string and a confirmed finding is recorded only when
sqlmap reports a recorded parameter injectable.

## Safety

- Every step requires `target-authorization-confirmed` in the task state.
- Every binary is checked with `command -v` before use; a missing binary prints
  `*_skipped=binary-absent` and stops that recipe instead of failing open.
- Commands are argv-shaped shell text with bounded timeouts, no `eval`, and no
  secret printing. Hydra and sqlmap output is written to a file or filtered.
- URLs come from the task's asset, not from a response body. A hostname
  discovered by vhost fuzzing is not resolved by this pack; the handoff asks the
  planner to choose confirmed in-scope hosts.
- The guard still authorizes each command; this pack adds no approval gate.
