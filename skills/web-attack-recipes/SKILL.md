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
| `domain-surface-sweep` | vhost candidates -> portal-path status -> login-form fingerprint | ffuf `-rate 50 -maxtime 40`, curl `-m 15`, named paths only | N2 |
| `sqli-check` | sqlmap over the parameters already recorded on the URL | first 2 parameters, level 1, risk 1, one thread, `--timeout 10`, no crawl/forms | N3 |
| `default-cred-spray` | hydra http-post-form against a confirmed login portal | 8 fixed default pairs, `-t 1 -W 3 -c 3 -f`, lockout preflight, 240s cap | N4 |
| `ssrf-oast-check` | SSRF with an interactsh correlation callback, including cloud metadata targets | 6 fixed parameters, one interaction, `-timeout 30`, curl `-m 15` | N3 |
| `ssti-xxe-deser-jwt-cors` | nuclei tags, XXE correlation callback, fixed deserialization marker, argv-shaped `jwt_tool`, CORS headers | nuclei `-rl 20 -c 5 -timeout 10` in 150s, five requests, `jwt_tool -M at` in 60s | N4 |
| `api-idor-bola` | OpenAPI/Swagger discovery, then capped IDOR/BOLA parameter probes | five spec paths, one spec, five parameters x two identifiers, curl `-m 15` | N3 |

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
| `web-vuln-followup` | confirmed web finding -> targeted exploit recipe, `llm_calls=0` |

The three shipped recipes above plus these four ids are the pack's stable
public surface. Adding an advanced recipe must keep the guard, timeout,
handoff and metadata rules below.

### `ssrf-oast-check`

The recipe starts one `interactsh-client` session with `-json`, `-n 1` and a
30-second cap, reads the generated correlation domain from the client log, and
injects it into a fixed six-parameter list (`url`, `uri`, `dest`, `redirect`,
`next`, `image`). Two cloud-metadata targets (`169.254.169.254` and the GCP
metadata host) are sent through the same `url` parameter. Every request is
capped at 15 seconds. `oast_callback=confirmed` is printed only when the
interaction log holds a matching record; a missing callback prints
`oast_callback=none` and is a negative fact, never a finding.

### `ssti-xxe-deser-jwt-cors`

One bounded nuclei run covers the `ssti`, `xxe`, `deserialization`, `jwt` and
`cors` tags at `-rl 20 -c 5 -timeout 10` inside a 150-second cap and disables
nuclei's own interactsh client. A second interactsh session supplies the XXE
entity host so a blind callback is observable; the recipe sends one SSTI probe
(`q`, `name`, `template` with `{{7*7}}`), one XXE entity probe and one fixed
deserialization marker. `jwt_tool` runs from the `FORGE_JWT` environment token
as a direct argv invocation (`-M at -t <url> -rh "Authorization: Bearer ..."`)
with no shell interpolation of the token. Two CORS checks inspect
`Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`. Missing
`FORGE_JWT` prints `jwt_skipped=no-token`; missing binaries print a clean skip.

### `api-idor-bola`

Discovery fetches one of five named spec paths (`/openapi.json`,
`/swagger.json`, `/api-docs`, `/v3/api-docs`, `/swagger/v1/swagger.json`) and
stops at the first 200 with a body. When `jq` is present the recipe reads at
most 25 paths and uses the first path as the probe base; otherwise the recorded
URL is the base. IDOR/BOLA probing then covers exactly five parameters (`id`,
`user_id`, `account_id`, `tenant_id`, `object_id`) with two identifiers each
and prints the status/length pair plus `verdict=length-diff` when a 200/200 pair
differs in length. The delta is a candidate for the planner, not a finding.

## Dispatch

`agent/rules/login-portal-found.yaml` matches an exploit goal on a service asset
that already has a URL and mints one goal naming `default-cred-spray`. The rule
executes nothing itself; the planner supplies the confirmed portal path and form
field names. `domain-surface-sweep` and `sqli-check` are selected by their recipe
`match` state when the planner or a rule dispatches the pack. `sqli-check`
requires a recorded query string and a confirmed finding is recorded only when
sqlmap reports a recorded parameter injectable.

`agent/rules/web-vuln-followup.yaml` matches an exploit goal on an `app` asset
whose task already holds a confirmed finding. It mints one objective that names
`ssrf-oast-check`, `ssti-xxe-deser-jwt-cors` and `api-idor-bola`; the decision
round spends no LLM call, and the rule executes no recipe itself.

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
