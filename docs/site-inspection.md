# Site Inspection and Sensitive-Data Protection

Status: first task-bound slice shipped under the 2026-10-29 operator
authorization (GAP-33). Website inspection, sensitive-data exposure detection,
and guided scanning are in-scope capabilities with their own work package.

## Scope

This package ships two surfaces:

| Surface | Kind | Location | Reach |
| --- | --- | --- | --- |
| `sensitive-data-protection` | deterministic recipe | `skills/site-inspection-recipes/recipes/sensitive-data-protection.yaml` | task match only |
| `guided-site-scan` | deterministic guided flow | `skills/site-inspection-recipes/recipes/guided-site-scan.yaml` | task match only |
| `site_inspect` | host tool | `server/siteinspect.go` | worker binding only |

Neither surface is globally reachable. The recipes run only when a task's
rule/skill match selects them, through the task's tool invoker and activity log.
The tool is seeded into the tools table with a worker-only default binding and
is injected through the existing host-tool assembly; an agent without that
binding cannot see or call it.

The first slice is deliberately narrow: one sensitive-data check and one guided
flow over that check. The declared check list below is a hard ceiling. The tool
appends only those paths; there is no crawling, link following, form
submission, or authenticated session.

## Authorization model: zero approval

Operator decision 2026-10-29: no guard/intercept approval gate applies to
outbound site inspection. The JWT-authenticated task run is the only admission
gate, and the existing autonomous configuration auto-approves. This does not
make either surface global:

- the recipes declare `prior_state: [target-authorization-confirmed]`;
- the tool is bound to the worker, not to planner/auto/mainagent;
- every recipe step writes an activity row and the run writes a decision row;
- every tool call is recorded by the normal worker tool loop with its bounded
  result.

A deployment that adds intercept rules later still applies them; the shipped
configuration requires no approval prompt.

## Declared check list

The single check id is `sensitive-data`. It probes exactly this ordered path
list, appended to the target base URL:

```
.env
.env.bak
.git/config
.git/HEAD
.svn/entries
.htaccess
.htpasswd
wp-config.php
wp-config.php.bak
config.php
config.php.bak
settings.py
id_rsa
.aws/credentials
phpinfo.php
backup.sql
www.zip
index.php.bak
```

The list is adapted from the sensitive-file corpus in
`references/jiaoxunzhixing-main`. Adding a path is a code change with review,
not a model-supplied input.

## Detection rules

A probe is a finding only when all of the following hold:

1. the response status is exactly `200`;
2. the bounded body is non-empty;
3. if no declared content signal matches, the body is not an HTML application
   fallback (see below).

Declared signals raise the finding to high confidence. They include
private-key headers, `AWS_ACCESS_KEY_ID`, `DB_PASSWORD`, `DB_NAME`,
`[core]`, `<?php`, `phpinfo`, `PHP Version`, `CREATE TABLE`, `INSERT INTO`,
and common credential words. A body beginning with the ZIP local-file header
`PK\x03\x04` is also a signal.

A single-page app frequently answers every path with the same HTML shell at
HTTP 200. When no declared signal matched and the body begins like an HTML
document (`<!DOCTYPE html` or `<html` in the first 2 KiB), the probe is
discarded. This keeps the check from reporting a fallback page as an exposed
`.env` or backup file. A signal-bearing HTML response, such as `phpinfo.php`,
is still reported.

Rejected responses: non-200 status (including 3xx), empty bodies, redirects,
and HTML fallbacks without a signal. A 301/302 is never followed: an exposed
file must answer on the declared path, not somewhere the target redirects to.

## Guided scan flow

`guided-site-scan` runs two deterministic steps:

1. `site_inspect` with `check=guided`: one root GET plus the ordered plan. The
   result carries a reachability baseline (`status`, `bytes`, `content_type`,
   `reachable`) and the declared check order.
2. `site_inspect` with `check=sensitive-data`: executes the same declared
   sweep.

The guide is an ordering and baseline mechanism, not a second check set. It
does not add paths, follow links, or change the declared list. Both steps are
LLM-free; the recipe runner reports `llm_calls=0`.

## Tool contract

Input:

| Field | Rule |
| --- | --- |
| `url` | Required. Absolute `http` or `https` URL with a host. Max 2048 bytes. Credentials in the userinfo are rejected. Query and fragment are stripped. |
| `check` | Optional. One of `sensitive-data` or `guided`. Defaults to `sensitive-data`. Unknown values are rejected with the allowed list. |

Bounds:

- one GET per declared path (plus one root GET in `guided`);
- 5-second per-request timeout, 60-second per-check cap;
- 64 KiB body cap; truncated bodies are flagged and never expanded;
- no redirects, no retries, no shell, no external process.

The result contains `check`, `url`, `requests`, `declared`, `findings`,
`provenance`, `approval: "none"`, and `record_with`. Each finding carries:

```
check, path, url, status, content_type, bytes, sha256,
signal, severity, confidence, evidence, provenance
```

`sha256` is the digest of the bounded body, so the worker can cite a stable
identifier without storing the file. The body itself is never returned,
persisted, or written to the activity log.

## Results, findings, and provenance

The tool does not write the exploration graph itself: it has no task or intent
context, and it must never report a finding the worker has not reviewed. It
returns ready-to-record finding objects instead.

- Call `report_finding` for each confirmed exposed artifact, using `severity`,
  a summary naming the path, and `evidence` containing the requested URL, HTTP
  status, byte count, content type, and SHA-256.
- Pass `provenance=site-inspect:sensitive-data-protection` through so the
  finding remains attributable to the declared check.
- Call `record_fact` for negative coverage (for example, a completed sweep with
  no exposure) with the same provenance and a confidence of `observed`.
- Do not invent paths or report a path outside the declared list.

## Activity records

- Recipe: one activity row per step (`worker=recipe`, kind `tool`, bounded
  output) plus a decision row with `recipe_id`, status, step count, and
  `llm_calls=0`.
- Tool: the worker tool loop records the call and its bounded result. No
  finding is created without an explicit `report_finding` call.

## Safety limits

- No proof-of-concept exploitation is performed; the check is read-only GETs.
- No contents are stored or echoed: only metadata, a matched signal name, and a
  digest leave the request.
- No global tools: the tool stays worker-bound and the recipes stay
  task-matched.
- The target URL is untrusted input and is validated before any request; only
  paths from the declared list are appended.
- No UI is copied from the reference.
- No LICENSE/NOTICE text is retained. `references/` stays read-only on disk and
  is never a runtime or build dependency; only behaviour is adapted, per the
  operator decision.

## Extending the slice

- A new check needs a new declared id, a documented path list, and the same
  bounded GET discipline; it must not turn the tool into a crawler.
- A new path must be added to `sensitiveDataPaths` and to this document, and
  the fixture tests should cover its positive and fallback-negative case.
- Keep both recipes in the pack discovery test so discovery, schema validation,
  and the no-approval execution path stay covered.
