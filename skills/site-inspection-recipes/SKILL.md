---
name: site-inspection-recipes
description: "Task-bound website inspection: one deterministic sensitive-data-protection sweep for exposed backup/config/credential paths, plus a guided scan that establishes a root baseline and then runs the declared sweep. Both call the worker-bound site_inspect tool, which issues bounded HTTP GETs only, with no shell and no approval gate."
---

# Site Inspection and Sensitive-Data Protection

## When to use

Use this pack on an authorized website when the worker needs to check whether
common backup, configuration, or credential artifacts are publicly readable, or
when it needs a small deterministic plan before deeper manual review. Both
recipes are task-bound: they run only when the task's rule match selects the
skill, and they record every step as activity.

## Prerequisites and authorization

- `match.prior_state` requires `target-authorization-confirmed`.
- Operator decision 2026-10-29: no guard/intercept approval gate applies. The
  JWT-authenticated task run is the only admission control, and every step is
  recorded as an activity row. Deployments that add intercept rules later still
  apply them.
- `site_inspect` is bound to the worker only. It is not a global tool and is
  never exposed to planner, auto, or mainagent.

## Capability 1: sensitive-data-protection recipe

`recipes/sensitive-data-protection.yaml` calls `site_inspect` with
`check=sensitive-data`. The tool appends only the declared path list to the
target base URL and performs one bounded GET per path.

Declared paths, in order:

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

A path is reported only when it answers HTTP 200 with a non-empty body. A
single-page-app HTML fallback with no declared content signal is ignored, so a
site that returns the same page for every path does not produce false findings.
A declared content signal (private-key header, `AWS_ACCESS_KEY_ID`,
`DB_PASSWORD`, `[core]`, `<?php`, `phpinfo`, `CREATE TABLE`, and similar) raises
the finding to high confidence. A ZIP body prefix (`PK\x03\x04`) is also treated
as a signal.

## Capability 2: guided site scan

`recipes/guided-site-scan.yaml` is the guided flow: it first calls
`site_inspect` with `check=guided` (one root fetch plus the ordered plan and
reachability baseline), then calls `check=sensitive-data` to execute the plan.
The guide never invents paths, follows links, or changes the declared list; it
only orders the same checks so the worker sees a baseline before the sweep.

## Bounds

- One HTTP GET per declared path, plus one root GET in the guided flow.
- No redirects: a 3xx response is not evidence and is never followed.
- 5 seconds per request, 60 seconds per check, 64 KiB body cap.
- The tool returns metadata only: requested URL, status, content type, byte
  count, truncated flag, matched signal name, and SHA-256 of the bounded body.
  File contents are never returned or stored.
- Unknown checks and non-HTTP(S) or credential-bearing URLs are rejected.

## Results and provenance

Each finding carries `check`, `path`, `url`, `status`, `content_type`, `bytes`,
`sha256`, `signal`, `severity`, `confidence`, `evidence`, and
`provenance=site-inspect:sensitive-data-protection`. The worker records it with
`report_finding` (or `record_fact` when the observation is a negative coverage
result) and passes the provenance through, so the finding stays attributable to
the declared check.

## Non-goals

- No crawling, link following, form submission, or authenticated session.
- No SQL injection, XSS, component, or page-tampering checks in this slice.
- No UI is copied from the reference.
- No LICENSE/NOTICE text is retained. `references/jiaoxunzhixing-main` is a
  read-only design reference; only behaviour is adapted, per the operator
  decision.
