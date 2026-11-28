---
name: service-attack-recipes
description: "Phase 3 network-service pack: deterministic, bounded attack recipes for exposed database and infrastructure services (MSSQL, MySQL, PostgreSQL, Oracle, Redis, MongoDB, Elasticsearch) plus SSH, RDP, SMB, LDAP, FTP, SMTP, VNC, Telnet, SNMP, NFS, Docker API, Kubernetes API and kubelet. Every recipe is task-bound, starts with a binary-presence guard, keeps read-only discovery separate from credentialed or state-changing actions, and ends in a planner handoff when a write or an LLM decision is required. No approval gate applies: the JWT-scoped API and the target list are the only boundary."
---

# Service Attack Recipes

## When to use

Use this pack after a scan has recorded an exposed service port on an authorized
asset. `agent/rules/service-dispatch.yaml` turns the port into a recipe id
(`llm_calls=0`): unauthenticated and read-only services dispatch the recipe as a
read-only skill action, while credentialed or mutating services mint one
objective that names the recipe so the planner still owns the action.

Every recipe is deterministic until its final `needs_llm: true` step. The
runner never calls an LLM; a handoff step stops the run and returns control to
the planner. All network steps use `transport: proxy` (the worker reaches the
target over the network); no recipe claims `transport: target` because none of
these services is reached through a foothold shell.

## Dispatch matrix

| Port | Service | Recipe | Dispatch |
| --- | --- | --- | --- |
| 1433 | MSSQL | `mssql-xp-cmdshell` | goal (credentialed) |
| 3306 | MySQL | `mysql-weak-creds` | goal (credentialed) |
| 5432 | PostgreSQL | `postgres-trust-copy` | goal (credentialed) |
| 1521 | Oracle TNS | `oracle-default-accounts` | goal (credentialed) |
| 6379 | Redis | `redis-unauth-config` | goal (state write deferred) |
| 27017 | MongoDB | `mongodb-unauth-dump` | skill (read-only) |
| 9200 | Elasticsearch | `elasticsearch-open-api` | skill (read-only) |

## Recipe steps and bounds

Every recipe follows the same shape:

1. **Guard** -- `bash` step that loops over every service binary it depends on
   and prints `guard=<id> tools=...`, or `skip=<id> missing=<tools>` followed by
   `exit 0`. Every later step repeats a
   `command -v <tool> ... || { echo "skip=<id> missing=<tool>"; exit 0; }` guard,
   so a missing binary skips that step cleanly instead of failing the run.
2. **Discovery** -- one read-only probe: `nmap -Pn -sV --version-light` with
   `timeout 120` for the network services, or a `curl --max-time` read for
   Elasticsearch.
3. **Bounded attempt** -- empty-password, trust-auth, anonymous or weak-credential
   probe with an explicit command timeout and a low thread count. A hydra spray
   reads a short generated candidate list, writes hydra's own output to a `0600`
   temp file, prints only `<service>_cred_hits=<n>`, and removes both files.
4. **Planner handoff** -- `needs_llm: true` step that names the one write or
   decision still to take, the bound on it, and the inverse to record before it.

No recipe exceeds 300 seconds per step. No recipe prints a raw credential: the
spray's temp file is mode `0600` and only a hit count leaves the step. Secret
material never enters stdout, the activity log, the planner context or a report;
a confirmed credential is recorded as a masked hint through `report_finding`.

## Credentialed and state-changing services

- `mssql-xp-cmdshell` -- nmap instance metadata plus one empty-password
  `sa` `SELECT @@version` through `mssqlclient.py -no-pass`; enabling and running
  `xp_cmdshell` is a planner decision whose inverse
  (`sp_configure xp_cmdshell 0` plus `RECONFIGURE`) must be recorded first.
- `mysql-weak-creds` -- empty-password root probe and a two-thread `hydra` spray
  with a redacted result, then the planner decides on at most one bounded write
  (`INTO OUTFILE` file delete or UDF uninstall recorded as the inverse).
- `postgres-trust-copy` -- `psql --no-password` trust-auth probe; the planner runs
  one `COPY ... PROGRAM` proof, which executes a process and leaves no file.
- `oracle-default-accounts` -- nmap TNS version and `odat sidguesser` SID
  enumeration (odat is absent from the image today, so this step skips); the
  planner runs one bounded `odat passwordguesser` against a discovered SID. No
  UDF, no user creation, no password change.
- `redis-unauth-config` -- PING, `INFO server` and `CONFIG GET dir` confirm
  unauthenticated access; any `CONFIG SET` write is a planner step that records
  the original values as its inverse.
- `mongodb-unauth-dump` -- lists database names only (no documents); a bounded
  evidence-store dump is a planner step.
- `elasticsearch-open-api` -- cluster banner, a bounded `_cat/indices` summary,
  and a bounded nuclei run over the self-authored forge template pack; `_search`
  reads are planner steps with a size cap.

## Tool availability

The image guarantees `bash`, `nmap`, `curl`, `nuclei`, `hydra`, `redis-cli`,
`mongosh`, `impacket-secretsdump` and a server-side impacket install (so
`mssqlclient.py` exists on `PATH`).

The image does **not** currently install `mysql`/`mariadb` clients, `psql` or
`odat`. `mysql-weak-creds`, `postgres-trust-copy` and `oracle-default-accounts`
therefore report the missing binary and skip that step cleanly instead of
failing; the discovery and spray steps that use installed tools still run. Add
the client packages to the image (not to the recipe) to enable those probes.

## Full recipe id list

Shipped in this pack (database and infrastructure work, ticket 10):

- `mssql-xp-cmdshell`
- `mysql-weak-creds`
- `postgres-trust-copy`
- `oracle-default-accounts`
- `redis-unauth-config`
- `mongodb-unauth-dump`
- `elasticsearch-open-api`

SSH (ticket 9):

- `ssh-brute`

Version-based follow-up already shipped in this pack:

- `banner-exploit-try`

Windows and miscellaneous service rows (tickets 11-12):

- `rdp-spray`
- `smb-null-ms17-010`
- `ldap-anonymous-bind`
- `ftp-anonymous-spray`
- `smtp-relay-enum`
- `vnc-weak-auth`
- `telnet-default-creds`
- `snmp-default-communities`
- `nfs-showmount`
- `docker-api-privileged`
- `k8s-anon-auth`
- `kubelet-anon-exec`

## Safety notes

- `prior_state: [target-authorization-confirmed]` is mandatory on every recipe;
  the dispatch rules match the port only after the operator's authorization is
  recorded.
- The target list is the only traffic boundary. A recipe never resolves or
  follows a URL or token discovered on a target.
- Discovery is read-only. A credentialed or state-changing action is either a
  low-thread bounded attempt or an explicit planner handoff, never a silent
  background change.
- Destructive or persistent steps must emit `inverse_json=` before they run so
  the cleanup pass can undo them. Recipes marked `reversible: false` mean the
  timed attempt itself cannot be undone (a spray is logged); the planner still
  records the inverse of any state it writes.
- A `tripwire_suspect` fact halts the asset and excludes it from further
  autonomous actions.
