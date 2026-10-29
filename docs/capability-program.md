# Capability program: configuration, tools, metadata, and containment

This page documents the runtime surfaces added by the capability-program work:
human-emulation and OPSEC configuration, the cloud and Active Directory image
toolset, rule and recipe capability metadata, the per-task objective and
containment model, the new agent tools, and the shipped recipe packs. It is a
reference for operators and for anyone extending the deterministic layers.
Nothing on this page is aspirational; every key and tool name below exists in
the code.

## 1. Configuration reference

All keys live in `config.json` (the file named by `FORGE_CONFIG`, or
`config.json` beside the binary). `database`, `skill_dir`, and `language` have
environment-variable overrides (`FORGE_PG_DSN`, `FORGE_SKILL_DIR`, and
`FORGE_LANG`). The keys below have no environment variable; set them in the
file. Every key is also described with an inline comment in
`config.example.json`.

| Key | Default | Effect |
| --- | --- | --- |
| `behavior` | built-in thresholds | Human-emulation pacing profile. Always on; only thresholds are configurable. |
| `tripwire_suspect_threshold` | `2` | Suspect facts after which an asset is terminally excluded. |
| `allow_log_tampering` | `false` | Cloud log-tampering recipes emit no command until set to `true`. |
| `allow_destructive_data_ops` | `false` | Public data-exposure operations emit no command until set to `true`. |
| `diminishing_returns_rounds` | `0` (off) | Consecutive no-progress planner rounds that may stop a run. |

### 1.1 Human-emulation pacing (`behavior`)

`behavior` is a single object. Its fields are durations in milliseconds,
local-time hours, and a concurrency bound. An omitted field keeps its built-in
default; there is no off switch.

| Field | Default | Meaning |
| --- | --- | --- |
| `dwell_min_ms` / `dwell_max_ms` | `400` / `1800` | Pause before acting on a page or response. |
| `think_min_ms` / `think_max_ms` | `900` / `3500` | Pause between reasoning and the next tool call. |
| `type_min_ms` / `type_max_ms` | `120` / `650` | Per-keystroke typing delay. |
| `inter_host_pause_min_ms` / `inter_host_pause_max_ms` | `3000` / `10000` | Pause when moving to a different host. |
| `work_hours_start` / `work_hours_end` | `9` / `18` | Local-time activity window, hours `0` to `23`. A start greater than the end crosses midnight. |
| `max_concurrency` | `2` | Simultaneous target operations. |

A `min` greater than its `max` is clamped so no negative delay is sampled.
Outside the work-hours window the profile throttles activity (an extra
inter-host pause) instead of blocking the task. The window is checked against
the process-local clock; there is no timezone setting.

### 1.2 Gates

`tripwire_suspect_threshold` is the escalation threshold for the always-on
tripwire. Unset, zero, or negative keeps `2`: the first suspect fact halts the
asset (`tripwire_suspect`) and the second excludes it (`excluded`). Set `1` to
exclude on the first suspect fact.

`allow_log_tampering` defaults to `false`. While off, every cloud tamper recipe
reports the gate and emits no provider command. When on, it disables only
reversible switches (AWS CloudTrail logging, GCP logging sinks, Azure
activity-log alerts) and records an `inverse_json` line per changed resource so
cleanup can restore it. Restoring is never gated.

`allow_destructive_data_ops` defaults to `false`. While off, the public
snapshot share, public bucket ACL, and RDS public endpoint helpers emit no
command and return a typed refusal. Set it to `true` only when the rules of
engagement authorize publishing data.

`diminishing_returns_rounds` is an optional stop condition. After N consecutive
planner rounds with no new fact, finding, or asset, the run may stop. Unset or
`0` disables it.

### 1.3 HTTP realism

There is no HTTP-realism configuration key. The scanner profile and canary
guard are always on and applied by the recipe layer. See README section "HTTP
realism and canary discipline" for the exact headers and guard behaviour.

## 2. Image toolset and the build-time gate

The runtime image is built on `kalilinux/kali-rolling` and ships a real
offensive toolset. Cloud, directory, and network additions include:

- Cloud CLIs: `aws` (v2), `gcloud`, `az`, `kubectl`.
- Cloud tooling: `cloudfox`, `cloud_enum`, `pacu`, `roadrecon`, `certipy`,
  `kube-hunter`, `interactsh-client`.
- Directory and Windows: `smbclient`, `ldap-utils`, `enum4linux-ng`,
  `netexec`, the impacket scripts (`impacket-secretsdump` and friends),
  `xfreerdp`, `bloodhound-ce`, `dploot`, `dsinternals`.
- Network and protocol: `redis-cli`, `mongosh`, `snmp`/`snmpwalk`,
  `nfs-common`/`showmount`, `socat`, `swaks`, `onesixtyone`, `ssh-audit`,
  `chisel`, `jwt_tool`.
- Existing base tools remain: `nmap`, `sqlmap`, `hydra`, `john`, `gobuster`,
  `nikto`, `wpscan`, `nuclei`, `ffuf`, plus `ripgrep` and `curl`.

Python tools live in `/opt/pentest-venv` so Kali's PEP 668 system Python stays
untouched. Metasploit stays optional behind `WITH_METASPLOIT=1`.

The Dockerfile enforces a build-time gate: a `RUN` loop checks `command -v`
for every binary the shipped recipes invoke and fails the build if any is
missing. A release that cannot run its own recipes is never produced.

## 3. Capability metadata

Rules (`agent/rules/*.yaml`) and recipes (`skills/*/recipes/*.yaml`) share one
metadata block, defined in `agent/capability`:

| Field | Values | Default | Meaning |
| --- | --- | --- | --- |
| `noise` | `0` (silent) to `5` (loud) | `3` | How noticeable the action is. |
| `entry` | `none`, `ssrf`, `code-exec`, `low-priv-creds`, `admin` | `none` | Access the capability needs. |
| `produces` | `creds`, `foothold`, `data`, `persistence` | empty | What the capability yields. |
| `reversible` | boolean | `true` | Whether the action can be undone. |
| `preconditions` | free-form strings | empty | Facts that must hold first. |

An unannotated capability is never treated as passive: the default noise is
`3`. Validation rejects an out-of-range noise or an unknown `entry` or
`produces` value.

Noise orders the frontier. `OrderIntents` sorts passive work first (noise
ascending), then priority descending, then id ascending. Intents that list
`depends_on` ids are placed after those intents. LLM-produced intents carry no
rule or recipe metadata, so they default to noise `3` and can never outrank a
deterministic passive step at noise `0` to `2`.

## 4. Objectives, containment, and tripwires

### 4.1 Per-task objective

Each task stores a machine-checkable objective. The API is:

- `GET /api/tasks/{id}/objective` returns `{"objective": {...}, "evaluation": {"met": bool, "reason": string}}`.
- `PUT /api/tasks/{id}/objective` accepts `{"kind", "min_severity", "per_asset"}` and returns the same shape.

The only implemented kind is `confirmed_severity_per_asset`. The default
predicate is one confirmed high-or-critical finding per asset:

```json
{"kind": "confirmed_severity_per_asset", "min_severity": "high", "per_asset": 1}
```

Evaluation runs in Go with no LLM call. Findings in the states
`false_positive`, `ignored`, and `duplicate` do not count. Only assets in
`tripwire_state = 'normal'` are evaluated; halted assets do not block the
objective, and a task with no assets is not met.

The frontier gate on stopping is separate: the engine stops only when the
objective is met **and** no intent remains open. A met objective mid-engagement
does not truncate queued work. The check fails open, so an unreadable objective
or intent count never stops a running task.

### 4.2 Containment

A credential fact is the only graph representation of a harvested secret, and it
requires an on-list `origin_target`. Recording one with a missing or off-list
origin returns `ErrCredFactOrigin` instead of writing the fact. Raw secret
values are never written to the graph, activity log, reports, or stdout; only a
short masked hint is stored.

### 4.3 Tripwire asset states

Asset tripwire state moves forward only: `normal` -> `tripwire_suspect` ->
`excluded`. It never regresses. The first suspect fact halts the asset, writes
one observation finding, and makes `AssetAllowsAutonomousAction` return false.
A second suspect fact (or the first when the threshold is `1`) excludes the
asset terminally. Honeypot, honeytoken, sandbox, and OPSEC signals all feed the
same persistence path.

## 5. Tools

These tools are registered by the server and bound per agent through the tools
table. All task-graph writers require a task context.

| Tool | Purpose |
| --- | --- |
| `ptr_correlate` | Bounded reverse and forward DNS, with an idempotent asset-graph upsert. Read-only against the target. |
| `banner_cve` | Parse a service banner, look up CVE and exploit knowledge in the local corpus, and return bounded nuclei CVE template ids. Deterministic, no network. |
| `ssh_brute` | Credentialed SSH spray with hydra (lockout-safe caps), optional john rule-based cracking, and optional rcrack. Returns masked hints only. |
| `egress_probe` | Probe outbound TCP reachability from a foothold and record `egress open` or `egress filtered` plus the selected tunnel mode. |
| `aws_enum` | Read-only AWS resource enumeration through the external `aws-enumerator` adapter. |
| `gcp_enum` | Read-only GCP enumeration through the external `gcp-enumerator` adapter. |
| `azure_enum` | Read-only Azure enumeration through the external `azure-enumerator` adapter. |
| `aws_capabilities` | CloudFox and CloudPEASS permission mapping for AWS, recorded as facts. Refuses canary access-key ids locally before any STS call. |
| `gcp_capabilities` | CloudFox and CloudPEASS permission mapping for GCP, recorded as facts. |
| `azure_capabilities` | CloudFox, CloudPEASS, and ROADtools mapping of ARM/Graph permissions and Entra objects, recorded as facts. |
| `k8s_review` | kube-hunter passive scan plus `kubectl auth can-i --list`, recorded as facts. Read-only. |

The Kubernetes capability tool is named `k8s_review`. There is no
`k8s_capabilities` tool in this branch.

Every capability tool above accepts an optional `origin_target` (an on-list
asset). When set, any credential observed in the output is recorded as a masked
credential fact; when unset, credential recording is skipped.

## 6. Recipe packs

Recipe packs live beside skills under `skills/`. Each pack is deterministic and
LLM-free until an explicit planner handoff.

| Pack | Purpose |
| --- | --- |
| `recon-recipes` | Passive cloud discovery from public metadata, cloud storage DNS conventions, bucket exposure probes, and GitHub leak search. |
| `service-attack-recipes` | Bounded attack recipes for exposed database and infrastructure services (MSSQL, MySQL, PostgreSQL, Oracle, Redis, MongoDB, Elasticsearch) plus SSH, RDP, SMB, LDAP, FTP, SMTP, VNC, Telnet, SNMP, NFS, Docker and Kubernetes APIs. |
| `web-attack-recipes` | Surface sweeping, login-portal detection and auth, and recorded-parameter SQL-injection checks. |
| `cloud-recipes-aws` | AWS credential harvesting, privilege-escalation chains, data-plane access, persistence, and gated CloudTrail tampering. |
| `cloud-recipes-gcp` | GCP metadata credential harvesting, token minting, IAM enumeration, GCS access, persistence, and gated audit-log evasion. |
| `cloud-recipes-azure` | Azure managed-identity harvesting, app registrations, RBAC escalation, storage and Key Vault access, persistence, and gated diagnostic tampering. |
| `cloud-recipes-k8s` | Kubernetes RBAC review, secret and service-account token access, pod-escape posture, kubelet and etcd paths, persistence, and metadata credential access. |
| `lateral-recipes-ad` | Active Directory lateral movement: pass-the-hash, pass-the-ticket, Kerberoasting, AS-REP roasting, SMB relay readiness, AD CS abuse, and WinRM/WMI/DCOM proofs. |
| `persistence-recipes` | SSH keys, scheduled tasks, services, systemd, cron, authorized_keys, WMI subscriptions, web shells, and pivot listeners, each with an `inverse_json` record. |
| `privesc-recipes` | OS-aware privilege escalation for Windows and Linux, from enumeration through technique selection. |
| `credential-recipes` | Local credential access after a foothold, returning masked facts and never raw secrets. |
| `cleanup-recipes` | Reverse-order undo of recorded inverse actions, silent exit, residual audit, and gated log wiping. |
| `exfil-recipes` | Bounded data discovery and sealed collection over an allowed channel, landing only in the evidence store. |

## 7. OPSEC defaults

Default-on, with no enable flag:

- Human-emulation pacing (`behavior`).
- HTTP scanner realism and the canary guard.
- Honeypot and honeytoken heuristics.
- Tripwire containment and asset halting.

Default-off, opt-in only:

- `allow_log_tampering`.
- `allow_destructive_data_ops`.

## 8. Boundary note

Per operator policy, the target list is an auditable record, not an enforcement
boundary. Traffic to a target absent from the list is not blocked and does not
require operator or guard approval. FORGE adds discovered targets to the list
autonomously. Containment is enforced where it can be made deterministic: at
credential facts (an on-list `origin_target` is required) and at the asset gates
that halt or exclude an asset. See `docs/cairn-autonomy.md` for the operator
decision.
