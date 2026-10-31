---
name: service-enum-recipes
description: "Use for authorized host and service enumeration with nmap: bounded service/version discovery, SMB share and account listing, anonymous LDAP rootDSE reads, and SSH auth-method and algorithm posture."
---

# Service Enumeration Recipes

## When to use

Use this pack when the task has an IP, host or service asset. The recipes are
deterministic, bounded and end with a planner handoff. The TCP and UDP sweeps are
RECON-only and run without an extra authorization record because the operator's
target list is the traffic boundary; the service-specific recipes still require
`target-authorization-confirmed`.

| Recipe | Scope | Tool |
| --- | --- | --- |
| `nmap-service-enum` | top 1000 TCP ports, light version detection, `-T2`, rate-capped and jittered | `nmap` |
| `nmap-udp-scan` | top 20 UDP ports, `-T2`, rate-capped and jittered (noise 4) | `nmap` |
| `smb-share-enum` | SMB shares, account names, signing | `nmap` NSE |
| `ldap-rootdse-anonymous` | LDAP rootDSE on 389 and 636 | `nmap` NSE |
| `ssh-auth-methods` | SSH auth methods and algorithms on 22 | `nmap` NSE |

## Safety

- The TCP and UDP sweeps are RECON-only and have no authorization prerequisite;
  `smb-share-enum`, `ldap-rootdse-anonymous` and `ssh-auth-methods` still require
  `target-authorization-confirmed` in the task state.
- Commands are non-interactive, time bounded and use no supplied credentials.
  SMB and LDAP therefore see only guest or null-session data.
- Scan steps run sequentially through the behavior profile: `-T2`, a bounded
  `--max-rate`, `--scan-delay`, bounded retries and randomized host ordering, so
  a sweep never turns into a parallel burst and outside work-hours it throttles
  instead of blocking.
- Output is reduced to service, share, account and algorithm names. No
  credential material is collected, printed or stored.
- Nothing here exploits, authenticates, writes to the target or changes target
  state. The guard approval gate still applies to every command.
