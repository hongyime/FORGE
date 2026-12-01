---
name: service-enum-recipes
description: "Use for host and service enumeration with nmap: bounded service/version discovery, SMB share and account listing, anonymous LDAP rootDSE reads, and SSH auth-method and algorithm posture."
---

# Service Enumeration Recipes

## When to use

Use this pack when the task has an IP, host or service asset. The recipes are
deterministic, bounded and end with a planner handoff. All recipes run without
authorization gates because the operator's target list is the traffic boundary.

| Recipe | Scope | Tool |
| --- | --- | --- |
| `nmap-service-enum` | top 1000 TCP ports, light version detection, `-T2`, rate-capped and jittered | `nmap` |
| `nmap-udp-scan` | top 20 UDP ports, `-T2`, rate-capped and jittered (noise 4) | `nmap` |
| `smb-share-enum` | SMB shares, account names, signing | `nmap` NSE |
| `ldap-rootdse-anonymous` | LDAP rootDSE on 389 and 636 | `nmap` NSE |
| `ssh-auth-methods` | SSH auth methods and algorithms on 22 | `nmap` NSE |

## Safety

- No blocking. All traffic is allowed and authorized scope.
- Commands are non-interactive, time bounded and use no supplied credentials.
  SMB and LDAP therefore see only guest or null-session data.
- Scan steps run sequentially through the behavior profile: `-T2`, a bounded
  `--max-rate`, `--scan-delay`, bounded retries and randomized host ordering, so
  a sweep never turns into a parallel burst and outside work-hours it throttles
  instead of blocking.
- Output is reduced to service, share, account and algorithm names. No
  credential material is collected, printed or stored.
- Nothing here exploits, authenticates, writes to the target or changes target
  state.
