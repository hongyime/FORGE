---
name: service-enum-recipes
description: "Use for authorized host and service enumeration with nmap: bounded service/version discovery, SMB share and account listing, anonymous LDAP rootDSE reads, and SSH auth-method and algorithm posture."
---

# Service Enumeration Recipes

## When to use

Use this pack after an explicit target authorization exists and the task has an
IP, host or service asset. The recipes are deterministic, bounded and end with a
planner handoff.

| Recipe | Scope | Tool |
| --- | --- | --- |
| `nmap-service-enum` | fixed common TCP port list, light version detection | `nmap` |
| `smb-share-enum` | SMB shares, account names, signing | `nmap` NSE |
| `ldap-rootdse-anonymous` | LDAP rootDSE on 389 and 636 | `nmap` NSE |
| `ssh-auth-methods` | SSH auth methods and algorithms on 22 | `nmap` NSE |

## Safety

- Every step requires `target-authorization-confirmed` in the task state.
- Commands are non-interactive, time bounded and use no supplied credentials.
  SMB and LDAP therefore see only guest or null-session data.
- Output is reduced to service, share, account and algorithm names. No
  credential material is collected, printed or stored.
- Nothing here exploits, authenticates, writes to the target or changes target
  state. The guard approval gate still applies to every command.
