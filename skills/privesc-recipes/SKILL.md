---
name: privesc-recipes
description: "OS-aware privilege-escalation pack: deterministic Windows enumeration and technique recipes (winPEAS, PrivescCheck, privesc.ps1, PrivKit, token abuse, service misconfig, DLL hijack, UAC, kernel-CVE candidates) plus the Linux enumeration and technique set (linpeas/GTFOBins, SUID, sudo, capabilities, cron, PATH, kernel CVEs, container escape)."
---

# Privilege-Escalation Recipes

## When to use

Use this pack after a confirmed foothold on an authorized host, when the task
needs the local privilege-escalation surface mapped before any escalation
attempt. The pack is task-bound and deterministic: the engine selects it from
the host's recorded platform and executes the recipe through the task's own
tool invoker and target transport. A step marked `needs_llm: true` is a planner
handoff and is never executed as a shell command.

The dispatch rules are `privesc-dispatch-windows` and `privesc-dispatch-linux` in `agent/rules/privesc-dispatch.yaml`.
It matches the `os-windows` or `os-linux` token derived by the rule layer from
an explicit `os`/`os_family`/`platform` fact or asset field, a Windows-only
service/port signature, or a platform technology hint. Dispatch emits the
recipe id as the skill action's `purpose`, so the run has `llm_calls=0`.

## Windows recipes

| Recipe | Scope | Payload / tool |
| --- | --- | --- |
| `win-privesc-enumerate` | winPEAS, PrivescCheck TXT report, privesc.ps1 report, PrivKit BOF availability | uploaded artifacts under `C:/Windows/Temp/forge` |
| `win-token-abuse` | `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege` plus PrintSpoofer or GodPotato | uploaded `PrintSpoofer64.exe` or `GodPotato-NET4.exe` |
| `win-service-misconfig` | AlwaysInstallElevated, unquoted service paths, writable service DACLs | PowerShell plus optional uploaded `accesschk64.exe` |
| `win-weak-service-perms` | service binary ACLs granting write/full control to Everyone, Users or Authenticated Users | PowerShell and `icacls` |
| `win-unquoted-service-paths` | service `ImagePath` values with spaces and no quotes | PowerShell registry reads |
| `win-alwaysinstallelevated` | HKCU and HKLM Installer policy combination | PowerShell registry reads |
| `win-dll-hijack` | writable PATH/service directories, missing service binaries | PowerShell (`Get-Acl`, `Win32_Service`) |
| `win-uac-bypass` | EnableLUA, ConsentPromptBehaviorAdmin, LocalAccountTokenFilterPolicy, integrity level, uploaded bypass payload | PowerShell registry and `whoami /groups` |
| `win-kernel-cve` | Windows build, recent hotfixes, fixed CVE candidate table | PowerShell plus `banner_cve` corpus verification in the handoff |
| `win-privkit-bofs` | PrivKit BOF and in-memory loader readiness | uploaded BOFs under `{privkit_dir}` plus `{privkit_loader}` |

### Payload policy

- Payloads are **uploaded by the operator or an earlier payload step and never
  bundled** in this repository or downloaded by a recipe. The canonical upload
  paths are `C:/Windows/Temp/forge/winpeasx64.exe`,
  `C:/Windows/Temp/forge/PrivescCheck.ps1`,
  `C:/Windows/Temp/forge/privesc.ps1`,
  `C:/Windows/Temp/forge/PrintSpoofer64.exe`,
  `C:/Windows/Temp/forge/GodPotato-NET4.exe`,
  `C:/Windows/Temp/forge/accesschk64.exe`,
  `C:/Windows/Temp/forge/UACME.exe` (or the operator's chosen
  `{uac_bypass_path}`), and the PrivKit BOFs under
  `C:/Windows/Temp/forge/privkit/`.
- `win-privesc-enumerate` first reports every artifact as `payload_present` or
  `payload_absent`; a missing artifact is reported to the planner, never
  fetched.
- PrivKit is a Beacon Object File collection. The recipe reports which BOFs are
  uploaded; loading them requires the operator's beacon/loader and is outside
  the recipe. PrivKit console output is a supported parser source
  (`source=privkit`), so the BOF results are consumed when they are produced.
- `win-token-abuse` runs PrintSpoofer or GodPotato once with a
  `whoami /groups` payload to prove whether the token yields SYSTEM. It starts
  no persistent shell.

### Windows report parser

`ParseWindowsPrivesc(source, origin_target, content)` in
`server/privescreport.go` turns scanner output into findings with a technique,
subject, severity, confidence, bounded evidence and an optional CVE. Supported
sources:

- `winpeas` -- winPEAS text output.
- `privesccheck` -- PrivescCheck TXT report (`| NAME | ... |` banner plus
  `[*] STATUS : VULNERABLE (High)`) and the short console format
  (`[CATEGORY=...][TEST=...][SEVERITY=...]`).
- `privesc-ps1` -- Privesc-master `Invoke-Privesc` output.
- `privkit` -- PrivKit BOF console output.

Every source requires a non-empty `origin_target`, findings are capped at 200,
evidence is capped at 240 characters, and password-shaped values are masked
before a finding leaves the parser. Findings are observations; a state-changing
escalation is a separate planner-authorized step.

## Linux recipes

Ticket 24 supplies the Linux half of the same pack
(`skills/privesc-recipes/recipes/linux-*.yaml`). Its entry recipe is
`linux-linpeas-enumerate`, dispatched by the `os-linux` branch of the same rule.
Coverage:

| Recipe | Scope |
| --- | --- |
| `linux-linpeas-enumerate` | linpeas collection and section reduction (SUID/SGID, sudo, capabilities, cron, PATH) |
| `linux-suid-gtfobins` | SUID/SGID binaries with a GTFOBins escape |
| `linux-sudo-misconfig` | `NOPASSWD`, wildcard and `env_keep` sudo grants |
| `linux-capabilities` | capabilities that grant root (`cap_setuid`, `cap_sys_admin`, `cap_dac_read_search`) |
| `linux-cron-writable` | writable cron files and spool directories |
| `linux-path-hijack` | writable entries in the service `PATH` |
| `linux-kernel-cve` | kernel version to PwnKit, DirtyPipe and OverlayFS candidates |
| `linux-container-escape` | privileged container, docker socket, `CAP_SYS_ADMIN`, host mounts |
| `linux-privesc-surface` | aggregate read-only surface summary |

Linux artifacts are likewise uploaded into the task workspace; the recipes never
download a binary. The Linux report parser
(`server/linuxprivescreport.go`) uses the same origin-target, size and evidence
bounds as the Windows parser.

## Safety limits

- `prior_state: target-authorization-confirmed` is mandatory on every recipe.
  The recipes only run against a host already on the operator's target list.
- Enumeration recipes are read-only discovery. Exploitation steps are always a
  planner handoff, and the recipe itself never installs persistence, changes UAC
  or service configuration, or starts a listener.
- Every step has a bounded `timeout_seconds`; scanner output is truncated before
  it reaches activity records.
- No credential material is collected by the parsers beyond the fact that a
  credential-shaped value was present; the value is masked.
- No approval gate applies to this pack; the JWT-authenticated task and target
  list are the only admission boundary.

## Placeholders

- `{host}` -- the in-scope host the task is operating on.
- `{winpeas_path}`, `{privesccheck_path}`, `{privesc_ps1_path}` -- upload paths
  passed by the dispatch rule; the default paths above are used when the
  operator keeps them in `C:/Windows/Temp/forge`.

## Provenance

- `references/PrivescCheck-master` -- report formats and check names adapted into
  the parser and enumeration recipe.
- `references/Privesc-master/privesc.ps1` -- section headers and output shape
  adapted into the `privesc-ps1` parser.
- `references/PrivKit-main` -- BOF check names and console markers adapted into
  the `privkit` parser.
