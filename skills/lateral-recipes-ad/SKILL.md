---
name: lateral-recipes-ad
description: "Phase 8 Active Directory lateral-movement pack: deterministic, bounded recipes for pass-the-hash, pass-the-ticket, Kerberoasting, AS-REP roasting, SMB relay readiness, AD CS abuse with Certipy, WinRM/WMI/DCOM command proofs and RDP session-hijack readiness. Every recipe starts with a binary-presence guard, references credentials only by a 0600 file or ccache handle, masks all tool output, throttles every authentication attempt, and ends in a planner handoff for the irreversible step. No approval gate applies: the JWT-scoped API and the target list are the only boundary."
---

# Active Directory Lateral Recipes

## When to use

Use this pack after a scan has confirmed an Active Directory service on an
authorized asset and the engagement already holds a credential handle, a
Kerberos cache, or an authorized Windows foothold. Every recipe is task-bound:

- the target must be on the operator's target list;
- the step runs through the task's own tool invoker (`transport: proxy`) or the
  foothold's target shell (`transport: target`);
- a missing binary skips the step cleanly instead of failing the task;
- the final `needs_llm: true` step hands the judgement call to the planner.

There is no per-engagement approval prompt. The JWT-authenticated API and the
target list are the only admission boundary.

## Recipes

| Recipe | Technique | Entry | Produces | Noise | Transport |
| --- | --- | --- | --- | --- | --- |
| `ad-pass-the-hash` | NT-hash SMB logon validation | low-priv-creds | foothold | 4 | proxy |
| `ad-pass-the-ticket` | Kerberos cache SMB logon validation | low-priv-creds | foothold | 3 | proxy |
| `ad-kerberoast` | SPN ticket request + 0600 ticket file | low-priv-creds | creds | 4 | proxy |
| `ad-asreproast` | AS-REP hash request without a password | none | creds | 4 | proxy |
| `ad-smb-relay` | SMB signing posture + relay readiness | none | creds, foothold | 5 | proxy |
| `ad-adcs-abuse` | Certipy CA/template/ESC enumeration | low-priv-creds | creds, persistence | 4 | proxy |
| `ad-winrm-exec` | WinRM command proof with netexec | low-priv-creds | foothold | 4 | proxy |
| `ad-wmi-exec` | WMI command proof with impacket | low-priv-creds | foothold | 4 | proxy |
| `ad-dcom-exec` | DCOM command proof with impacket | low-priv-creds | foothold | 4 | proxy |
| `ad-rdp-hijack` | Session enumeration + tscon readiness | admin | foothold, persistence | 5 | target |

`ad-asreproast` and `ad-smb-relay` declare `entry: none` because they need no
domain credential: AS-REP roasting is unauthenticated, and relay readiness only
needs a network position and a coercion primitive.

## Common contract

Every recipe follows the same five rules.

1. **Guard.** Step 1 is a `bash` loop over every binary the recipe can use,
   printing `tool_<name>=present|absent`, and exits 0 with
   `skip=<recipe-id> missing=<tools>` when the whole set is absent. Every later
   step repeats `command -v <tool> ... || { echo "<tool>=absent ...=skipped"; exit 0; }`,
   so a partially populated image skips only the unavailable step.
2. **Handle, never secret.** A hash lives in a `0600` file named by
   `{hash_file}`; a Kerberos cache is named by `{ccache_path}`. The recipe reads
   the handle into a shell variable, never echoes it, and never writes a raw
   secret to stdout, the activity log, the planner context or a report.
3. **Masking.** Tool stdout passes through
   `sed -E 's/(\$krb5(tgs|asrep)\$)[^[:space:]]+/***masked***/g; s/([0-9A-Fa-f]{32,64})/***masked***/g; s/([Pp]assword[[:space:]]*[:=][[:space:]]*)[^[:space:]]+/\1***masked***/g'`
   so ticket blobs, NTLM hashes and password values cannot leak. Ticket files
   and Certipy output are written with `umask 077` and reported by basename,
   byte count and hash/template count only.
4. **Lockout-aware throttle.** Every authentication step declares
   `max_attempts` (1-2), `delay_seconds` (2-3) and, when it retries,
   `stop_after_failures`. The shell enforces the same numbers and wraps each
   attempt in `timeout`. `ad-asreproast` uses `-no-pass`, so it never touches
   a password lockout counter, but is still capped at 20 users.
5. **Planner handoff.** The last step is `needs_llm: true` with a
   `handoff: planner` objective. Certificate issuance, relay execution,
   interactive shells, persistence and `tscon` takeovers stay with the planner
   because each one is irreversible and needs an inverse recorded first.

## Irreversibility

All recipes carry `reversible: false`. Authentication attempts, ticket
requests, certificate issuance, relay traffic, remote command execution and a
forced RDP session takeover all leave audit events or disconnect a user; none
has a true undo. The handoff objective names the closest inverse (terminate the
relay listener, revoke or let the certificate expire, log off the hijacked
session) before the planner runs the irreversible step.

## Tools and image gaps

The pack targets `impacket` (`GetUserSPNs.py`, `GetNPUsers.py`, `wmiexec.py`,
`dcomexec.py`, `ntlmrelayx.py`), `netexec` (`nxc`/`netexec`), `certipy`,
`nmap`, `xfreerdp` and the Windows session tools `qwinsta`/`query`/`tscon`.
Rubeus is an operator-uploaded payload and is never bundled or downloaded by
this pack. A binary that is absent from the image is reported by the guard and
the recipe skips; the fix belongs in the image build, not in the recipe.

## Placeholders

- `{host}` -- the authorized target host or DC.
- `{domain}` -- the AD DNS domain.
- `{dc_ip}` -- the domain controller IP.
- `{username}` -- the account bound to the credential handle.
- `{hash_file}` -- a 0600 handle containing the NT hash only.
- `{ccache_path}` -- a Kerberos credential-cache handle.
- `{users_file}` -- the bounded user list for AS-REP roasting.
- `{out_dir}` -- the 0700/0600 output directory for ticket or Certipy files.
- `{relay_target}` / `{interface}` -- the SMB relay target and worker interface.
- `{ca_host}` / `{template}` -- the AD CS CA and template named by the planner.
- `{session_id}` / `{console_session}` -- the RDP session pair for a takeover.

## Provenance

Adapted from the Active Directory tradecraft in `references/` for authorized
engagements. The pack is self-contained: no reference content is imported,
packaged, executed or indexed at runtime, and no third-party binary is bundled.
