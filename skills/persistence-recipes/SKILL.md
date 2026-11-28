---
name: persistence-recipes
description: "Phase 8 lateral-movement and persistence pack: deterministic, bounded recipes for SSH key planting, bounded credential reuse, service-to-service pivot reachability, Windows scheduled tasks and services, systemd units, user cron, authorized_keys persistence, WMI event subscriptions, web-shell placement, a bind listener through the managed tunnel tool, and a pointer to the cloud packs' persistence recipes. Every mutating step prints one machine-readable inverse_json record for the cleanup pass, every recipe starts with a binary-presence guard that skips cleanly, output is masked, and no approval gate applies: the JWT-scoped API and the target list are the only boundary."
---

# Lateral Movement and Persistence Recipes

## When to use

Use this pack after a foothold is already on the operator's target list and the
engagement needs durable access, a pivot path, or a second foothold built from
the same credential handle. Every recipe is task-bound:

- the target must be on the operator's target list;
- host-local changes run through the foothold shell (`transport: target`), and a
  credential probe reaches the target from the worker over the network
  (`transport: proxy`);
- a missing binary skips the step cleanly instead of failing the task;
- the final `needs_llm: true` step hands the judgement call to the planner.

There is no per-engagement approval prompt. The JWT-authenticated API and the
target list are the only admission boundary.

## Recipes

| Recipe | Technique | Entry | Produces | Noise | Transport |
| --- | --- | --- | --- | --- | --- |
| `lateral-ssh-key-plant` | task-scoped key planted on a remote `authorized_keys` | low-priv-creds | foothold, persistence | 3 | target |
| `lateral-credential-reuse` | bounded reuse of a harvested handle per service family | low-priv-creds | foothold | 3 | proxy |
| `lateral-service-pivot` | internal segment reachability for a service-to-service pivot | none | foothold | 3 | target |
| `persist-scheduled-task` | Windows scheduled-task persistence | low-priv-creds | persistence | 4 | target |
| `persist-service` | Windows service or systemd user-unit persistence | low-priv-creds | persistence | 4 | target |
| `persist-cron` | user crontab persistence | low-priv-creds | persistence | 3 | target |
| `persist-run-key` | Windows HKCU Run key persistence | low-priv-creds | persistence | 3 | target |
| `persist-ssh-key` | foothold `authorized_keys` persistence | low-priv-creds | persistence | 3 | target |
| `persist-wmi-subscription` | WMI event subscription persistence | admin | persistence | 5 | target |
| `persist-webshell` | web-shell placement with an execution proof | low-priv-creds | persistence | 5 | target |
| `persist-bind-listener` | bind listener through the managed tunnel tool | low-priv-creds | persistence, foothold | 4 | target + local |
| `persist-cloud-reference` | pointer to the cloud packs' persistence recipes | none | persistence | 3 | local |
| `persist-restore` | companion restore for every persistence inverse | none | -- | 3 | target |

`lateral-service-pivot` declares `entry: none` because it only measures an
internal segment already reachable from the foothold. `persist-cloud-reference`
executes no provider command: it names the AWS, Azure and GCP persistence
recipes so the planner reuses them instead of re-implementing cloud technique
detail here.

## Common contract

Every recipe follows the same five rules.

1. **Guard.** Step 1 is a `bash` loop over every binary the recipe can use,
   printing `tool_<name>=present|absent`, and exits 0 with
   `skip=<recipe-id> missing=<tools>` when the whole set is absent. Every later
   step repeats `command -v <tool> ... || { echo "<tool>=absent <id>=skipped"; exit 0; }`,
   so a partially populated image skips only the unavailable step.
2. **Handle, never secret.** A credential is read from a `0600` file named by
   `{cred_file}` or generated in place; a generated private key stays in a
   `0700` directory and only its fingerprint is printed. No raw credential, hash
   or private key is ever written to stdout, the activity log, the planner
   context or a report.
3. **Masking.** Tool stdout passes through
   `sed -E 's/([0-9A-Fa-f]{32,64})/***masked***/g; s/([Pp]assword[[:space:]]*[:=][[:space:]]*)[^[:space:]]+/\1***masked***/g'`
   in every step that prints existing host state (crontab lines, tool output), so
   a secret embedded in an existing config cannot leak through the recipe.
4. **Bounded work.** Every step declares `timeout_seconds`; every network or
   authentication call inside a step is wrapped in `timeout`, and credential
   reuse caps attempts and stops after repeated failures.
5. **Planner handoff.** The last step is `needs_llm: true` with a `handoff:
   planner` objective; the durable, irreversible follow-up and the choice among
   equivalent persistence mechanisms stay with the planner.

## Reversibility and the inverse contract

All recipes in this pack declare `reversible: true`. Every **mutating** step
prints one machine-readable record per change, on its own line, before or beside
the change:

```
inverse_json={"action":"<the change being made>","inverse":"<the command that undoes it>","target":"<the changed resource>"}
```

This is the ticket-21 shape (`server/recipe_guard.go` `parseRecipeInverses`);
the engine persists each record as an activity row of kind `inverse` with
`action`, `inverse` and `target`, and the ticket-31 cleanup pass replays them in
reverse application order. `persist-restore` is the pack-local companion that
performs the same removals directly when a task wants an immediate, deterministic
restore; both paths are idempotent.

Recipes that only **read** state (`lateral-credential-reuse`, the reachability
probe of `lateral-service-pivot`, `persist-cloud-reference`) change nothing on
the target and therefore emit no inverse. They are still `reversible: true`
because there is nothing to undo; an authentication attempt leaves an audit
event, which the planner weighs before repeating it.

`persist-bind-listener` both records the inverse and closes the listener in the
same run: the managed `tunnel` tool (the in-process relay behind
`server/tunneltool.go`, not a second tunnel and never a direct chisel call) opens
a duration-bounded bind socket on the internal segment, and the paired close step
proves no forge listener remains, so a recipe run never leaves an orphan socket
behind.

## Tools and image gaps

The pack targets `ssh`, `ssh-keygen`, `sshpass`, `nc`, `ss`, `schtasks`,
`sc.exe`, `systemctl`, `crontab`, `powershell`, `curl` and the in-process
`tunnel` tool. A binary that is absent from the image is reported by the guard
and the recipe skips; the fix belongs in the image build, not in the recipe. The
pack never bundles, downloads or executes a third-party payload.

## Placeholders

- `{host}` / `{task_id}` -- the authorized target and the task-scoped marker every
  persisted artifact carries.
- `{ssh_target}` -- `user@host` for the planted-key channel; `{ssh_key_dir}` -- the
  `0700` directory that holds the generated keypair.
- `{cred_file}` -- a `0600` handle holding the harvested credential; `{username}`
  -- the account bound to that handle; `{service}` -- the service family to probe
  (`ssh`, `smb`, `winrm`).
- `{internal_host}` / `{internal_port}` -- the internal segment the pivot probe
  measures.
- `{task_command}` -- the command a scheduled task runs; `{cron_command}` -- the
  command a cron entry schedules; `{service_bin}` -- the binary a service unit
  runs; `{wmi_payload}` -- the command line a WMI consumer runs.
- `{web_root}` -- the document root a web shell is written under;
  `{webshell_url}` -- the URL the execution proof requests.
- `{bind_addr}` / `{bind_port}` -- the internal address and port of the bind
  listener; `{bind_target}` -- the `host:port` the managed tunnel relays it to.

## Provenance

Adapted from the lateral-movement and persistence tradecraft in `references/`
for authorized engagements. The pack is self-contained: no reference content is
imported, packaged, executed or indexed at runtime, and no third-party binary is
bundled.
