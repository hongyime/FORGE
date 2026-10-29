# Sandbox Probing and Bounded Payload Generation

Status: first task-bound slice shipped under the 2026-10-29 operator
authorization (GAP-33). The former deferral/forbidden list is void; sandbox
detection and payload generation are in-scope capabilities with their own work
package.

## Scope

This package ships two surfaces:

| Surface | Kind | Location | Reach |
| --- | --- | --- | --- |
| `sandbox-probe` | deterministic recipe | `skills/sandbox-payload-recipes/recipes/sandbox-probe.yaml` | task match only |
| `payload_generate` | host tool | `server/payloadtool.go` | worker binding only |

Neither surface is globally reachable. The recipe runs only when a task's
rule/skill match selects it, through the task's tool invoker and activity log.
The tool is seeded into the tools table with a worker-only default binding and
is injected through the existing host-tool assembly; an agent without that
binding cannot see or call it.

The first slice is deliberately narrow: one probe recipe and one generator.
There is no delivery, execution, persistence, or evasion step in this package.

## Authorization model: zero approval

Operator decision 2026-10-29: no guard/intercept approval gate applies. The
JWT-authenticated task run is the only admission gate, and the existing
autonomous configuration auto-approves. This does not make either surface
global:

- the recipe declares `prior_state: [target-authorization-confirmed]`;
- the generator is bound to the worker, not to planner/auto/mainagent;
- every recipe step writes an activity row and the run writes a decision row;
- every tool call is recorded by the normal worker tool loop with its bounded
  result.

A deployment that adds intercept rules later still applies them; the shipped
configuration requires no approval prompt.

## Sandbox probe recipe

`references/Sandbox_Detector-main` decides whether a target is a real
workstation or an analysis environment by looking for artifacts a sandbox cannot
easily fake. The shipped recipe adapts that behaviour to deterministic,
read-only checks with one evidence line per check:

| Check | Signal | Weight |
| --- | --- | --- |
| `container` | `/.dockerenv` or docker/kubepods/lxc/containerd in `/proc/1/cgroup` | 2 |
| `hypervisor` | `hypervisor` CPU flag | 2 |
| `dmi` | VM vendor/product in `/sys/class/dmi/id/*` | 2 |
| `mac` | Known hypervisor/container NIC prefix | 1 |
| `process_count` | Fewer than 30 processes | 1 |
| `cpu_count` | Fewer than 2 CPUs | 1 |
| `uptime_seconds` | Less than 600 seconds | 1 |

The verdict is `yes` at score 3 or higher. Output is fixed-order and
deterministic:

```
check=container value=none score=0
...
sandbox_threshold=3
sandbox_score=<n>
sandbox_detected=yes|no
```

`PROBE_ROOT` is a test seam: pointing it at a fixture tree makes the probe read
synthetic `/proc`, `/sys`, and `/.dockerenv` artifacts, so the test can assert a
deterministic `yes` or `no` without depending on the host. Unset in production,
the probe reads the live root.

The probe performs no network access, writes nothing, and changes no state. Its
step runs locally through the task invoker; it needs neither a target transport
nor an LLM.

## Payload template generator

`references/ScareCrow-main` assembles a payload from declared building blocks
rather than accepting arbitrary code. The shipped `payload_generate` tool follows
that shape at the smallest useful size: a fixed set of named single-line
templates, two validated substitution fields, and hard output bounds.

Declared templates:

- `sh-reverse-tcp`
- `sh-bind-tcp`
- `python-reverse-tcp`
- `python-bind-tcp`
- `socat-reverse-tcp`
- `powershell-reverse-tcp`

Inputs and bounds:

| Input | Rule |
| --- | --- |
| `template` | Must name one declared template; unknown names are rejected with the allowed list |
| `lhost` | Bare IPv4/IPv6 literal or DNS hostname; no scheme, path, whitespace, or shell metacharacters; max 253 bytes |
| `lport` | Integer 1..65535 |
| output | Single-line text, at most 2048 bytes; exceeding the bound fails the call instead of truncating |

The result carries `template`, `format`, `lhost`, `lport`, `bytes`,
`max_bytes`, `sha256`, and `content`. The tool writes no file, executes nothing,
and fetches nothing: the worker gets text evidence it can review and record. No
artifact is persisted, so no live sample is produced or stored.

Template bodies live in `server/payloadtool.go` and are the only content the
generator can emit. Adding a template is a code change with review, not a
model-supplied input.

## Activity records

- Recipe: one activity row per step (`worker=recipe`, kind `tool`, bounded
  output) plus a decision row with `recipe_id`, status, step count, and
  `llm_calls=0`.
- Tool: the worker tool loop records the call and its bounded result; the
  generated content is evidence, not a hidden side effect.

## Safety limits

- No live malware signatures, loaders, or executable artifacts beyond the
  declared templates.
- No global tools: the generator stays worker-bound and the recipe stays
  task-matched.
- No delivery, execution, privilege escalation, or persistence is performed.
- The candidate host is untrusted input and is validated before rendering; the
  rendered text is never passed to a shell by this package.
- No LICENSE/NOTICE text is copied into the product. `references/` stays
  read-only on disk and is never a runtime or build dependency; only behaviour
  is adapted, per the operator decision.

## Extending the slice

- A new sandbox check must keep the fixed evidence-line shape, the fixed
  threshold, and the `PROBE_ROOT` seam, or the determinism test should be
  updated with the check.
- A new payload template must be added to `payloadTemplates` with a single-line
  body containing at most `{lhost}` and `{lport}`, and must pass the existing
  bounds and injection tests.
- Keep the recipe in the task-bound pack test so discovery, schema validation,
  and the no-approval execution path stay covered.
