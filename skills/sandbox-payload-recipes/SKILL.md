---
name: sandbox-payload-recipes
description: "Task-bound sandbox probing and bounded payload template assembly: score deterministic local sandbox artifacts into a yes/no verdict with evidence, then assemble one payload from a fixed curated template set under hard size bounds. No approval gate; both surfaces are task-bound and activity-recorded."
---

# Sandbox Probe and Bounded Payload Templates

## When to use

Use this pack on an authorized host when the worker needs to know whether it is
running inside a VM, container, or analysis sandbox before choosing the next
step, or when it needs one payload assembled from a declared template with
explicit bounds. Both capabilities are deterministic and task-bound: the recipe
runs only for a task whose rule match selects it, and the generator is a
worker-bound host tool.

## Prerequisites and authorization

- `match.prior_state` requires `target-authorization-confirmed`; the run is only
  reachable inside that task.
- Operator decision 2026-10-29: no guard/intercept approval gate applies to this
  capability. Destructive output stays task-bound and every step is recorded as
  an activity row. Deployments that add intercept rules later still apply them.
- Nothing here is a global tool. The recipe is not executable outside a task
  match, and `payload_generate` is bound to the worker only.

## Capability 1: sandbox probe recipe

`recipes/sandbox-probe.yaml` reads only local artifacts and never touches the
network or changes state. Each check prints one evidence line, then the recipe
prints a deterministic verdict:

```
check=container ...
check=hypervisor ...
check=dmi ...
check=mac ...
check=process_count ...
check=cpu_count ...
check=uptime_seconds ...
sandbox_threshold=3
sandbox_score=<n>
sandbox_detected=yes|no
```

Checks and weights:

| Check | Signal | Weight |
| --- | --- | --- |
| container | `/.dockerenv` or docker/kubepods/lxc/containerd in `/proc/1/cgroup` | 2 |
| hypervisor | `hypervisor` flag in `/proc/cpuinfo` | 2 |
| dmi | VM vendor/product string in `/sys/class/dmi/id/*` | 2 |
| mac | NIC address from a known hypervisor/container prefix | 1 |
| process_count | fewer than 30 processes | 1 |
| cpu_count | fewer than 2 CPUs | 1 |
| uptime_seconds | less than 600 seconds | 1 |

The verdict is `yes` when the score reaches 3. The same artifacts always produce
the same verdict and the same evidence lines. `PROBE_ROOT` points the probe at a
fixture tree for tests; leave it unset in production to read the live root.

## Capability 2: `payload_generate` host tool

The worker asks for one template name, a listener host, and a listener port. The
tool renders only `{lhost}` and `{lport}` from the fixed set below and returns
`template`, `format`, `lhost`, `lport`, `bytes`, `max_bytes`, `sha256`, and
`content`.

Declared templates: `sh-reverse-tcp`, `sh-bind-tcp`, `python-reverse-tcp`,
`python-bind-tcp`, `socat-reverse-tcp`, `powershell-reverse-tcp`.

Bounds and validation:

- unknown template names are rejected with the allowed list;
- `lhost` must be a bare IPv4/IPv6 literal or DNS hostname; whitespace, paths,
  and shell metacharacters are rejected;
- `lport` must be an integer from 1 to 65535;
- output must be single-line text and at most 2048 bytes, or the call fails
  instead of returning a truncated payload;
- the tool writes no file, executes nothing, and fetches nothing.

## Activity records

The recipe layer records one activity row per step (`worker=recipe`, kind
`tool`, bounded detail) plus a decision row with `recipe_id`, status, and step
count. Calls to `payload_generate` flow through the normal worker tool loop, so
the request and bounded result are recorded like any other tool call. Nothing is
hidden from the task audit trail.

## Non-goals

- No live malware signatures, loaders, or artifacts beyond the declared
  templates; nothing is built or persisted on disk.
- No global exposure: the generator is worker-only and the recipe is task-bound.
- No evasion, delivery, or execution step is performed by this pack.
- No LICENSE/NOTICE text is copied. `references/Sandbox_Detector-main` and
  `references/ScareCrow-main` are design references only; only behaviour is
  adapted, per the operator decision.
