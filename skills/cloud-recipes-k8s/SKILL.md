---
name: cloud-recipes-k8s
description: "Task-bound Kubernetes recipes for authorized engagements: RBAC and kube-hunter review, secret and service-account token access without printing secret values, TokenRequest, pod-escape posture (privileged, hostPath, hostPID/Network, CAP_SYS_ADMIN, docker socket), kubelet 10250/10255 and etcd 2379 paths that bypass API audit, dashboard exposure, admission-webhook and workload persistence, and cloud metadata credential access from a pod. Escapes and persistence are detection-plus-plan only: every state-changing step records state_change=not-executed and hands off to the planner."
---

# Kubernetes Recipes

## When to use

Use this pack after an authorized engagement has reached a Kubernetes
control plane or a pod: an API server is reachable, a kubeconfig context is
available, or the task already holds a foothold inside a cluster. Every recipe
is deterministic, runs through the task's own tool invoker, and carries no LLM
step until its final planner handoff.

## Groups and recipe ids

### Access (N2-3)

| Recipe | Surface | Output |
| --- | --- | --- |
| `k8s-secret-read` | namespace secret names, then declared secret keys | key names, byte counts, SHA-256 prefixes; never a value |
| `k8s-sa-token-theft` | ServiceAccount token secret and projected-token metadata | presence, length and a masked hint; never the token |
| `k8s-token-request` | `create serviceaccounts/token` permission | allowed/denied, planned TokenRequest, planner handoff |

### Pod escape (N4)

| Recipe | Vector |
| --- | --- |
| `k8s-escape-privileged` | privileged container |
| `k8s-escape-hostpath` | hostPath mount |
| `k8s-escape-hostpid` | hostPID / hostNetwork |
| `k8s-escape-capsysadmin` | `CAP_SYS_ADMIN` |
| `k8s-escape-docker-socket` | mounted docker socket |

Each escape recipe inspects the declared pod spec read-only, prints the
observed posture, the exact planned workload and its inverse, then records
`state_change=not-executed requires-planner-handoff`. The recipe never creates a
pod.

### API-audit bypass paths (N1-2)

| Recipe | Path |
| --- | --- |
| `k8s-kubelet-exec` | kubelet `:10250` pod listing and a no-op `/exec` probe |
| `k8s-kubelet-readonly` | kubelet `:10255` `/pods`, `/healthz`, `/configz` |
| `k8s-etcd-unauth` | etcd `:2379` `/health` and v2 key listing |

Kubelet and etcd requests never reach the API server audit log; the recipes are
read-only probes and leave any execution decision to the planner.

### Exposure and persistence (N2-5)

| Recipe | Surface |
| --- | --- |
| `k8s-dashboard-exposure` | dashboard and proxy endpoint reachability |
| `k8s-admission-webhook-persistence` | mutating webhook inventory plus a planned webhook and its inverse |
| `k8s-workload-persistence` | DaemonSet/CronJob/static-pod inventory plus a planned workload and its inverse |

### Cloud metadata from a pod (N1)

`k8s-metadata-cloud-creds` probes AWS IMDSv2/v1, GCP metadata and Azure IMDS
from inside the pod. It prints only presence, length and a masked hint, never a
token or access-key value.

## Safety limits

- **No secret value is printed.** Secret reads decode into a `0700` temp
  directory, print key names and digest prefixes, and delete the directory with
  `trap`. Service-account and metadata tokens are printed only as a masked hint.
- **Escapes and persistence are not executed.** The recipes record the observed
  posture and a `state_change=not-executed` plan with an inverse; the planner
  owns the mutation.
- Every executable step starts with a `command -v` guard and prints
  `skip=<id> missing=<tool>` before exiting 0 when a dependency is absent.
- Every `kubectl`, `curl` and `timeout` call is bounded; API calls use
  `--request-timeout` and probes use `curl -m`.
- No approval gate applies. The JWT-authenticated API and the operator's target
  list are the admission boundary; every step is written to the task activity
  log.
- Nothing under `references/` is imported, packaged or executed.

## Placeholders

- `{namespace}`, `{pod}`, `{container}` -- declared workload scope.
- `{secret_name}`, `{service_account}` -- declared access target.
- `{dashboard_url}`, `{host}`, `{port}` -- reachable endpoint.
- `{webhook_name}`, `{workload_name}` -- declared persistence target.

## Provenance

Behaviour adapted from the Kubernetes sections of the authorized reference
corpus and the plan's K1-K6 checklist. kube-hunter and kubectl remain external
binaries; this pack only reads their output.
