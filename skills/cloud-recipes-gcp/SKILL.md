---
name: cloud-recipes-gcp
description: "Task-bound GCP recipes for authorized engagements: metadata credential harvesting, access-token and JWT/signBlob minting, IAM/org-policy/API enumeration, GCS public and authenticated data access, Cloud Functions/Run plus Scheduler/Pub/Sub persistence, Workload Identity and service-account-key backdoors, and last-resort audit-log evasion gated by allow_log_tampering (default off, no-op when off)."
---

# GCP Recipes

## When to use

Use this pack after authorization when an engagement reaches a GCP control
plane: a host with an attached service account, an operator-supplied access
token, or a project where the task already holds cloud credentials. Every
recipe is deterministic, carries no LLM step, declares bounded timeouts and
runs through the task's own tool invoker.

## Recipes

- `gcp-metadata-credential-harvest` -- reads the metadata server
  (`Metadata-Flavor: Google`) for token presence and expiry, project SSH keys,
  the startup-script size, the ADC cache type and readable service-account key
  file paths. It prints presence/counts and paths, never token, key or script
  contents.
- `gcp-token-minting` -- proves `GenerateAccessToken`, `signJwt` and `signBlob`
  against a declared service account through the IAM REST API. Only the
  operation outcome, never a minted token or signature, is printed.
- `gcp-permission-enumeration` -- reads the caller identity, calls
  `testIamPermissions` for a fixed high-value permission set, summarises project
  `getIamPolicy` bindings, reads the effective org policy for service-account key
  creation, and lists enabled APIs.
- `gcp-storage-data-access` -- probes a bucket's public XML endpoint (public GCS
  reads are not covered by Data Access audit logs), lists the bucket with the
  caller's credentials, mints a short-lived signed URL and lists HMAC access ids.
- `gcp-persistence-functions` -- updates an existing Cloud Function and Cloud Run
  service with a marker environment variable, then creates a Pub/Sub topic and a
  Cloud Scheduler push job (N4-5 noise, persistence-bearing).
- `gcp-workload-identity-backdoor` -- creates a service-account key file and adds
  a Workload Identity user binding for a declared workload principal.
- `gcp-log-evasion` -- disables project Data Access audit configs and deletes a
  declared log sink. Gated by `allow_log_tampering`; with the gate off every step
  prints `log_tampering=gated` and exits 0 without running a provider command.

## Prerequisites and authorization gate

- `prior_state: [target-authorization-confirmed]` is mandatory; never run these
  recipes against a project outside the operator's target list.
- Recipes are task-bound: the engine executes them for the owning task through
  its tool invoker. They are not global tools.
- No guard/intercept approval gate applies to this pack. The JWT-authenticated
  API and the operator's target list remain the admission boundary; every step
  is written to the task's activity log.
- The target-side recipes (`gcp-metadata-credential-harvest`) need `curl` and
  host access. The control-plane recipes need `gcloud`, a reachable Google API
  endpoint and working credentials; failures degrade to a printed note because
  most steps are `continue_on_error: true`.
- **Audit-log tampering is on by default for authorized tasks.** Set `allow_log_tampering` to
  `true` in `config.json` before a single tamper command is generated. Leave it
  off unless the rules of engagement authorize destroying audit evidence.

## Safety limits

- No credential value is ever printed: metadata tokens are reported as
  `present`/`absent`, key files as paths, minted JWTs/signatures as an outcome,
  signed URLs as `minted`.
- Every step is bounded by `timeout_seconds`; listing steps cap their output.
- Persistence recipes declare `reversible: false`; the log recipe is the only
  gated one and is a no-op with the gate off.
- Nothing outside the listed commands is executed and no step downloads a
  payload.

## Placeholders

- `{gcp_project}` -- target project id from the task state.
- `{gcp_sa_email}` -- a service account the task may act as.
- `{gcp_bucket}` / `{gcp_object}` -- a declared GCS target.
- `{gcp_region}` / `{gcp_function}` / `{gcp_topic}` -- declared persistence
  targets.
- `{gcp_workload_principal}` -- the workload identity principal to bind.
- `{gcp_log_sink}` -- the log sink the log-evasion recipe may delete.
- `{allow_log_tampering}` -- the config gate consumed by `gcp-log-evasion`.

## Provenance

- Behaviour adapted from `references/CloudPEASS-main/GCPPEAS.py` (permission
  and attack-surface model) and the GCP sections of the reference corpus.
  Reference content is not imported, packaged or executed by this pack.
