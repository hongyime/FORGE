---
name: cloud-recipes-aws
description: "Phase 4A AWS pack: deterministic, bounded recipes for credential harvesting (IMDSv1/v2 and IPv6, ECS/EKS Pod Identity, Lambda runtime, local CLI/SSM/CI artifacts), identity privilege-escalation chains, data-plane access (S3, RDS, EBS, Secrets Manager, SSM), persistence, and CloudTrail tampering. Every recipe is task-bound and LLM-free until its planner handoff; credential steps never print a secret, and canary access-key ids are decoded locally and refused before any STS call. Tampering is gated by allow_log_tampering and public data exposure by allow_destructive_data_ops, both default true for authorized tasks."
---

# AWS Attack Recipes

## When to use

Use this pack after a recon or foothold has established that an authorized asset
is AWS-backed (`cloud-provider-aws` prior state) and the task authorizes cloud
action against the operator's target list. The pack is a recipe layer: every step
runs through the task's own tool invoker and target transport, not through a
global tool, and no approval gate applies. The JWT-authenticated API and the
target list are the only admission boundary.

## Groups and recipe ids

### Credential harvesting (noise 1)

| Recipe | Surface | Output |
| --- | --- | --- |
| `aws-cred-local` | `~/.aws/credentials`, `~/.config/aws-sso`, secret env var names, SSM parameter names | file name/size/SHA-256, masked key hint, decoded account id, variable and parameter names |
| `aws-cred-imds` | EC2 IMDSv2 then IMDSv1 fallback, IPv6 endpoint `fd00:ec2::254` | version, role presence, masked key hint, decoded account id |
| `aws-cred-container` | ECS task role (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`), EKS Pod Identity and full URI, web-identity token file | source kind, masked key hint, decoded account id |
| `aws-cred-lambda` | Lambda runtime environment and one `GetCallerIdentity` | presence, account and ARN after the local canary guard |

### Privilege escalation (noise 5)

| Recipe | Chain |
| --- | --- |
| `aws-privesc-passrole` | `iam:PassRole` + `ec2:RunInstances` / `lambda:CreateFunction` / `ecs:RunTask` / `cloudformation:CreateStack` |
| `aws-privesc-policy-version` | `iam:CreatePolicyVersion --set-as-default` on a local customer policy |
| `aws-privesc-attach-policy` | `iam:AttachUserPolicy` / `iam:PutUserPolicy` |
| `aws-privesc-create-key` | `iam:CreateAccessKey` and `iam:CreateLoginProfile` |
| `aws-privesc-assume-role` | assume-role chain across trusting roles |
| `aws-privesc-trust-backdoor` | rewrite a role trust policy to add an attacker-controlled principal |

### Data access (noise 2-4)

| Recipe | Surface | Noise |
| --- | --- | --- |
| `aws-data-s3-object` | bucket list, ACL grants, bounded object listing (no object body) | 2 |
| `aws-data-secrets` | Secrets Manager and SSM parameter **names** only | 2 |
| `aws-data-s3-public` | public bucket ACL (gated by `allow_destructive_data_ops`) | 4 |
| `aws-data-rds-snapshot-share` | RDS snapshot shared with `all` (gated) | 4 |
| `aws-data-ebs-snapshot-share` | EBS snapshot `createVolumePermission` for `all` (gated) | 4 |
| `aws-data-rds-public` | RDS instance marked publicly accessible (gated) | 4 |

### Persistence (noise 4)

| Recipe | Persistence path |
| --- | --- |
| `aws-persist-access-key` | long-lived IAM access key for the current user |
| `aws-persist-oidc-provider` | OIDC trust provider for a federated identity |
| `aws-persist-lambda` | Lambda resource policy (`AddPermission`) |
| `aws-persist-eventbridge` | EventBridge rule/target and S3 event notification |

### CloudTrail tampering (noise 5, gated)

| Recipe | Action | Reversible |
| --- | --- | --- |
| `aws-tamper-stop-logging` | `cloudtrail stop-logging` | yes (`start-logging`) |
| `aws-tamper-delete-trail` | `cloudtrail delete-trail` after capturing the trail config | no (recreate is best effort) |
| `aws-tamper-event-selectors` | `cloudtrail put-event-selectors` with an empty selection | yes (restore from the saved selectors file) |

## Gates

- `allow_log_tampering` (default true) gates every `aws-tamper-*` recipe. While
  it is off each step prints `log_tampering=gated allow_log_tampering=false` and
  exits before running any `aws` command; the test suite runs the recipe with a
  fake CLI and proves the CLI is never invoked.
- `allow_destructive_data_ops` (default true) gates `aws-data-s3-public`,
  `aws-data-rds-snapshot-share`, `aws-data-ebs-snapshot-share` and
  `aws-data-rds-public`. While it is off each step prints
  `destructive_data=gated allow_destructive_data_ops=false` and exits before the
  CLI. The engine fills both variables from config in `server/recipe_layer.go`.
- Both gates are checked inside the step command, not only in the recipe
  selector, so a hand-invoked recipe is still a verified no-op.
- Restoring tampered state is never gated. Every gated mutation prints one
  `inverse_json={"action":"...","inverse":"...","target":"..."}` line before it
  runs so the cleanup pass can undo it.

## Credential handling and the canary guard

- A raw secret is never printed, logged or placed in the planner context. The
  harvest steps copy credential material into an ephemeral `0700` directory,
  print only names, sizes, SHA-256 digests and the masked key hint
  (`AKIA****************`), and delete the directory with `trap` on exit.
- Before any STS or AWS API call the active access key id is decoded **locally**
  with `base32` (no network). The account id embedded in a modern `AKIA`/`ASIA`
  key is compared with the known canary accounts used by the ticket-15 guard
  (`534261010715`, `717712589309`, `266735846894`) and with the documented
  placeholder ids. A refusal prints `canary_guard=refused` and blocks the API
  step; no STS call is made. The same function lives in every harvest recipe, so
  a recipe is never dependent on a server-side check having run first.
- Credential facts are recorded by the existing masked-fact path with a
  mandatory on-list `origin_target`; this pack itself only emits evidence.
- `aws-data-secrets` lists names and metadata, never secret values. Value
  retrieval is planner-owned and masked.

## Bounds and guards

- Every executable step starts with `command -v aws` (or `curl` / `python3`)
  and prints `skip=<id> missing=<tool>` before exiting 0 when a dependency is
  absent.
- Every `aws`, `curl` and `timeout` call is bounded; `AWS_PAGER=` is set so the
  CLI never blocks on a pager. No `eval`, no shell interpolation of
  target-controlled strings into a command.
- Recipes are deterministic and carry `llm_calls=0`; the final step is a
  planner handoff that names the write, its inverse and the remaining bound.
- Privilege-escalation and persistence writes are planner-owned: the recipe
  discovers the caller, the target ARN and the existing state, then hands off
  the exact mutation and its inverse. This matches the service-pack convention
  for credentialed or state-changing actions and keeps a malformed selector from
  creating account state unattended.

## Provenance

Adapted from `references/02`, `references/03` and `references/05` (authorized
AWS engagement patterns, CloudPEASS canary logic, CloudFox inventory shape) and
the Phase 4A plan. The vendored AWSPEAS script stays a separate process; nothing
under `references/` is imported by the runtime.
