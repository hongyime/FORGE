---
name: credential-recipes
description: "Task-bound credential access after a foothold: Windows LSASS/SAM/LSA/DPAPI and browser stores, Linux shadow/SSH/keyring stores, cloud CLI configs and CI tokens. The recipes collect the artifact and print only names, sizes and SHA-256; the server-side parsers turn tool output into masked credential facts (user, domain, source, hash kind and a hint of at most two characters). Raw secret values never reach the planner, activity log, reports or stdout."
---

# Credential Access Recipes

## When to use

Use this pack after a foothold is already on the operator's target list and the
engagement requires proving what credentials the host exposes. The pack covers
the local credential surface only:

| Recipe | Surface | Output |
| --- | --- | --- |
| `windows-credential-access` | SAM/SECURITY/SYSTEM hives, LSASS tooling availability, DPAPI, browser stores | artifact names, sizes, SHA-256 |
| `linux-credential-access` | `/etc/shadow`, SSH private keys, keyring stores, browser databases | artifact names, sizes, SHA-256 |
| `cloud-cli-credential-access` | AWS/GCP/Azure CLI config paths, secret env var names | file names, sizes, SHA-256, variable names |
| `ci-token-access` | `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `gh` hosts, Docker config, `.env` | file names, sizes, SHA-256 |

Every recipe is deterministic (`llm_calls=0`), bounded by `timeout_seconds`, and
ends in a `needs_llm` planner handoff. Metadata access and cloud API enumeration
belong to the cloud/metadata tickets, not to this pack.

## Masking invariant

A raw secret value is never printed, returned, logged or placed in a report.
The executable recipes copy an artifact into an ephemeral `0700` directory,
hash it, print only `name size sha256`, and delete the copy in the same step.

Parsing happens in Go (`server/credfacts*.go`). A parser returns `CredFact`
values whose only secret-bearing field is `hint`:

- long secrets keep at most the first two characters, then asterisks;
- values of two characters or fewer are fully masked;
- hashes, cracked passwords and API tokens use the same rule.

A credential fact is written through the existing exploration fact path with
`kind: credential` and a mandatory `origin_target`. The record call refuses an
origin that the task's target list does not contain, matching the ticket-3
containment contract. A fact therefore always names the on-list asset it came
from.

## Prerequisites and authorization gate

- `prior_state: [target-authorization-confirmed]` is mandatory.
- The recipe is task-bound and executes through the task's own tool invoker and
  target transport; it is not a globally callable tool.
- No guard/intercept approval gate applies to this pack (operator decision); the
  JWT-authenticated API is the only admission gate and every step is written to
  the task activity log.
- The target transport must already provide the access the recipe needs: a
  local-admin Windows shell, root (or shadow-readable) Linux account, or an
  account that can read its own cloud/CI configuration. A missing prerequisite
  is reported, never escalated inside this pack.

## Methodology

1. Confirm the host is on the target list and that the task authorizes
   credential access.
2. Collect the smallest artifact that proves the exposure. Prefer an offline
   hive copy or a hash over a live LSASS dump; a crash dump is out of scope.
3. Hash and record the artifact, then delete the plaintext copy. Never leave a
   dump in `/tmp` or the task workdir.
4. Parse the artifact with the matching Go parser and record only masked
   `CredFact` values with an on-list `origin_target`.
5. Hand the masked facts to the planner. Reuse is a separate decision
   (`credential-first` / `credential-reuse` rules), not an implicit spray.

## Safety limits

- Never print or transmit a raw secret, hash or private key.
- Never reuse a credential outside the operator's target list.
- Never defeat MFA.
- LSASS dumping can crash the host: this pack only checks tool availability and
  uses offline registry hives; a live dump requires a separate, reviewed step.
- The ephemeral directory is removed with `trap` even when a step fails.

## Provenance

- `references/02`, `references/03` and `references/05`: credential collection and
  reuse patterns from authorized engagements, adapted to the masking invariant.
