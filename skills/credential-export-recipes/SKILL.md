---
name: credential-export-recipes
description: "Pack for lawful credential handling plus an executable recipe: define scope, collection boundaries, chain of custody, and secure storage for an authorized engagement. Hashes credential-bearing files in an ephemeral 0700 directory, deletes the copies in the same step, and records only hashes; secret values are never printed or transmitted."
---

# Credential Export Recipes

## When to use

Use this pack when an authorized engagement expects that credentials or session
tokens may be encountered and the team needs a handling plan before that happens.
The pack defines what may be collected, where it may be stored, how it is
protected, and how it is destroyed. Its executable recipe copies credential stores into an ephemeral `mktemp` directory under `umask 077`, reports name, size and SHA-256 only, and deletes the copies in the same step.

## Prerequisites and authorization gate

- The operator must have an explicitly authorized target scope and explicit
  written authorization for any credential handling, including the permitted
  systems and purpose.
- The guard/intercept approval gate applies to every command. Denied approval is
  final.
- Steps marked `needs_llm: true` are handed to the planner and are never executed
  as shell commands.
- Credential export is out of scope for this pack. Collection is a separate,
  reviewed work package authorized by the planner.

## Methodology

1. Confirm written authorization for credential handling and name the systems
   and accounts covered.
2. Define the minimum evidence needed to prove the finding; prefer a redacted
   indicator over the secret itself.
3. Specify collection boundaries: which stores, files, and processes are in
   scope, and which are explicitly excluded.
4. Define chain of custody: who collects, when, from where, with what hash, and
   where the hashed record is stored.
5. Define storage controls: encrypted at rest, access-limited, never in the
   repository, never in chat, never in logs.
6. Define retention and destruction: how long the material is kept and how its
   removal is verified.
7. Hand the plan to the planner with a `needs_llm` step for authorization and
   work-package decomposition.
8. Record the plan and the authorization decision as evidence.

## Safety limits

- Never print, return, or transmit a secret value; the executable recipe records file names, sizes and hashes only.
- Never exfiltrate or transmit credentials or session tokens; the executable recipe keeps a copy only long enough to hash it in the same step, then deletes it.
- Never store secrets in the repository, evidence files, chat, or logs; only
  redacted indicators and hashes are allowed.
- Never reuse discovered credentials to access systems outside the authorized
  scope.
- Never defeat MFA or authentication controls.

## Placeholders

- `{host}` -- an in-scope host or system identifier.
- `{objective}` -- the one-line handling objective supplied by the operator.

## Provenance

- Reference corpus reports on chained subdomain vulnerabilities and login-credential theft (collections 03 and 05).
