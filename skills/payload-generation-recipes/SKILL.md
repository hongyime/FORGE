---
name: payload-generation-recipes
description: "Pack for payload requirements analysis plus an executable recipe: define constraints, detection surface and delivery plan, then build a real stager with msfvenom under the approval gate. The artifact is never executed by the recipe."
---

# Payload Generation Recipes

## When to use

Use this pack when an authorized engagement has reached the point where a payload
is being considered, and the team needs a defensible requirements analysis before
anything is built. The pack produces a design brief: constraints, detection
surface, delivery and cleanup plan. Its executable recipe builds a real stager with msfvenom and records size, SHA-256 and ELF magic, without executing it.

## Prerequisites and authorization gate

- The operator must have an explicitly authorized target scope covering the
  intended technique and target hosts.
- The guard/intercept approval gate applies to every command. Denied approval is
  final.
- Steps marked `needs_llm: true` are handed to the planner and are never executed
  as shell commands.
- Payload generation is out of scope for this pack. The planner must authorize a
  separate, reviewed work package before any artifact exists.

## Methodology

1. Confirm the authorized technique and the exact target scope in writing.
2. State the operational objective in one sentence and the minimum capability
   needed to achieve it.
3. Enumerate constraints: target OS and architecture, available interpreters or
   runtimes, egress restrictions, persistence expectations, and engagement time
   window.
4. Identify the detection surface the payload would cross (network inspection,
   endpoint telemetry, application logging) and the evidence it would leave.
5. Define the delivery path and the cleanup/rollback plan before generation.
6. Define success and abort criteria, including what would make the technique
   unsafe or out of scope.
7. Hand the brief to the planner with a `needs_llm` step for authorization and
   work-package decomposition.
8. Record the brief and the authorization decision as evidence.

## Safety limits

- The executable recipe builds a payload with msfvenom under the guard; baseline steps stay observational.
- No execution of shells, reverse connections, web shells, or implants.
- No credential access, persistence installation, or defense tampering.
- No artifact may leave the engagement workspace; never exfiltrate data.
- Any future payload work requires explicit written authorization and a separate
  review.

## Placeholders

- `{host}` -- an in-scope host or environment identifier.
- `{objective}` -- the one-line operational objective supplied by the operator.

## Provenance

- `references/03 实战报告/应急.docx`
- `references/03 SRC4/如何挖到一个RCE.pdf`
- `references/03 实战报告/test2.pdf`
- `references/05 SRC/0. 挖src必学/edusrc挖掘技巧(全).pdf`
- `references/02 SRC2/22-谈谈上传漏洞.pdf`
