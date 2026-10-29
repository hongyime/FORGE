---
name: nuclei-recipes
description: "Executable FORGE recipe for the nuclei exposure scan: runs the self-authored forge-* template pack against an authorized target list with fuzz and DoS tags excluded. The templates themselves live in skills/nuclei-templates."
---

# Nuclei Recipes

## When to use

Use this pack when an authorized task needs the deterministic nuclei exposure
scan. The recipe runs the `forge-*` template pack only after the planner's
`target-authorization-confirmed` gate, against a sealed target list.

The recipe step's `-t` points at the template root (`FORGE_NUCLEI_TEMPLATES`,
defaulting to `/app/skills/nuclei-templates`). It must never point at this
directory: this directory holds a FORGE recipe, not nuclei templates.

```sh
nuclei -t /app/skills/nuclei-templates -l targets.txt
```

Validate the templates with `bash scripts/validate-nuclei-templates.sh`.

## Safety

- Read-only `GET` checks only; no fuzzing, brute force, or state-changing verbs.
- Findings are indicators only. Do not extract, store, or reuse secrets.
- The operator must have an authorized target scope, and the guard/intercept
  approval gate still applies to every command.
