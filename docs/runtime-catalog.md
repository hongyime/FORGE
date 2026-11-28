# Runtime catalog

FORGE has one runtime catalog. The database and `SKILL.md` files are the
authoritative stores; this document defines the normalized fields exposed to
operators and the dashboard.

## Agent roles

Every agent is classified as one of:

- `production`: `planner`, `worker`, or optional `reporter`.
- `platform`: console, decomposition, solo-pentest, and other platform helpers.
- `test`: lock, fixture, and test-only agents.

Only `production` agents are counted as pentest execution roles. Platform and
test agents remain visible for troubleshooting and history, but are not
presented as worker capacity.

## LLM profiles

The existing precedence is canonical:

```text
task failover chain -> agent binding -> task/conversation pin -> active profile
```

The profile view must show profile id, name, kind, model, readiness, priority,
and whether it is active. Credentials and local environment values are never
part of the catalog response.

## Skills

Each skill is a directory containing `SKILL.md`. Its normalized manifest is:

```yaml
name: skill-name
description: what it does and when to use it
owner: production|platform|test
asset_types: [root_domain, subdomain, ip, service, endpoint]
access: read_only|state_changing
tools: [canonical_tool_name]
mcps: [optional-mcp-name]
```

`name` and `description` remain the agentskills.io frontmatter contract;
the other fields are catalog metadata and must not be inferred from prose at
runtime.

## Tools

Every tool catalog row uses this normalized shape:

```yaml
name: canonical_tool_name
owner: production|platform|test
side_effects: none|target_network|state_change|secret_access
evidence: none|fact|finding|asset|activity
usage_count: integer
```

The tool key, handler, and parameter schema remain code-owned. Database rows
continue to own descriptions, bindings, and enabled state; usage counts come
from the existing tool ledger.

## Task outcomes

Task completion and security results are separate metrics:

- completed reconnaissance: the recon phase reached `done` or `skipped` with
  recorded evidence or a bounded negative result;
- confirmed findings: findings whose verdict is `confirmed` and which have not
  been rejected as false positives.

Neither metric should be derived from the other.
