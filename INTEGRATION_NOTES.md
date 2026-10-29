# FORGE Integration Notes

**Status:** authorization record. Replaces the 2026-10-21 Chinese audit draft.
**Authorization date:** 2026-10-29
**Scope:** local repository and `references/` (read-only on disk)
**Implementation state:** documentation only. Capability work lands in separate packages with their own tests.

This document records the operator's decisions. It is the reference point for the capability packages tracked in `.omo/plans/lessons-learned-fixes.md`.

## Authorization addendum (2026-10-29)

The operator reviewed the 2026-10-21 audit and issued the following decisions. They control wherever the older draft says otherwise.

1. **Absence of a license is not a gate.** A reference project without a root license is available for implementation, not limited to background reading. Adapted local reference code may be used without copying LICENSE or NOTICE text into the product. The `references/` directory itself is not modified on disk.
2. **The forbidden list is void.** Evasion, EDR interference, sandbox probing, payload generation, credential export, privilege escalation, and tunneling are in-scope capabilities, each with its own work package. The former §9 list is removed, not reinterpreted.
3. **Every reference capability is re-evaluated as implementable.** CloudPEASS, Cairn, jiaoxunzhixing, tunneling, and every other reference capability now answer "which package and which first slice", not "when if ever".
4. **License and NOTICE retention is not required.** Local reference code may be used and adapted without copying LICENSE or NOTICE text into the product. Existing LICENSE and NOTICE files outside `references/` are left untouched.
5. **Open goals and target auto-add.** FORGE mints goals from coverage gaps and findings. Discovered targets join the operator target list automatically, with no per-target approval. The target list is an auditable record, not a gate. A valid operator session (JWT) is the only gate. Every auto-add and every self-minted goal writes an activity record.

### Supersession scope

The addendum supersedes only the specific clauses it names:

- the license and NOTICE retention rule in the reference policy;
- the former §9 forbidden list;
- the goal lock.

The rest of the reference policy stands. `references/` remains read-only on disk, and it never becomes a runtime or build dependency. No reference project is vendored or imported as a module.

## Standing constraints (unchanged)

- `references/` is read-only on disk. Content is adapted into product code, never moved or copied as a tree.
- `references/` is never a runtime or build dependency.
- Credentials, tokens, cookies, environment values, and CLI account state never enter FORGE storage.
- CLI presence and CLI login readiness are separate facts.
- Existing task, conversation, and agent-config precedence, failover ordering, rate limits, retries, and key masking keep authority.
- Auth protections stay unless an equivalent replacement passes the same tests.
- Destructive or stealthy capabilities stay task-bound, never global, and record activity.
- New capabilities ship focused tests for connection errors, auth failures, malformed output, cancellation, timeouts, secret masking, and cache invalidation where applicable.

## Platform context

The packages extend the existing system. They do not replace its agent, provider, or task architecture.

### Runtime

- Go 1.26.3 backend over PostgreSQL through pgx/v5.
- Next.js 16.2.9 and React 19.2.7 frontend, with Vitest.
- PostgreSQL 16 through Docker Compose. The static frontend is embedded in the single binary.

### Authentication

`server/auth.go` keeps bcrypt hashing, rate limiting, JWT signing bound to the password hash, revocation after a password change, and `FORGE_ADMIN_PASSWORD` for unattended initialization.

### Provider configuration

`agent/provider.go` handles Anthropic, OpenAI Chat Completions, OpenAI Responses, custom base URLs, proxies, model parameters, rate limits, retries, streaming, and session headers. `db/config.go` persists profiles with masked API keys and failover ordering. `server/server_mgmt.go` owns profile CRUD, model discovery, connection tests, cache invalidation, and hot application. A new HTTP-compatible provider needs presets and guided setup, not a second configuration model.

### Local process execution

`server/customtool.go` already uses `exec.LookPath`, explicit interpreters, and `exec.CommandContext` with dedicated tests. Coding-agent adapters need a stronger ownership, cancellation, output, and account-readiness contract than the Python custom tool, but the discovery path is reusable.

## Reference inventory

Every project row is `AUTHORIZED TO ADAPT`. The work package column names where the first slice lands. Value and risk keep the 2026-10-21 assessment. They are planning signals, not permissions.

| Reference | Evidence | Value | Risk | Classification | Work package |
|---|---|---:|---:|---|---|
| `02` | 131 PDF and DOCX security articles and reports | 2 | 5 | AUTHORIZED TO ADAPT (corpus extraction) | corpus pipeline |
| `03` | 370 SRC reports, screenshots, notes, sensitive material | 2 | 5 | AUTHORIZED TO ADAPT (corpus extraction) | corpus pipeline |
| `04` | 157 PDF reports and 5 PoC Markdown files | 2 | 5 | AUTHORIZED TO ADAPT (corpus extraction) | corpus pipeline |
| `05` | 468 reports, checklists, dictionaries, training material | 3 | 5 | AUTHORIZED TO ADAPT (corpus extraction) | corpus pipeline |
| `autonomous-pentest-agent-main` | FORGE derivative with batch records and asset sync | 4 | 2 | AUTHORIZED TO ADAPT | autonomy package |
| `aws-enumerator-main` | AWS service and permission enumeration | 2 | 4 | AUTHORIZED TO ADAPT | cloud-enum package, shipped as `aws_enum` |
| `bf-aws-permissions-main` | AWS permission probing | 1 | 5 | AUTHORIZED TO ADAPT | cloud-enum package |
| `Cairn-main` | general state-space search, scheduling, agent orchestration | 5 | 3 | AUTHORIZED TO ADAPT | autonomy package |
| `chisel-master` | TCP and UDP tunneling over HTTP/WebSocket | 1 | 5 | AUTHORIZED TO ADAPT | tunnel package |
| `CloudPEASS-main` | multi-cloud permission enumeration | 2 | 5 | AUTHORIZED TO ADAPT | cloud-enum package |
| `edr_blocker-main` | EDR telemetry interference | 1 | 5 | AUTHORIZED TO ADAPT | evasion/EDR package |
| `jiaoxunzhixing-main` | website checks, sensitive-data protection, guided scanning | 3 | 3 | AUTHORIZED TO ADAPT | site-inspection package |
| `pentest-harness-main` | selection UI, provider setup, process lifecycle, jobs, permissions, plans, adapters | 5 | 2 | AUTHORIZED TO ADAPT | guided provider setup and CLI adapter packages |
| `Privesc-master` | privilege escalation detection | 1 | 5 | AUTHORIZED TO ADAPT | privilege-escalation package |
| `PrivescCheck-master` | Windows privilege assessment and report format | 2 | 4 | AUTHORIZED TO ADAPT | privilege-escalation package |
| `PrivKit-main` | BOF-based Windows privilege checks | 1 | 5 | AUTHORIZED TO ADAPT | privilege-escalation package |
| `pstack` | agent skills, workflows, iteration patterns | 3 | 4 | AUTHORIZED TO ADAPT | skills and workflow package |
| `rea-main` | local reverse-engineering CLI/MCP and evidence provenance | 3 | 3 | AUTHORIZED TO ADAPT | REA MCP design |
| `Sandbox_Detector-main` | sandbox and VM detection | 1 | 5 | AUTHORIZED TO ADAPT | sandbox/payload package |
| `ScareCrow-main` | payload generation and EDR evasion | 1 | 5 | AUTHORIZED TO ADAPT | sandbox/payload package |
| `ScopeSentry-main` | asset discovery, plugins, distributed nodes | 3 | 4 | AUTHORIZED TO ADAPT | asset-sync design |
| `scopeweaver-dev` | FORGE derivative orchestration and ScopeSentry sync | 4 | 4 | AUTHORIZED TO ADAPT | asset-sync design |
| `src-6k-skill` | large attack skill and rule library | 2 | 5 | AUTHORIZED TO ADAPT | skills and rules package |
| `strix-main` | automated application security testing | 3 | 4 | AUTHORIZED TO ADAPT | product workflow package |

## Corpus classification (informational)

The four document collections hold 1126 files. The numbers come from the 2026-10-21 file and format scan, not a full content pass.

| Collection | Files | Main formats | Broad content |
|---|---:|---|---|
| `02` | 131 | 105 PDF, 21 DOCX | security education, defensive guidance, vulnerability discussion, some named reports |
| `03` | 370 | 197 DOCX, 92 DOC, 62 PDF | real vulnerability submissions and attack notes with named organizations |
| `04` | 157 | 152 PDF, 5 Markdown | education and vendor reports with a few PoCs |
| `05` | 468 | 314 PDF, 75 DOCX, 54 DOC | SRC training, reports, checklists, dictionaries, attack technique categories |

The corpus is available for extraction into models, search indexes, test fixtures, and business data under the reference policy. Extraction runs through `scripts/` and writes generated output to `extract/`, which stays out of version control.

## Work packages

Each capability starts as a design note plus one bounded slice plus tests. The note records scope, threat model, data retention, and test matrix before code lands.

- **Tunnel.** Design note plus a self-authored Go TCP/UDP relay over the authenticated WebSocket endpoint, a client relay, and a worker-bound `tunnel` tool. JWT auth and a per-task stream cap are the controls. Disabled by default. No code copied from `chisel-master`.
- **Autonomy.** `docs/cairn-autonomy.md` records the Cairn blackboard mapping. The first slice adds open goals minted from coverage gaps and findings, target auto-add, and activity records for both. No approval gate anywhere; a valid operator session is the gate.
- **Cloud enumeration.** `docs/cloud-enum.md` extends the shipped AWS design. Azure and GCP adapters use the existing external-CLI pattern, sealed credentials from settings, three-state readiness probes, bounded output, and context cancellation that kills the process tree.
- **Evasion/EDR.** `docs/evasion-edr.md` covers deterministic task-bound recipes for telemetry suppression and EDR interference, with explicit preconditions, bounded timeouts, and no LLM calls. Never global.
- **Sandbox/payload.** `docs/sandbox-payload.md` covers deterministic sandbox probes plus template-based payload assembly with size and format bounds. Task-bound and activity-recorded.
- **Site inspection.** `docs/site-inspection.md` covers sensitive-data checks and guided scanning as task-bound recipes plus a worker-bound `site_inspect` tool. Results flow into findings with provenance.
- **Auth, provider setup, CLI adapters.** Keep the 2026-10-21 design: simplify first-run auth, extend the existing profile model with a guided setup, and treat local coding-agent CLIs as a distinct provider type with explicit lifecycle, cancellation, and failure semantics.

## Verification posture

Each package carries focused tests for its own failure modes, plus a manual check on the real surface. Capabilities that run against a target stay task-bound, bounded, cancellable, and recorded in activity. Adaptation keeps implementation self-authored where that is cleaner than copying reference code.
