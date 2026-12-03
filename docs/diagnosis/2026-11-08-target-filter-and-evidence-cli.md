# Diagnosis: Target admission, evidence completion, and CLI readiness gaps

Date: 2026-11-08 | Repo: /home/bryan/Projects/forge | Status: CONFIRMED

## Symptom Contract

- Expected: only valid domains/IPs enter `feed/targets.txt`; legitimate domains and IPs remain accepted. Scan execution should be provable from persisted execution evidence. Findings should retain collected evidence, copied artifacts, reproducible manual steps, and a generated report. Installed local CLIs should be correctly classified as supported, authenticated, quota-limited, or unavailable.
- Observed: `feed/targets.txt` contains non-domain strings such as `console.log`, `time.time`, `el-tag.is`, and `el-input.is`; recent tasks were created for several as `root_domain` recon jobs. Tool availability was verified, but no persisted activity records were found with direct `nuclei`, `ffuf`, `nmap`, or `masscan` names. The database contains findings and report-capable code, but aggregate counts alone do not prove every task completed evidence collection and report generation. CLI readiness differs by adapter and mount/auth behavior.
- Scope: live campaign feed, persisted task/finding/report data, and CLI fallback readiness in the Docker deployment.
- Repro: inspect `feed/targets.txt`, query recent tasks/assets/findings, inspect tool/activity records, and run each CLI readiness probe inside `forge-forge-1`.

## Evidence

1. `server/intake.go:43-77` validates domains/IPs for the HTTP intake endpoint, but `server/feed_class.go:105-148` classifies ordinary feed items as inventory and then calls `enqueueFeedTargets` without applying `normalizeIntakeTarget` to items whose `Kind` is already set.
2. The live feed currently contains 7,884 unique non-empty entries. Recent task rows include `console.log`, `time.time`, `el-tag--plain.el`, and similar values as `root_domain` recon targets (`tasks` query, 2026-11-08).
3. Asset totals include 802 `root_domain`, 1,070 `subdomain`, 1,102 `endpoint`, 607 `service`, 176 `ip`, and 40 `app` records. The `app` type is a web/application asset classification in the current schema; it is not evidence that APK or IPA mobile packages were processed.
4. The host/container has `nuclei`, `ffuf`, `masscan`, and `nmap`, but activity/tool records queried by tool name showed `HTTP`/`http_posture` and passive connectors; no direct persisted `nuclei`, `ffuf`, `nmap`, or `masscan` activity names were found. Availability and execution are therefore currently conflated in the operational summary.
5. `server/typed_report.go:20-110` deterministically writes `data/tasks/<id>/report.md` and `report.html`, populates missing finding reports, and explicitly proceeds with zero findings. This proves the report mechanism exists, not that every historical task reached `PhaseReport`.
6. The live database has 448 tasks (313 done, 17 running, 118 created), 1,269 findings (1,222 pending, 28 fixed, 19 false-positive), 1,821 done task phases, 16 blocked phases, and 11,813 recorded tool-usage rows. These totals do not establish per-task evidence/report completeness without a task-by-task phase/artifact audit.
7. CLI adapters are registered in `agent/cli/spec.go` for `codex`, `claude`, `gemini`, `opencode`, `pi`, `agy`, `copilot`, and `kiro-cli`; `codex` uses a dedicated session-aware provider while the others use the stateless text path.
8. Inside the running container: Codex is installed and `codex login status` reports logged in; AgY is installed but reports sign-in required; OpenCode is installed but its auth check fails on a read-only log path; Copilot is installed but the readiness path requires `gh`, which is absent; Claude and Kiro are installed but are not currently authenticated/verified in Forge profiles. `arkcli` is installed but is not a Forge adapter.

## Root Cause

There are three separate issues. Feed admission validates explicit intake requests but does not enforce the same domain/IP normalization at the feed enqueue boundary when a preassigned kind is present, allowing polluted discovery/feed values to become `root_domain` work. Operational records currently do not provide a direct proof view that a named scanner executed and that its artifacts were copied into the task workspace. Finally, CLI readiness is adapter-specific and the current Docker mounts/auth probes expose executable presence but not uniformly writable runtime state or required companion tools.

## Why It Was Not Obvious

The explicit intake path has a correct-looking validator and feed classification has a provenance policy, so the gap is hidden in the alternate feed path. Asset type `app` is also easy to misread as mobile-app support even though the schema is an application/web asset inventory. The report implementation and phase tests demonstrate intended behavior, but historical aggregate counts are not the same as a completed per-task audit.

## Fix Options

| Option | Changes | Risk | Recommendation |
|---|---|---|---|
| Validate only at HTTP intake | Keep current feed path | Pollution continues | Rejected |
| Validate every feed item before lease/enqueue and quarantine invalid rows | Reuse `normalizeIntakeTarget`; preserve valid domains/IPs; record hashed drop reason | Low; may stop already-polluted future work | Implement |
| Add execution manifest/audit fields and task-level completeness endpoint/report | Record command/tool, exit status, artifact hashes, evidence/report paths and phase completion | Medium schema/API scope | Implement minimally, then audit historical tasks |
| Treat CLI presence as ready | Faster but unsafe and inaccurate | High operational ambiguity | Rejected |
| Add adapter-specific remediation and writable runtime/cache mounts | Correctly distinguish logged-in, quota-limited, missing companion tool, and runtime failure | Low/medium; credentials remain read-only | Implement per adapter |

## Verification Plan

1. Add focused feed tests for polluted discovery strings, valid domains, IPv4/IPv6, URLs, and already-kind-tagged items.
2. Run a dry-run feed validation against the current file and report rejected/quarantined entries without deleting the original feed.
3. Add a scanner execution proof path and run bounded, authorized probes against a known valid target; verify command identity, exit status, output artifact, SHA-256, and task evidence/report linkage.
4. Audit representative done/running/created tasks for phase rows, evidence workspace, report artifacts, and findings with reproducible reports.
5. Re-probe AgY, OpenCode, Copilot, Kiro, and Codex inside the container after targeted runtime fixes; preserve NordVPN/Tailscale/RDP state.

## Recurrence Guard

Make `normalizeIntakeTarget` the single admission gate for every live-target enqueue path. Add invariants that no `root_domain` task can be created from a value rejected by normalization, and that a completed report phase must reference report artifacts and evidence coverage. Keep CLI readiness tests for authentication, quota exhaustion, companion-tool absence, read-only runtime paths, and cancellation.
