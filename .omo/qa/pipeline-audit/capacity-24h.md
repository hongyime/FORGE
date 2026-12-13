# T-10 capacity measurement (F-12)

Date: 2026-12-13. Window available: current DB volume created
2026-12-12T14:37Z; tasks exist only from 2026-12-13T01:30:32Z.

Snapshot (read-only, 2026-12-13):
- feed/targets.txt lines: 1185
- tasks total: 8 (task_phases: 39, findings: 26)
- campaign_work_items: done=4, leased=4, pending=0 at snapshot

## Verdict
Not enough data: fewer than 24h of normal completed work and only 8 tasks
exist. No change made to FORGE_AUTOPILOT_MAX_ACTIVE_TARGETS, fanout slots,
memory reserve, or feed cap. Recompute after >=24h of post-T-01..T-04 normal
operation using: pending campaign rows, completion duration p50/p95 from
tasks.completed_at-created_at, terminal outcome counts, and backlog slope
(feed lines + pending rows over time). Proposed cap must derive from
measured p95 worker memory; none is proposed here.
