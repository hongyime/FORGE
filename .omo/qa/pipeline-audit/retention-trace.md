# T-09 retention trace (F-07/F-08)

Date: 2026-12-13. Method: code search + live read-only counts + volume
identity. No production rows modified; no disposable-DB sentinel recreation
was performed because the volume-identity check below is decisive for the
storage hypothesis.

## Every delete path found
- `db/retention.go` `PurgeRetainedRecords`: bounded batches (1000) for
  server_logs, guard_audit_records, notification deliveries/events,
  channel tombstones. Only caller: `server/notifier.go:153` passes
  `now - 7 days`, at most hourly. Cannot delete records younger than 7 days.
- Task deletion: API/user-initiated `DeleteTask` (db/tasks.go), archive
  restore path, and the operator-run `forge-work repair-pipeline` CLI
  (deletes only never-started disposable duplicates with no phases/findings/
  evidence, behind explicit predicates). No background task-history purge.
- No TRUNCATE/DROP against application tables in runtime code paths
  (TRUNCATE appears only in the SQL safety classifier patterns).

## Storage identity (live, read-only)
- Volume `forge_forge-pgdata` CreatedAt: 2026-12-12T22:37:04+08:00.
- Postgres container created: 2026-12-12T14:37:04Z (same instant).
- Earliest task created_at in current DB: 2026-12-13T01:30:32Z (after the
  operator VPN fix described in the plan audit baseline).
- server_logs: 17,736 rows, oldest 2026-12-12T16:29:21Z.

## Classification
`storage/database changed` for any history predating 2026-12-12T14:37Z: no
older data can exist in this volume. In-code removal of <7-day records was
NOT found; "disappears after 30 minutes" was not reproduced by any code path
above. Whether a prior volume was deleted/replaced on 2026-12-12 is an
operator-action question, not provable from the repository.

## D-01 recommendation (operator decision, not taken by agent)
Option 1 (retention expected): keep the 7-day purge as-is; protect the
named volume across deploys (deploy script never recreates it). No code
change selected. Options 2/3 require an operator-recorded policy first.
