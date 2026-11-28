# FORGE Integration Design: Cairn Scheduling Adapter (Phase 5)

Status: design record only. Implementation requires explicit item-by-item owner approval.

Cairn is a reference for state-space search, scheduling, and agent orchestration. It
must not replace FORGE's engine, planner, bindings, failover, or approval system.
Because Cairn is AGPL-3.0, this record permits behavioral study only; no code may be
copied without an explicit approval that retains the original LICENSE and NOTICE.

## Candidate design

1. Persist planning ledgers in the existing exploration graph and PostgreSQL tables so
   multi-turn plans can be replayed and resumed.
2. Add an optional priority-scoring hook for frontier ordering while preserving the
   current scheduler as the default.
3. Keep decisions auditable, bounded by existing scope and approval controls, and
   disable the adapter by default.

Any approved implementation needs deterministic replay tests, cancellation handling,
no new target traffic, and a rollback path to current scheduling behavior.
