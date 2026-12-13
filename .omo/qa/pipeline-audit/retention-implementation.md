# Retention minimization implementation evidence (RM-01..RM-05)

Date: 2026-12-13. Plan: `.omo/plans/forge-retention-minimization-2026-12-13.md`.
Decision record: `.omo/qa/pipeline-audit/retention-trace.md` (D-01).
Base: `ec058701` plus the already-committed selfscan unit `dcf7bdd0`
(the five selfscan files named in the task were frozen: no retention commit
touches them; verified with `git diff --name-only dcf7bdd0..HEAD`).

Commits (one per acceptance unit):

- `7fa0414a` test(retention): RM-01 failing-first contract tests
- `1e071648` feat(retention): RM-02 24h transient purge, 7d stale deliveries
- `52cc98bd` feat(retention): RM-03 compact metadata scrubs
- `e8f9985b` feat(retention): RM-04 archive minimization + sealed protection
- RM-05 commit: this evidence file, finding-traffic test contract update,
  STATE ledger + digest

## Exact retention semantics implemented

- Transient (purge in bounded 1000-row batches at the existing hourly
  notifier caller): `server_logs`, `guard_audit_records`, terminal
  notification deliveries/events, deleted channel tombstones — older than
  24h (`db.TransientRetention`), aggregate counts logged only.
- Pending/sending notification deliveries, their events, and their deleted
  channels are protected until the deliberate stale cutoff of 7 days total
  age (`db.StaleDeliveryRetention`); a stale delivery is purged together
  with its parent event/channel in the same bounded run.
- `task_attempt_outcomes`: rows retained indefinitely; `detail` set empty
  for rows older than 24h (bounded, idempotent — second run scrubs 0).
  Task/iteration/phase/recipe/outcome/timestamp are untouched. The one raw
  error writer now records the stable code `queue_archive_failed`.
- `task_phases`: rows retained indefinitely; `blocked_reason` and
  `evidence` emptied only for phases older than 24h whose task status is
  terminal (`done`/`failed`/`timeout`). Created/running/paused tasks are
  never scrubbed. Phase/status/attempts/timestamps untouched.
- Sealed exfil artifacts (`<evidence>/exfil/blobs/<2>/<sha256>.bin` +
  `index.jsonl`) are outside every retention traversal: DB purge does not
  touch the filesystem, and evidence GC walks only `<root>/blobs` and
  `<root>/.staging`. Blob and index carry only sealed bytes, SHA-256, key
  ID, channel, size, artifact ID — never plaintext or key material.
- New task archives do not copy `llm_records`, `cli_attempts`,
  `traffic_evidence_snapshots`, or `finding_traffic_bindings`; activity
  rows keep only timeline columns (empty metadata object, no
  summary/detail). The archive worker no longer exports raw traffic hosts
  and no longer stages raw session transcripts. Compact metering
  (`llm_usage`, `skill_usage`, `tool_usage`), findings, graph, scope, and
  task-dir workspace files remain. Legacy archives still restore through
  the unchanged reader paths. Existing archives were not rewritten or
  deleted; they remain legacy data pending a separate operator decision.
- No automatic recipe skipping was added: `task_attempt_outcomes` is
  historical metadata only, exactly as the plan requires.

## Verification (sanitized: commands + exit codes only)

Host-to-container-IP TCP is broken by the known O-01 condition, so
`./scripts/test-with-pg.sh` from the host dials the Postgres container IP
and times out (attempted in RM-02: exit 124 after connect timeouts, tests
skipped by the ping guard — not counted as a pass). DB-backed suites were
therefore executed in-network against a recreated disposable `forge_test`
database (same helper semantics as test-with-pg.sh; DSN never printed):

- RM-01 red: `go vet ./db` — exit 1, `undefined: TransientRetention`.
- RM-03 red: `go vet ./db` — exit 1, `stats.AttemptDetailsScrubbed undefined`.
- RM-02: `go vet ./db ./server` — exit 0. `./scripts/test-clean-env.sh ./db
  -run 'TestPurge(RetainedRecords|StuckNotificationDeliveries)'` — exit 0
  (DB tests skip without DSN by design). In-network same tests — exit 0:
  boundary (23h kept / 25h purged, pending-at-25h kept), preserved-active,
  and stuck-delivery tests PASS.
- RM-03: in-network retention tests including
  `TestPurgeRetainedRecordsScrubsCompactMetadata` — exit 0 (secret-shaped
  detail gone after cutoff, metadata intact, terminal-only phase scrub,
  second run scrubs 0).
- RM-04: `go vet ./db ./server` — exit 0. In-network `TestTaskArchive*`
  (db and server), `TestExfil*` including sealed-artifact survival,
  stored-key recovery, wrong-key rejection, and archive sentinel absence —
  exit 0.
- RM-05 final battery:
  - `git diff --check` — exit 0
  - `go vet ./db ./server` — exit 0
  - `go build ./cmd/forge` — exit 0
  - In-network full `./db` suite — exit 0 (77s).
  - In-network full `./server` suite — exit 1 with exactly one failure:
    `TestOutcomeGuards` fails inside the golang container because
    `git ls-files` exits 128 on the mounted tree (ownership artifact,
    previously recorded in STATE T-16). The same test passes on the host:
    `./scripts/test-clean-env.sh ./server -run TestOutcomeGuards` — exit 0.
    The finding-traffic archive test was updated to the RM-04 contract
    (traffic rows are raw material, not sealed exfil) and passes.
  - `./scripts/test-with-pg.sh ./db ./server` — blocked by O-01 as above
    (host cannot dial the container IP); the in-network runs are the
    executed equivalent against disposable `forge_test`. Not claimed as a
    host-script pass.

## 23h vs 25h and protection checks (from test assertions)

- 23h server_log/guard/terminal-notification rows retained; 25h rows purged;
  notification stats exactly 1 delivery / 1 event / 1 tombstone for the
  purged trio.
- 25h pending delivery + event + deleted channel retained; >7d stale
  pending delivery purged with its parents.
- 25h attempt detail scrubbed (secret-shaped fixture unreadable after run),
  blank row unchanged, 23h detail kept; recipe/outcome query metadata intact.
- Terminal phase 25h scrubbed to empty blocked_reason and `[]` evidence;
  created/running/paused phases byte-unchanged; repeat purge scrubs 0.
- Sealed blob + index byte-identical after DB purge and evidence Collect;
  plaintext and key material absent from both files; archive snapshot
  contains no sentinel, no plaintext, and no sealed-blob hash.

## Remaining limitations

- Pre-existing archives still contain raw payloads; rewriting or deleting
  them needs a separate operator-approved migration decision (not done).
- Task-dir workspace files still stage into archives by design (task
  artifacts, not a listed raw class); raw transcripts no longer do.
- Host-side `test-with-pg.sh` and the full clean-env server suite remain
  blocked by O-01 (container-IP dial timeout / disposable-DB ping retries)
  until the operator-gated network decision lands; in-network execution
  covered the same suites against disposable databases.
- A `go.mod`/`go.sum` modification produced by the ad-hoc in-network
  runner's `-mod=mod` flag was reverted before RM-05; final tree contains
  only retention changes plus the frozen pre-existing selfscan unit.
