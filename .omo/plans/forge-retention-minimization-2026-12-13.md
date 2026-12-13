# FORGE minimal-retention implementation plan

Date: 2026-12-13
Policy owner: Bryan (operator)
Status: approved policy; implementation has not started.

## Decision

Keep the least data needed for useful future work. The retention job must never
delete an actual exfiltrated artifact.

| Class | Exact current location / form | Policy |
|---|---|---|
| Transient operational logs | server_logs, guard_audit_records, notification delivery/event rows, deleted notification-channel tombstones | Purge after 24 hours, in the existing bounded batches. Active notification deliveries remain protected until stale; never delete a pending/sending delivery just because it is one day old. |
| Reuse metadata | task_attempt_outcomes: task/iteration, phase, recipe ID, outcome, timestamp | Retain indefinitely. detail is not reuse metadata and must be blanked after 24 hours; it can contain an error string. |
| Phase progress | task_phases: phase, status, attempts | Retain indefinitely. Do not retain blocked_reason or JSON evidence after a task is terminal and 24 hours old. Never scrub an active (created, running, or paused) task. |
| Explicit exfiltrated artifact | sealed blob under EvidenceDir/exfil/blobs and its index.jsonl record | Retain indefinitely. No generic purge, task deletion, archive cleanup, or database cleanup may traverse this directory or delete its index. Preserve only sealed bytes, SHA-256, key ID, channel, size, and artifact ID; never retain plaintext or a key in the index. |
| Raw execution material | activity detail/metadata, llm_records, cli_attempts, tactical-state input/output/evidence, finding text/traffic snapshots, and task archives containing those rows | Not an approved permanent store. Do not add a broad purge until every active-reader and archive path has been mapped. New archives must not extend the lifetime of these raw fields. Existing archives are not deleted by this work. |

task_attempt_outcomes preserves what was tried and its result. It does not
authorize an automatic global skip-this-technique rule: it has no normalized
asset/target and an automatic skip could hide a changed target. A later dedupe
feature needs an approved key such as authorized asset fingerprint plus recipe
ID plus recipe/evidence version, and a defined expiry.

## Scope and safety boundaries

- Do not delete or decrypt a production artifact, alter targets, or make a
  storage/network change while implementing this plan.
- Do not use task_archives as the permanent exfil store: today an archive
  packages raw activity, LLM, CLI, finding, and traffic rows as well as compact
  metadata.
- Do not change rows for active tasks. Terminal means done, failed, or timeout;
  archived/deleted task paths require their own explicit review.
- Do not call raw finding evidence, traffic snapshots, or an evidence manifest
  an exfil artifact merely because its name says evidence. The protected class
  is only the sealed exfil blob plus its index record.
- Preserve the existing 1,000-row bound per SQL operation. Each maintenance run
  must be idempotent and safe to repeat.

## Implementation tickets

### RM-01 — Lock the approved transient and reuse-data contract in tests

Files: db/retention_test.go, db/retention_stuck_test.go, and one new focused
DB-backed test file only if the existing files become unclear.

1. Create rows aged 23 hours and 25 hours for server_logs and
   guard_audit_records. Run retention with a 24-hour cutoff. Assert the
   23-hour rows remain and only the 25-hour rows are removed.
2. Repeat for a terminal notification delivery/event/deleted channel. Assert
   all three are removed at 25 hours and the returned per-class counters match
   exactly.
3. Create pending and sending deliveries/events/channels older than 25 hours.
   Assert they remain until the explicit stale-delivery cutoff; create a row
   older than that cutoff and assert it is purged with its parent rows.
4. Seed two task_attempt_outcomes aged 25 hours: one with a deliberately
   secret-shaped detail, one already blank. Assert phase, recipe ID, outcome,
   timestamp, and row count remain, while detail is blank for both.
5. Seed terminal and active tasks with old task_phases records containing
   unique blocked_reason and evidence sentinels. Assert only the terminal row
   is scrubbed; its phase/status/attempts survive. Assert no active row changes.
6. Every fixture must be owned by the disposable test task/database and clean
   itself up. The tests must not create a filesystem artifact or hit a network.

The tests in steps 1–5 must fail before implementation: current retention is
seven days and does not scrub compact outcome/phase rows.

### RM-02 — Make existing transient retention one day, without breaking sends

Files: db/retention.go, server/notifier.go only if its caller needs a renamed
constant, and RM-01 tests.

1. Replace the ambiguous seven-day constant with one named for transient
   retention and set it to 24 hours. Use the same cutoff at the only scheduled
   caller, Notifier.purgeRetention.
2. Keep the current SQL batch shape: ORDER BY id LIMIT n inside each deletion.
   Do not introduce a background worker, cron, config flag, or new table.
3. Keep pending/sending notification deliveries from being deleted while they
   can still be delivered. Recompute the stale-delivery cutoff from the new
   transient period and state that exact value in the test; do not silently
   delete an active delivery at its first birthday.
4. Preserve the retention log's aggregate-only output. It may contain row
   counts, never messages, commands, targets, or artifact identifiers.

Acceptance:

    ./scripts/test-with-pg.sh ./db -run 'TestPurge(RetainedRecords|StuckNotificationDeliveries)'
    go test ./db -run 'TestPurge(RetainedRecords|StuckNotificationDeliveries)' -count=1

### RM-03 — Retain only compact phase/technique outcomes

Files: db/retention.go, db/retention_test.go, and the narrowly relevant writer
tests/callers found by searching recordAttempt and InsertAttemptOutcome.

1. Add a bounded, idempotent scrub operation for task_attempt_outcomes older
   than the 24-hour cutoff: set only non-empty detail to empty; do not delete
   the row or alter task ID, iteration, phase, recipe ID, outcome, or created
   time.
2. Add a separate bounded scrub operation for old task_phases joined to a
   terminal task. Set only blocked_reason empty and evidence empty; leave
   phase/status/attempts/timestamps intact. A created, running, or paused task
   is ineligible even if old.
3. Audit every recordAttempt caller. Replace a raw error passed as detail with
   a stable, non-sensitive reason code before it can be retained. Do not change
   recipe IDs, outcomes, or execution behavior.
4. Extend RetentionStats and its single aggregate log line with scrub counts,
   not values. Test the counts and repeat-run result: the second run is zero.

Acceptance also asserts that a known secret-shaped string cannot be read from
either retained table after the cutoff, while the recipe/outcome query still
returns expected metadata.

### RM-04 — Protect sealed exfil artifacts and stop archive amplification

Files: server/exfil_landing.go, server/exfil_test.go, db/task_archives.go,
db/task_archives_test.go, and the archive package writer/reader tests that
enumerate its tables.

1. Add a regression test that creates a sealed test artifact through
   ExfilEngine.Transfer, then runs every retention entry point against a
   disposable DB and test-private evidence root. Assert the blob and index line
   remain byte-for-byte identical; assert the plaintext and key material occur
   in neither file.
2. Enumerate every row currently copied into a new task archive. Remove raw
   LLM/CLI/activity/tactical/traffic payloads from newly written archives, or
   reduce them to the approved compact fields only. Do not remove findings or
   artifacts unless a test proves they are not the sealed exfil artifact.
3. Add an archive fixture with sentinel raw transcript text and a sealed exfil
   blob outside the archive root. Assert a new archive contains neither raw
   transcript nor plaintext, while the sealed blob is untouched and is not
   copied as a duplicate.
4. Do not rewrite, delete, or claim to sanitize existing archives. Record them
   as legacy data requiring a separately approved migration/deletion decision.
5. Verify the artifact key recovery procedure with a synthetic key and a
   restart-style read test. The key stays outside the evidence directory and
   is never printed; a blob that cannot be opened with the approved recovery
   key is not a valid kept-forever artifact.

This ticket is intentionally separate from RM-02/RM-03: archive format and
evidence recovery have a much larger blast radius than log retention.

### RM-05 — Final verification and policy evidence

Files: .omo/qa/pipeline-audit/retention-implementation.md, changed tests,
.agents/STATE.md, and policy/protected-files.sha256.

1. Record exact commands, exit codes, and sanitized per-class before/after
   counts from a disposable database. Never put an artifact ID, target,
   credential, raw command, log, or detail text in the QA record.
2. Run:

    git diff --check
    go vet ./db ./server
    ./scripts/test-clean-env.sh ./db ./server
    ./scripts/test-with-pg.sh ./db ./server
    go build ./cmd/forge

3. Verify a 25-hour transient row is purged, a 23-hour row is retained, active
   notification and task state are untouched, compact phase/recipe/outcome
   metadata remains, and the sealed test artifact remains recoverable.
4. Review the final diff for accidental retention expansion: no new export,
   endpoint, archive copy, unbounded job, plaintext artifact, or key logging.

## Out of scope / explicit follow-up

The policy is selected, but raw activity, LLM/CLI records, tactical JSON,
finding text, and traffic snapshots require a reader-by-reader map before a
destructive cleanup is authorized. Their current archive behavior is why this
plan does not call them transient by assumption. Storage monitoring/backup for
indefinitely retained artifacts is an operator deployment concern; this plan
must alert or fail safely before it deletes a protected artifact, but it must
not silently impose a quota that discards one.
