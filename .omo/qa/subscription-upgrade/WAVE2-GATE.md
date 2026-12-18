# Wave 2 gate

Date: 2026-12-18.

## Completed tasks

W2-02, W2-03, W2-04, W2-05, W2-06, W2-07 (W2-01 delivered 2026-12-16).
Individual evidence: `W2-02.md`, `W2-03.md`, `W2-04-W2-07.md`, `W2-05.md`, `W2-06.md`.

## Test evidence

Full DB-backed suite (`./scripts/test-with-pg.sh -count=1`, final run):
```
ok  forge/db          42.832s
ok  forge/agent        3.009s
ok  forge/server     216.419s
ok  forge/evidence     1.476s
ok  forge/traffic      6.554s
ok  forge/cmd/forge-work 0.731s
```
One earlier full-suite run failed `TestCronJobRunnerCASRace`; it passes in isolation and in the re-runs, and touches no changed code - recorded as a load-related flake, not a regression.

## Codex review (wave diff `fa72f519..4f0bbc5e`)

`codex exec --sandbox read-only`: **REVISE**, 5 findings. Fix commit `5925a7de`.

1. **H - pool leasing bypassed when unseeded/exhausted** -> **FIXED**: `AcquireModel` now distinguishes an empty pool (configured model) from an exhausted one (`ErrModelPoolExhausted`), which the adapter turns into `ErrQuotaExhausted` without running a turn; pool wiring restricted to OpenCode profiles; `TestTextPoolExhaustedIsQuota` plus a parallel-acquire DB test.
2. **H - catalog seeding could erase active leases** -> **FIXED**: `SeedModelPool` only deletes delisted rows whose lease and cooldown have expired. The sync stays in the discover handler **with reason**: it is the only place the model catalog exists, it is now non-destructive for active state, and a dedicated sync endpoint would add API surface with no UI consumer.
3. **M - Kiro mount lacked WAL sidecars** -> **FIXED**: the optional compose file binds the directory read-only, and `mirrorDirContents` copies `.sqlite3` sidecars instead of symlinking them into the read-only source. `-shm` is intentionally not copied by the snapshot reader: SQLite rebuilds it from the copied WAL, proven by `TestReadKiroAuthStoreSeesCommittedWALContent` with a live writer.
4. **M - broker readiness accepted a regular file** -> **FIXED**: `socketExists` requires a real Unix socket (symlinks followed to their target); tests now use real sockets plus regular-file/symlink negative cases.
5. **M - missing concurrency and crash coverage** -> **FIXED**: parallel acquires from separate DB connections behind a start barrier (exclusive leases + exhausted sentinel asserted) and a crashed, unreleased lease recovered after a reopen with fencing. The "Kiro dispatch" part is **dismissed with reason**: the direct store is a readiness/identity signal; dispatch remains broker-owned by design (BRK-1c), so there is no direct dispatch path to test.

## Re-review (`4f0bbc5e..HEAD`)

`codex exec --sandbox read-only`: **REVISE**, 3 findings (M compose sidecar mirror, M test barrier/exhaustion assertion, L broker negative cases) - all **FIXED** in the follow-up commit; the SQLite sidecar mirror, the barrier+`ErrModelPoolExhausted` assertion and the regular-file/symlink broker cases are now covered. Codex confirmed statically that the seed predicate preserves unexpired leases and cooldowns and that `socketExists` rejects non-socket targets; it could not run Go tests in its read-only sandbox.

## Verdict

Wave 2 gate: **PASS** (all findings fixed or dismissed with a written reason; full suite green).
