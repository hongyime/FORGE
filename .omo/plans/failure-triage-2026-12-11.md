# Failure triage — spec and execution plan (2026-12-11)

Status: COMPLETED 2026-12-12. All tickets implemented, tested, pushed, and
deployed (see "Completion record" at the end).
Base SHA at triage: `be91f0b2` (feat(selfscan): add opt-in SYN and UDP probe modes).
Reproduced at this SHA on 2026-12-11 in the operator workspace:
`TestMITREMappingCoversCVERecipes` → exactly 529 `has no MITRE mapping` lines;
`TestOutcomeGuards/no_new_tool,_cve_recipe,_or_nuclei_template` → `has 830 files, want 296`.

Note on tracking: `.gitignore:153` (`.*`) ignores `.omo/`, so commit this file
with `git add -f .omo/plans/failure-triage-2026-12-11.md` (existing plans in
this directory were force-added the same way). Do not edit `.gitignore` for this.

## SPEC

### Problem

Five earlier failures/warnings were left untriaged. Two are hard test failures
with a shared root cause (tests read the generated runtime workspace instead of
the tracked corpus, and one frozen baseline never matched a pristine checkout),
one is unverified test-suite duration (timeouts with no output), one is
formatting debt, and the last bundles a live data-safety recovery wedge with a
high-severity Dependabot alert on a directly-used decoding library.

### Goals

1. Hermetic tests pass identically in a pristine checkout and in a populated
   operator workspace (generated recipes present on disk).
2. The DB-backed suite is either verified to completion (exit 0) within a
   stated budget, or its slow/hanging parts are named and fixed/split.
3. Formatting is gated over owned source only, green today.
4. One wedged task archive cannot disable the archive worker; no data is
   overwritten or deleted by recovery.
5. Dependabot alert #195 is closed by the fixed dependency version.

### Non-goals

- Deleting the 775 generated recipe files as a "fix" (the recipe sync cron and
  nuclei watcher regenerate into the same directory; see T1).
- Authoring MITRE mappings for generated recipes (unbounded, machine-generated set).
- Moving the generator output directory (runtime loader change; separate
  decision, only if T1/T2 prove insufficient).
- Formatting `references/` (read-only) or `server/webui/dist/` (generated embed).
- Rewriting or parallelising the DB-backed packages in `scripts/test-with-pg.sh`
  (they share one dropped/recreated `forge_test` database; `-p 1` is load-bearing).

### Invariants every ticket must preserve

- No test assertion is weakened to pass: T1/T2 change *which files* are
  enumerated (tracked corpus), never the per-file requirement.
- `references/` untouched; generated files under `skills/` stay gitignored.
- Each ticket lands as its own commit(s) per `AGENTS.md` checkpoints: append a
  goal entry to `.agents/STATE.md` and update its digest in
  `policy/protected-files.sha256` in the same commit; tree clean at exit.
- Verification evidence is recorded where the ticket ran (command + exit code),
  never "should pass".

### Triage summary

| ID  | Item                                              | Class                          | Priority |
|-----|---------------------------------------------------|--------------------------------|----------|
| T1  | `TestMITREMappingCoversCVERecipes` 529 failures   | Test reads generated workspace | P1       |
| T2  | `TestOutcomeGuards` CVE count 830 vs 296          | Stale frozen baseline + same root cause as T1 | P1 |
| T3  | Hermetic server suite 300s / pg suite 600s kills  | Unmeasured duration, not (yet) a hang | P2 |
| T4  | `gofmt -l` debt (218 raw, 27 owned)               | Mechanical                     | P3       |
| T5a | Task-archive recovery wedge disables worker       | Data-safety / availability     | P1       |
| T5b | Dependabot #195 klauspost/compress CVE-2026-116591| Security, direct dependency    | P1       |

Execution order: T5b → T4 → T1+T2 (one review unit, shared enumeration pattern)
→ T5a (design-sensitive) → T3 (measures on the cleaned tree).

---

## T1 — MITRE mapping test enumerates generated recipes

### Evidence

- `agent/mitre_mapping_test.go:20` reads every `*.yaml` in
  `skills/cve-recipes/recipes/` from disk; `:47` fails per unmapped recipe ID.
- On disk now: 830 files. Git-tracked: 55 (`git ls-files skills/cve-recipes/recipes`:
  50 seeded `cve-*.yaml` + 5 `lolbin-*.yaml`). Extra 775 are generated and
  gitignored (`.gitignore:183` `skills/`; the 55 tracked files were force-added).
- `agent/mitre_technique_map.json`: 255 entries, 214 with techniques. The seeded
  50 are mapped; generated recipes are not. 529 missing-mapping lines reproduced
  today, identical on `be91f0b2` and on base `3b8d9a2a` (per earlier report).
- Generators write into the same directory at runtime:
  `server/recipe_generator.go:21`, `server/nuclei_watcher.go:22`
  ("output: skills/cve-recipes/recipes"), driven by the recipe sync cron.

### Root cause

The test conflates two sets: the tracked seed corpus (the thing the mapping
must cover) and the runtime-generated workspace (whatever the live KEV/nuclei
feed produced locally). Any populated workspace fails; a pristine checkout passes.

### Fix (chosen)

Scope the enumeration to the tracked corpus:

1. In `agent/mitre_mapping_test.go`, replace `os.ReadDir(recipesDir)` with the
   tracked file list: `git -C <root> ls-files skills/cve-recipes/recipes`
   (root already derived at `:20` via `runtime.Caller`). Parse the same `id:`
   field, keep the technique-format check and the `count < 50` floor unchanged.
2. If `git` is unavailable or the directory is not a repo (tarball/module-cache
   context), `t.Skip` with the reason — CI always runs from a checkout, so
   coverage there is unconditional. A git/ls-files *execution* error inside a
   repo must fail, not skip.
3. No production code change. No mapping additions.

### Rejected alternatives

- Delete generated files locally: regenerates on next sync; CI-vs-local divergence remains.
- Add mappings for generated recipes: unbounded set, wrong owner (feed generator).
- Move generator output: touches runtime skill loading everywhere; revisit only
  if a future need requires the test to cover generated output (then the
  generator must emit a mapping stub at generation time — separate ticket).

### Acceptance

- `go test ./agent -run TestMITREMappingCoversCVERecipes -count=1` PASS in this
  populated workspace (830 files on disk) and in a pristine worktree
  (`git worktree add /tmp/forge-pristine HEAD`, same command there).
- Deliberately removing one seeded mapping makes the test fail again (mutation check).

---

## T2 — Outcome-guard CVE recipe count (830 vs frozen 296)

### Evidence

- `server/outcome_guards_test.go:25` freezes `guardCVERecipeFileCount = 296`;
  `:133-135` globs the on-disk directory.
- At the introducing commit `746ead91` the tracked tree already had **55** files
  (`git ls-tree -r 746ead91 skills/cve-recipes/recipes | wc -l` → 55): the
  constant never held on a pristine checkout. It matches a populated workspace
  at authoring time (296 generated+seeded files on that disk). The nuclei
  baseline (17) happens to equal both tracked and on-disk counts today
  (17 = 17) but is the same fragile pattern.
- Note the comment at `:17-23` already records one spec-vs-repo correction
  (nuclei-templates exists despite the spec text) — the 296 was measured, not derived.

### Root cause

Same generated-workspace conflation as T1, plus a baseline constant copied from
the author's populated disk instead of the tracked tree. The guard's *intent*
("this feature adds no CVE recipe") is about the tracked corpus, so the count
must be over tracked files.

### Fix (chosen)

1. Replace `filepath.Glob` counting at `outcome_guards_test.go:133-140` with
   tracked-file enumeration (`git ls-files`, same pattern as T1; repo root from
   the existing `referenceSkillsRepoRoot(t)` helper in
   `server/reference_skills_test.go:305` — no new helper needed).
2. Update baselines to the tracked truth: CVE recipes 55, nuclei templates 17.
   Keep the "a deliberate change updates the number in the same commit" comment.
3. Everything else in `TestOutcomeGuards` unchanged.

### Acceptance

- `go test ./server -run TestOutcomeGuards -count=1` PASS in populated workspace
  and pristine worktree (same two checks as T1).
- Adding a tracked dummy recipe file flips the guard to FAIL (mutation check),
  then remove it.

---

## T3 — Test-suite timeouts are unmeasured, not diagnosed

### Evidence

- Inner budgets already exist: both `scripts/test-with-pg.sh:39` and
  `scripts/test-clean-env.sh:12` run `go test -timeout 30m`. The kills at
  300s/600s were the *outer harness* budgets, with non-verbose output, so a
  slow-but-progressing run and a hung run are indistinguishable in the reports.
- Historical pkg times in `.agents/STATE.md` show `server` legitimately at
  90–230s per full run (`-p 1` serial). Focused reruns pass quickly (earlier report).
- CI `.github/workflows/build-and-test.yml:46` runs the full suite with no
  `timeout-minutes` on the go job (GitHub default 360m) — CI can neither hang
  visibly nor be claimed "verified" from a local kill.

### Root cause (hypotheses to confirm by measurement, in order)

1. Legitimate serial duration > harness budget (most likely, given history).
2. A specific test blocked on DB/network/VPN-gate (would show as one outlier).
3. Resource contention from `-p 1` + shared `forge_test` recreation.

### Fix (diagnose first, then the smallest applicable change)

1. Measure: `go test -json -count=1 ./server/ 2>&1 | tee /tmp/opencode/server-test.json`
   then extract per-test elapsed times (events with `"Elapsed"` on `pass`/`fail`,
   top 20). Repeat via `./scripts/test-with-pg.sh -count=1` for DB packages.
   Record the table in the ticket evidence. No code change before this table exists.
2. If all tests < 60s and total is merely long: raise/document the outer budget
   where the harness reads it, and set CI `timeout-minutes` on the go job to
   2× the measured p95 wall time (floor 60) so a future hang fails bounded with
   a `panic: test timed out` stack dump instead of a silent kill.
3. If a single test dominates (>60s): fix that test (bounded waits on the exact
   event, no sleeps), or split it out of the default suite behind the existing
   opt-in pattern. Changes scoped to the named test only.
4. Never report the DB-backed suite verified without a completed exit-0 run.

### Acceptance

- A recorded top-20 duration table for `server` and the pg-backed packages.
- One completed `./scripts/test-with-pg.sh -count=1` run, exit 0, wall time recorded.
- CI go job has an explicit `timeout-minutes`; `go test` invocations in scripts
  keep `-timeout` so hangs produce goroutine dumps.

---

## T4 — gofmt debt (owned source only)

### Evidence (2026-12-11, `be91f0b2`)

- `gofmt -l .` → 218 files, including read-only `references/` and generated
  `server/webui/dist/` — those are not ours to format and must never be gated.
- Owned, tracked Go files (`git ls-files '*.go'` minus `references/` and
  `server/webui`): **27 unformatted** — 18 under `server/` (matches the earlier
  report), 3 `catalog/`, 1 `cmd/forge-grader/`, 1 `internal/norma/compaction/`,
  4 `lab/dvwa/`. Changed selfscan/feed files are already clean.

### Fix (chosen)

1. Add `scripts/check-fmt.sh`: `gofmt -l` over `git ls-files '*.go'` excluding
   `references/` and `server/webui/`; exit 1 listing offenders. This is the
   only formatting gate.
2. One mechanical commit: `gofmt -w` the 27 files. Formatting-only diff —
   verify with `git diff -w` empty (whitespace-only) before committing.
3. Wire `scripts/check-fmt.sh` into `build-and-test.yml` go job next to the
   ASCII check (`:41-42`).

### Acceptance

- `scripts/check-fmt.sh` exits 0; deliberately unformatting one file makes it exit 1.
- `go build ./...` PASS; focused tests of touched packages PASS
  (`./catalog/... ./lab/... ./server -run TestOutcomeGuards`).

---

## T5a — Task-archive recovery wedge disables the whole worker

### Evidence

- Startup: `startTaskArchiveWorker` (`server/task_archives.go:36-59`) runs
  `RecoverTaskArchiveJobs`, then stage/restore/delete file recovery; **any**
  recovery error sets `recoveryFailed` and the worker never starts
  (`:56-58` "worker disabled because startup recovery is incomplete").
- Live incident: rollback refused with "archive rollback destination exists"
  for `/app/data/tasks/24412` (service stayed healthy; archiving stopped).
  Code: `taskArchiveFileStage.rollback()` (`server/task_archive_package.go:188-224`,
  error at `:203`) refuses to move a staged path back when the original source
  path exists again; `applyMoves` (`:162-186`) skips already-staged moves and
  the journal replay at `:100-115` retries the same conflicting state on every
  boot — the wedge is permanent until manually resolved.
- Existing coverage (`task_archive_package_test.go:182-259`) tests clean
  rollback and restore rollback, but not the both-sides-exist conflict.

### Root cause

Recovery is all-or-nothing and overwrite-averse in the worst combination: the
conflict is detected correctly (never clobber), but there is no safe terminal
state for the conflicted archive, so one job blocks all archiving forever,
loudly at startup and silently thereafter.

### Fix (chosen — per-archive isolation + quarantine, fail-closed per archive only)

1. In `rollback()` (`task_archive_package.go:202-208`): when both the staged
   path and the source path exist, quarantine instead of erroring the whole
   rollback — rename the staged path to a sibling
   `<staged>.conflict-<archiveID>` (never overwriting either side), continue
   with the remaining moves, and return a typed/sentinel error naming both
   paths and the quarantine location. The live source tree is never touched.
2. In the recovery drivers (`recoverTaskArchiveStages` / `...RestoreStages` /
   `...DeletePackages`): iterate per archive/staging root; a quarantined or
   failed archive is logged with its archive ID and that job is left for
   operator attention (DB state per `db.RecoverTaskArchiveJobs` semantics —
   read `db/task_archives.go:355+` before deciding the exact state), while
   other archives recover normally. Only a DB-reachability failure may still
   disable the worker.
3. `startTaskArchiveWorker`: start the worker when per-archive failures were
   isolated; keep the disable path only for failures that prevent any recovery.
4. Ops follow-up on the live host after deploy: verify task 24412's quarantine
   directory and job state by hand (recorded in the ticket evidence; this is
   not covered by unit tests).

### Acceptance

- New test: journal fixture with both staged payload and recreated source →
  rollback quarantines the staged copy, source bytes byte-identical afterwards,
  error names both paths; no file deleted or overwritten.
- New test: one wedged staging root + one healthy → healthy recovers, worker
  start path proceeds (assert via the recovery driver, not a booted server).
- Existing `TestTaskArchiveStageJournalRollsBackInterruptedMoves` and
  `TestTaskArchiveRestoreJournalRollsBackInterruptedInstall` still PASS;
  full `go test ./server -run TestTaskArchive -count=1` PASS.

---

## T5b — Dependabot #195: klauspost/compress CVE-2026-116591 (high)

### Evidence

- Alert #195 (open, the only open Dependabot alert at triage):
  `github.com/klauspost/compress` v1.20.1 → fixed in **v1.20.2**
  (GHSA-fpmh-frq8-7rj8, CWE-476-adjacent panic: crafted two-block zstd frame
  panics the decoder instead of returning an error).
- Direct dependency: `go.mod:16`. Used on untrusted input:
  `server/skill_zip.go:13` (uploaded skill zips) and
  `server/task_archive_package.go:19` (archive packages) both import
  `compress/zstd` — i.e. a crafted upload/archive can panic the process.

### Fix (chosen)

```sh
go get github.com/klauspost/compress@v1.20.2
go mod tidy
go list -m github.com/klauspost/compress   # must print v1.20.2
```

Do not hand-edit `sbom/forge.cdx.json` (regenerated by the sbom workflow).
Pushing to the default branch auto-closes the alert; verify via
`gh api repos/hongyime/forge/dependabot/alerts/195` after push. If the alert
is still open 7 days after the fixed version lands on main, check why
`.github/workflows/dependabot-auto-merge.yml` did not act — separate note, not
part of this fix.

### Acceptance

- `go.mod`/`go.sum` at v1.20.2; `go build ./...` PASS.
- `go test ./server -run 'TestTaskArchive|TestSkill' -count=1` PASS (the zstd paths).
- Alert #195 state = fixed/closed on GitHub (evidence: API response).

---

## Sequencing and checkpoints

1. **T5b** — one commit (`fix(deps): bump klauspost/compress to v1.20.2`).
2. **T4** — one formatting-only commit + `scripts/check-fmt.sh` + CI step
   (separate commit from the reformat if diff review demands).
3. **T1+T2** — one commit; both tests use the tracked-enumeration pattern.
   Review together: they are the same defect class.
4. **T5a** — design review of the quarantine semantics before coding; tests first.
5. **T3** — measurement on the then-current tree; fixes scoped to named outliers.

Each step: append goal entry to `.agents/STATE.md` + digest update in
`policy/protected-files.sha256` in the same commit (STATE.md rule 5), focused
tests first then widened, `git status --short` empty at exit. No ticket edits
`references/`, `agent/mitre_technique_map.json` mappings, or generated recipes.

---

## Completion record (2026-12-12)

All tickets done, pushed to main, and deployed (live `/api/health` version =
HEAD at deploy). Beyond the original five items, execution (user-approved
"fix all") also repaired pre-existing DB-suite rot found while measuring T3
and a pre-existing CI ASCII-gate failure:

- **T5b** `d9f46b3d` compress v1.20.2; alert #195 auto-fixed on push.
- **T4** `2b0467e2` check-fmt.sh gate + 27 files formatted; CI step added.
- **T1+T2** `6bba110d` tracked-file enumeration (55/17); populated + pristine
  PASS, mutation checks done. Compose baseline updated for the deliberate
  selfscan-scope-refresh service (pre-existing failure).
- **T5a** `44337578` rollback quarantine in all three both-exist sites +
  per-archive isolation; live startup quarantined task 24412's staged copy
  and started the worker.
- **T3** measured (server hermetic 191s, slowest test 14s; DB server suite
  timed out at 20m) and fixed: 3 i18n string-drift tests (`c5ea484e`),
  dispatch/chat/CLI fixture drift + nuclei-service-cve authorization
  prior_state (`0ba412ba`), schema-version Open fast path (`27d27119`),
  TestMain auto-provision isolation + disposable traffic fixture
  (`8a56d491`), campaign claim indexes (`c14133f1`), CI timeout 90m
  (`503b0390`). Full pg script: exit 0, 1887s, all packages ok. Hermetic
  full suite: exit 0 (52 packages).
- **ASCII gate** `8f08645b`: 26 files transliterated (punctuation only);
  `scripts/check-ascii.sh` passes (was failing CI at base, 1m7s runs).

Residuals: `TestCampaignSyntheticCampaigns` still ~98s (claim path indexed;
further gains need claim-query restructuring). Full DB suite wall time is
~31m locally (server package 24m); CI go job bounded at 90m.

---

## Addendum (2026-12-12) — deferred items specced and sent

Origin: completion record left two items deferred. Operator direction:
do not skip; spec and full-send both.

### Measurement (this session, synthetic campaign test, loaded machine)

Phase timings inside TestCampaignSyntheticCampaigns (temporary
instrumentation, reverted): admit+rank and claim loop split ~50/50 at
every size; at 1,000 items ≈57ms/item in each phase, total test 198s
loaded (98.5s idle earlier). ~57ms/item is commit-latency-bound: each
item costs 3 autocommits (INSERT, rank UPDATE, claim tx). Claim query
plan cost is secondary.

### T6 — claim path restructure + test transaction batching

Production (`server/campaign_scheduler.go` claimCampaignWork): replace
the per-candidate correlated lease-count subquery with a single-pass
`held` CTE (`GROUP BY organization` over leased rows, LEFT JOINed).
Same statement snapshot, same semantics: tier order, org cap, empty-org
bypass, SKIP LOCKED all unchanged.

Test (`server/campaign_synthetic_test.go`): batch admit+rank into one
transaction per subtest. Requires a small production seam:
`rankCampaignWork` gains an execer-based internal
(`rankCampaignWorkExec`) used by the existing exported method with the
pool; the test passes its tx for INSERT/UPDATE and the pool recorder
for tier-0 capability checks (unchanged prod behavior).

Acceptance: TestCampaignSyntheticCampaigns ≤60s on this machine;
campaign scheduler/ranker tests pass; tier distribution, P0-first claim
order, and per-org lease cap assertions unchanged.

### T7 — schema-version discipline made structural

Risk: schemaVersion in db/db.go must be bumped by hand whenever
schema.sql changes, or Open skips needed DDL. Replace discipline with
mechanism: store sha256(schema.sql) alongside the version in
schema_version (created by Open, not schema.sql — outcome-guard CREATE
TABLE count unaffected). Open skips DDL only when stored hash equals
the embedded schema hash; any schema.sql edit therefore re-applies the
(idempotent) DDL once and updates the hash. Version bump remains
required only for future breaking-change bookkeeping.

Acceptance: new db test proves a corrupted/mismatched stored hash
triggers re-apply and hash update on next Open; fresh-DB apply and
current-DB skip both still work; outcome guard count unchanged.

### Sequencing

Spec commit (this addendum + STATE entry) → T7 → T6 → gates →
targeted pg tests (db, campaign, synthetic) → push → CI green →
redeploy HEAD.
