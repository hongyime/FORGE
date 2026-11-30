# Spec: mutation coverage to 90%

Date: 2026-11-30
Author: Codex
Status: APPROVED by owner instruction "full send"

## Problem

The verified composite mutation record executes 14,999 of 23,252 own-code Go
mutants (64.51%). It is 5,928 executed mutants short of the owner-set 90% bar.
The record also spans two revisions, so it cannot yet act as a release gate.

## Goal

At one pinned, green revision, execute and kill at least 90% of mutation
candidates in FORGE-owned Go code, excluding vendored `references/` and YAML
under `skills/`. CI must enforce that threshold deterministically.

## Non-goals

- Excluding production packages, mutators, or failure paths merely to raise a score.
- Treating statement coverage as a substitute for mutation coverage.
- Changing production behavior solely to make a test pass.
- Target traffic, live FORGE database writes, or changes below `references/`.

## Invariants

- I1: Every added test asserts an externally observable behavior or a documented
  package invariant; it must not mirror the implementation under test.
- I2: Mutation runs use a clean archive/worktree at one pinned commit and fresh,
  isolated PostgreSQL databases for DB-backed packages.
- I3: Existing authorization, safety, and VPN-admission behavior is unchanged.
- I4: A 90% result is valid only when all own Go packages have completed with no
  timeout and the exact measurement artifacts are retained.

## Tasks

- T1: Cover pure `internal/norma/*` packages that currently have zero mutation
  execution, beginning with `internal/norma/noa`. Files: `internal/norma/**/*_test.go`.
- T2: Cover high-value non-DB packages below 70% (`cmd/forge`, `tool`, `guard`,
  `intercept`, `agent/creds`, `mcphttp`, `llmrec`). Files: package test files.
- T3: Cover critical engine paths in `agent`, `agent/cli`, and `server`: provider
  selection/failover, scheduler, admission/VPN, task phase, and exploit flow.
  Files: focused package test files and test fixtures only.
- T4: Cover `db` schema/migration, retention, lease, queue, and dedupe behavior
  against fresh isolated PostgreSQL databases. Files: `db/*_test.go`.
- T5: Re-run a full one-revision sharded Gremlins matrix; retain per-package
  artifacts and remediate surviving/uncovered behavior until >=90%.
- T6: Add a pinned, sharded nightly 90% Gremlins gate and a changed-package PR
  subset. Files: `.github/workflows/build-and-test.yml`, `scripts/`.

## Execution state

- **T1-T4: in progress.** Add behavioral tests package by package; do not add a
  package to the enforced set until a strict, clean-archive mutation result at
  the same revision is at least 90%.
- **T5: pending.** The final matrix must run every owned Go package at one
  revision and aggregate its retained result JSON files. DB-backed shards must
  receive unique disposable database names.
- **T6a: complete at `8dce5a0b`.** `.github/workflows/mutation.yml` runs a
  changed-package PR ratchet and a nightly run over every package with a
  recorded 90% floor. The policy currently records `internal/norma/tool`,
  `llm`, `agentcore`, `noaadapter`, `skill`, and `subagent`.
- **T6b: pending.** Once every owned package is measured, replace the recorded
  subset with the full sharded matrix and fail the nightly workflow unless the
  retained one-revision aggregate is at least 90%. Do not lower this target or
  use statement coverage as a substitute.

## Verification

| Check | Evidence |
|---|---|
| Focused behavior | `go test -count=1 <changed package>` |
| Regression | `go test -count=1 ./...`, `go vet ./...`, `go build ./...` |
| Mutation | Gremlins JSON for every own package at one commit; aggregated executed/discovered >=90% |
| Gate | CI workflow installs pinned Gremlins, uses isolated DBs, and fails below 90% |

## Risks

- The full matrix is expensive (`db` and `server` require sharding); retain
  artifacts and run it nightly, not as one serial PR job.
- Mutation coverage can expose test-fixture defects; fix the fixture only when
  the production contract proves it is stale, never by weakening assertions.
