# FORGE State

Append-only goal ledger. Read this file before starting work; never rewrite history.

## Rules
1. Goals are appended, never edited or deleted.
2. Each goal entry names: Allowed files, Do-not-touch, Acceptance criteria.
3. Sync first (`git pull --rebase`), record the exact base SHA in the goal entry.
4. Prove a failure is pre-existing on the base commit before blaming your change.
5. Every append to this file MUST update its digest in policy/protected-files.sha256 in the SAME reviewed commit.

## Goals

### 2026-10-29 — lessons-learned-fixes execution
- Base SHA: <output of `git rev-parse HEAD`>
- Allowed files: per .omo/plans/lessons-learned-fixes.md
- Do-not-touch: policy/protected-files.sha256 (owner only), references/, AGENTS.md
- Acceptance: each plan todo's acceptance criteria; F1-F4 final wave.