#!/usr/bin/env bash
# Product text is ASCII-only. Excluded paths are immutable agent governance,
# local orchestration state, reference material, generated vendor code, or locks.
set -euo pipefail

offenders="$(git grep -IPl --perl-regexp '[^\x00-\x7F]' -- \
  . \
  ':(exclude)AGENTS.md' \
  ':(exclude).agents/STATE.md' \
  ':(exclude).agents/JOURNAL.md' \
  ':(exclude).omo/**' \
  ':(exclude)references/**' \
  ':(exclude)capabilities/vendor/**' \
  ':(exclude)go.sum' \
  ':(exclude)**/package-lock.json' || true)"

if [[ -n "$offenders" ]]; then
  printf '%s\n' 'non-ASCII bytes found in tracked product text:' >&2
  printf '%s\n' "$offenders" >&2
  exit 1
fi

printf '%s\n' 'ASCII check passed.'
