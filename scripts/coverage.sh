#!/usr/bin/env bash
# Coverage report for both halves of the repo.
#
#   ./scripts/coverage.sh            # print per-package Go coverage + web coverage
#   COVER_PROFILE=cover.out ./scripts/coverage.sh
#
# Go coverage needs a reachable PostgreSQL (FORGE_PG_DSN or config.json); the
# DB-backed tests skip themselves when it is absent, and that skip is visible in
# the report. Web coverage uses the vitest v8 provider.
set -euo pipefail
cd "$(dirname "$0")/.."

profile="${COVER_PROFILE:-}"

echo "== Go coverage =="
if [ -n "$profile" ]; then
  go test -p 1 -coverprofile="$profile" ./... | tee /tmp/forge-cover.txt
  echo
  echo "-- total --"
  go tool cover -func="$profile" | tail -1
else
  go test -p 1 -cover ./...
fi

echo
echo "== Web coverage (vitest v8) =="
if [ -d web/node_modules/@vitest/coverage-v8 ]; then
  ( cd web && npx vitest run --coverage )
else
  echo "skipped: @vitest/coverage-v8 is not installed (npm --prefix web i -D @vitest/coverage-v8)"
fi
