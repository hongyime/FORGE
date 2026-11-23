#!/bin/sh
# Live-QA preflight for an explicitly approved runner.
# This script never connects NordVPN and never changes host routes.
# The operator verifies NordVPN on that runner before invoking it.
set -eu
if [ "${FORGE_LIVE_QA_RUNNER:-}" != "1" ]; then
	echo "Refusing live-QA preflight: FORGE_LIVE_QA_RUNNER is not 1." >&2
	echo "Use an operator-approved host with a safe management path." >&2
	exit 2
fi
cd "$(dirname "$0")/.."
exec ./scripts/live-qa-preflight.sh "$@"
