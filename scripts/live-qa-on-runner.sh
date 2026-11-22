#!/bin/sh
# Live-QA preflight for the dedicated runner only.
# This script never connects NordVPN and never changes host routes.
# The operator connects NordVPN on that runner before invoking it.
# Do not run it on the primary development host.
set -eu
if [ "${FORGE_LIVE_QA_RUNNER:-}" != "1" ]; then
	echo "Refusing live-QA preflight: FORGE_LIVE_QA_RUNNER is not 1." >&2
	echo "Use the dedicated runner. Do not connect NordVPN on the primary development host." >&2
	exit 2
fi
cd "$(dirname "$0")/.."
exec ./scripts/live-qa-preflight.sh "$@"
