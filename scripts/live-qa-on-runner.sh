#!/bin/sh
# Live-QA preflight for an explicitly approved Gluetun-isolated runner.
# This script never changes host routes, DNS, or firewall policy.
set -eu

if [ "${FORGE_LIVE_QA_RUNNER:-}" != "1" ]; then
	runner_env=${FORGE_LIVE_QA_RUNNER_ENV:-"$HOME/.config/forge/live-qa-runner.env"}
	if [ -r "$runner_env" ] && [ "$(stat -c %a "$runner_env")" = "600" ] && grep -qx 'FORGE_LIVE_QA_RUNNER=1' "$runner_env"; then
		export FORGE_LIVE_QA_RUNNER=1
	fi
fi
if [ "${FORGE_LIVE_QA_RUNNER:-}" != "1" ]; then
	echo "Refusing live-QA preflight: FORGE_LIVE_QA_RUNNER is not 1." >&2
	echo "Use the documented mode-0600 runner attestation on an operator-approved host." >&2
	exit 2
fi
if [ -n "${FORGE_LIVE_QA_VPN_CONTAINER:-}" ] && [ "$FORGE_LIVE_QA_VPN_CONTAINER" != "forge-vpn-tunnel" ]; then
	echo "Refusing live-QA preflight: FORGE_LIVE_QA_VPN_CONTAINER must be forge-vpn-tunnel." >&2
	exit 2
fi
export FORGE_LIVE_QA_VPN_CONTAINER=forge-vpn-tunnel
cd "$(dirname "$0")/.."
exec ./scripts/live-qa-preflight.sh "$@"
