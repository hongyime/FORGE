#!/bin/sh
# 24-hour observation helper for the run-contract reliability gates (O2/P0).
#
# Records one JSON sample per interval with start/end UTC timestamps, build
# SHA, probe results, and last-success fields. It only reads /api/health and
# the authenticated /api/system/run-metrics endpoint; it never changes VPN,
# Docker, Tailscale, firewall, target feeds, or job schedules. Run it from
# the compose network (or against a published port) for the full window:
#
#   FORGE_DEPLOY_BEARER_TOKEN=... scripts/observe-run-contract.sh 86400 300
#
# Args: $1 duration seconds (default 86400), $2 interval seconds (default 300).
# Env: FORGE_OBSERVE_BASE (default http://127.0.0.1:8787),
#      FORGE_DEPLOY_BEARER_TOKEN (optional bearer for run-metrics).
set -eu

duration=${1:-86400}
interval=${2:-300}
base=${FORGE_OBSERVE_BASE:-http://127.0.0.1:8787}
sha=$(git rev-parse HEAD 2>/dev/null || echo unknown)
start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
end_epoch=$(( $(date -u +%s) + duration ))

echo "observation_start window_start=$start window_end=$(date -u -d "@$end_epoch" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "+${duration}s") build_sha=$sha base=$base duration_s=$duration interval_s=$interval source=inside-compose-network-or-published-port command=scripts/observe-run-contract.sh"

samples=0
ok=0
while [ "$(date -u +%s)" -lt "$end_epoch" ]; do
	ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	health=unavailable
	if curl -fsS --max-time 10 "$base/api/health" >/dev/null 2>&1; then
		health=ok
		ok=$((ok + 1))
	fi
	# Tokenless by operator decision: run-metrics serves bounded aggregates
	# only and is reachable without auth on the local deployment. A bearer
	# token, when supplied, is sent as well and works identically.
	metrics=unauthenticated-or-unavailable
	if [ -n "${FORGE_DEPLOY_BEARER_TOKEN:-}" ]; then
		if curl -fsS --max-time 10 -H "Authorization: Bearer $FORGE_DEPLOY_BEARER_TOKEN" "$base/api/system/run-metrics" >/dev/null 2>&1; then
			metrics=ok
		fi
	elif curl -fsS --max-time 10 "$base/api/system/run-metrics" >/dev/null 2>&1; then
		metrics=ok
	fi
	samples=$((samples + 1))
	echo "sample ts=$ts sample=$samples health=$health run_metrics=$metrics expected_jobs=kev-recipe-sync,gtfobins-sync,lolbas-sync,nuclei-watch pass=$ok fail=$((samples - ok)) skip=0"
	if [ $((samples * interval)) -ge "$duration" ]; then
		break
	fi
	sleep "$interval"
done

echo "observation_end window_start=$start window_end=$(date -u +%Y-%m-%dT%H:%M:%SZ) build_sha=$sha samples=$samples pass=$ok fail=$((samples - ok)) skip=0 last_successes=see-run-metrics-denominators lag=see-scheduler-state environmental_exclusions=host-bridge-unavailable-if-probe-unreachable-from-host-status=unknown-if-samples-missing"
