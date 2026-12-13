#!/usr/bin/env bash
# Host-visible pipeline probe: published-port liveness plus authenticated
# campaign telemetry freshness. Read-only: never touches VPN, Docker, or the
# target feed. One PASS/FAIL line per check; exit nonzero if any check fails.
#
# Required env: FORGE_DEPLOY_BEARER_TOKEN (never read from .env, never printed)
# Optional env:
#   FORGE_PIPELINE_URL            base URL (default http://127.0.0.1:8787)
#   FORGE_PIPELINE_MAX_INTAKE_AGE_MINUTES  max age of last successful intake
#                                 (default 15)
#   FORGE_PIPELINE_ALLOW_NO_INTAKE=1       startup-grace escape: a missing
#                                 last-success timestamp passes. The documented
#                                 grace is operator-set; default is strict.
set -uo pipefail

base_url=${FORGE_PIPELINE_URL:-http://127.0.0.1:8787}
max_age_minutes=${FORGE_PIPELINE_MAX_INTAKE_AGE_MINUTES:-15}
failures=0

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1"; failures=$((failures + 1)); }

if ! command -v jq >/dev/null 2>&1; then
	fail "jq is required but not on PATH"
	exit 1
fi
if [[ -z ${FORGE_DEPLOY_BEARER_TOKEN:-} ]]; then
	fail "FORGE_DEPLOY_BEARER_TOKEN is not set"
	exit 1
fi

health=$(curl -fsS --max-time 10 "$base_url/api/health" 2>/dev/null) && health_rc=0 || health_rc=$?
if [[ $health_rc -ne 0 ]]; then
	fail "host health endpoint unreachable at $base_url/api/health"
else
	pass "host health endpoint reachable"
fi

telemetry=$(curl -fsS --max-time 10 -H "Authorization: Bearer $FORGE_DEPLOY_BEARER_TOKEN" \
	"$base_url/api/system/campaign/telemetry" 2>/dev/null) && telemetry_rc=0 || telemetry_rc=$?
if [[ $telemetry_rc -ne 0 ]]; then
	fail "authenticated telemetry request failed (auth or transport)"
	exit_error=1
else
	exit_error=0
fi

if [[ $exit_error -eq 0 ]]; then
	if ! printf '%s' "$telemetry" | jq -e . >/dev/null 2>&1; then
		fail "telemetry response is not valid JSON"
	else
		vpn_state=$(printf '%s' "$telemetry" | jq -r '.vpn_state // "unknown"')
		if [[ $vpn_state == "connected" ]]; then
			pass "vpn_state=connected"
		else
			fail "vpn_state=$vpn_state, want connected"
		fi

		consec=$(printf '%s' "$telemetry" | jq -r '.consecutive_intake_failures // 0')
		if [[ $consec == "0" ]]; then
			pass "consecutive_intake_failures=0"
		else
			fail "consecutive_intake_failures=$consec, want 0"
		fi

		last_success=$(printf '%s' "$telemetry" | jq -r '.last_successful_feed_intake_at // empty')
		generated_at=$(printf '%s' "$telemetry" | jq -r '.generated_at // empty')
		if [[ -z $last_success ]]; then
			if [[ ${FORGE_PIPELINE_ALLOW_NO_INTAKE:-} == "1" ]]; then
				pass "no successful intake recorded yet (startup grace override)"
			else
				fail "last_successful_feed_intake_at is missing/null (set FORGE_PIPELINE_ALLOW_NO_INTAKE=1 only during startup grace)"
			fi
		elif [[ -z $generated_at ]]; then
			fail "telemetry generated_at missing; cannot judge intake age"
		else
			last_epoch=$(printf '%s' "$last_success" | jq -r 'fromdateiso8601' 2>/dev/null) && last_rc=0 || last_rc=$?
			gen_epoch=$(printf '%s' "$generated_at" | jq -r 'fromdateiso8601' 2>/dev/null) && gen_rc=0 || gen_rc=$?
			if [[ $last_rc -ne 0 || $gen_rc -ne 0 ]]; then
				fail "unparseable intake/generated timestamps"
			else
				age_minutes=$(( (gen_epoch - last_epoch) / 60 ))
				if [[ $age_minutes -le $max_age_minutes ]]; then
					pass "last successful intake ${age_minutes}m ago (max ${max_age_minutes}m)"
				else
					fail "last successful intake ${age_minutes}m ago exceeds max ${max_age_minutes}m"
				fi
			fi
		fi
	fi
fi

if [[ $failures -gt 0 ]]; then
	exit 1
fi
