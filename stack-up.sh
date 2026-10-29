#!/usr/bin/env bash
# stack-up.sh - shell counterpart of ./stack-up.ps1. Keep behaviour in sync with the .ps1.
#
# Deterministic bring-up for the FORGE smoke stack. Idempotent.
# Usage: ./stack-up.sh
# Exits 0 with "STACK OK" when PG 5433 + backend 9800 + DB-backed auth endpoint are all healthy.
#
# Requires: bash (uses /dev/tcp), curl, go only when forge-smoke must be built.
# Portable PG control: ./pg/bin/pg_ctl, or ./pg/bin/pg_ctl.exe on Git Bash / MSYS / Cygwin.

set -euo pipefail

R=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
Repo=$R

# Native binary suffix: .exe on Windows shells, empty elsewhere.
case "$(uname -s 2>/dev/null)" in
	MINGW*|MSYS*|CYGWIN*) EXE=.exe ;;
	*) EXE= ;;
esac

PG_CTL="$R/pg/bin/pg_ctl"
[ -x "$PG_CTL" ] || PG_CTL="$R/pg/bin/pg_ctl.exe"
BIN="$R/forge-smoke$EXE"

# TP <port> -- TCP connect probe; /dev/tcp first, curl as the fallback.
TP() {
	local p=$1
	if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
		return 0
	fi
	# Fallback for bash builds without /dev/tcp; only HTTP ports answer usefully here.
	if command -v curl >/dev/null 2>&1; then
		curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$p/" >/dev/null 2>&1 && return 0
	fi
	return 1
}

# Portable stand-in for the ps1's KPG (it inspected Win32 process command lines):
# stop the cluster by its data dir, then drop a stale postmaster.pid.
KPG() {
	if [ -f "$R/pgdata/postmaster.pid" ]; then
		local pid
		pid=$(head -n 1 "$R/pgdata/postmaster.pid" 2>/dev/null || true)
		if [ -n "$pid" ]; then echo "  kill orphan postgres PID $pid"; fi
		[ -x "$PG_CTL" ] && "$PG_CTL" stop -D "$R/pgdata" -m immediate >/dev/null 2>&1 || true
		rm -f "$R/pgdata/postmaster.pid"
	fi
	sleep 1
}

SPG() {
	if [ ! -x "$PG_CTL" ]; then echo 'PG FATAL: pg_ctl missing'; return 1; fi
	if [ ! -f "$R/pgdata/PG_VERSION" ]; then echo 'PG FATAL: data dir missing'; return 1; fi
	KPG
	"$PG_CTL" start -D "$R/pgdata" -o '-p 5433' -w -l "$R/pg-ctl.log"
	if TP 5433; then echo 'PG: up (pg_ctl -w)'; return 0; fi
	echo 'PG: FAILED'
	tail -n 8 "$R/pg-ctl.log" 2>/dev/null || true
	return 1
}

SBE() {
	if [ ! -f "$BIN" ]; then
		echo 'BE: binary missing, rebuilding (embedui)'
		local c=0
		( cd "$Repo" && go build -tags embedui -o "$BIN" ./cmd/forge ) || c=$?
		if [ "$c" -ne 0 ]; then echo "BE FATAL: build exit $c"; return 1; fi
		echo 'BE: rebuilt'
	fi
	export FORGE_PG_DSN='postgres://forge@127.0.0.1:5433/postgres?sslmode=disable'
	# Detached start with redirected output, equivalent to the ps1's hidden-window launch.
	( cd "$Repo" && exec nohup "$BIN" -addr 127.0.0.1:9800 -proxy 127.0.0.1:9801 >"$R/be-out.log" 2>"$R/be-err.log" ) &
	local i code
	for i in $(seq 1 40); do
		sleep 0.5
		code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:9800/api/health 2>/dev/null || true)
		if [ "$code" = '200' ]; then echo 'BE: up'; return 0; fi
	done
	echo 'BE: FAILED /api/health'
	return 1
}

AUTH() {
	local out code body
	out=$(curl -s --max-time 5 -w $'\n%{http_code}' http://127.0.0.1:9800/api/auth/status 2>/dev/null) || out=
	code=${out##*$'\n'}
	body=${out%$'\n'*}
	code=${code:-0}
	if [ "$code" = '200' ]; then
		echo "AUTH: 200 $body"
		return 0
	fi
	echo "AUTH: ERR $code"
	return 1
}

if TP 5433; then echo 'PG: port 5433 ok'; else if ! SPG; then echo 'STACK FAIL'; exit 1; fi; fi
if TP 9800; then echo 'BE: port 9800 ok'; else if ! SBE; then echo 'STACK FAIL'; exit 1; fi; fi

ok=0
AUTH && ok=1 || true
if [ "$ok" -ne 1 ]; then
	echo 'auth 503: DB link sick, full PG cycle'
	if ! SPG; then echo 'STACK FAIL'; exit 1; fi
	for i in $(seq 1 20); do
		sleep 0.5
		if AUTH; then ok=1; break; fi
	done
fi

if [ "$ok" -eq 1 ]; then echo 'STACK OK'; exit 0; fi
echo 'STACK FAIL'
exit 1
