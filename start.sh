#!/bin/sh
# FORGE daemon start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >forge.log 2>&1 &   run in the background
#   ./start.sh -addr :9000           extra arguments are passed to forge as-is
#
# This script does one thing: run forge, and when the process exits decide from
# its exit code whether to start it again.
#
#   0      user stopped it normally     -> end the loop
#   other  abnormal exit               -> restart after a backoff (1->2->4... max 60s)
#
set -u

cd "$(dirname "$0")" || exit 1

BIN="${FORGE_BIN:-./forge}"
if [ ! -f "$BIN" ] || [ ! -x "$BIN" ]; then
	# build.sh writes dist/<arch>/forge; use it when the repo-root binary is absent
	# (the root path can also be a directory, e.g. a Python package named forge).
	arch="${FORGE_GOARCH:-$(go env GOARCH 2>/dev/null || true)}"
	[ -n "$arch" ] || arch=$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
	BIN="./dist/$arch/forge"
fi
[ -f "$BIN" ] && [ -x "$BIN" ] || { echo "[forge] executable not found: $BIN" >&2; exit 1; }

# Docker listens on all container interfaces so its host port can forward to it.
# Compose supplies FORGE_BIND and only grants this development override when the
# host publication itself remains loopback-only.
case "${FORGE_BIND:-}" in
	127.0.0.1|localhost|[[]::1[]])
		export FORGE_ALLOW_INSECURE_HTTP=1
		;;
esac

MAX_DELAY=60

child=0
stopping=0

# Forward the stop signal to the forge process itself.
#
# In Docker this is required. docker stop sends SIGTERM only to PID 1 (this
# script), not to the child process. Forwarding is the only way forge receives
# it: otherwise it cannot shut down gracefully, is SIGKILLed after 10 seconds,
# and any work in flight is cut off mid-way.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return a value above 128. The child
	# is still shutting down gracefully at that point, so a second wait is
	# needed to obtain the real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[forge] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[forge] exited normally"
			exit 0
			;;
		*)
			echo "[forge] abnormal exit (code=$code), restarting in ${delay}s" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
