#!/bin/sh
# Run target-facing live-QA commands only inside Gluetun's network namespace.
set -eu

repo=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
container=forge-vpn-tunnel
runner_uid=$(id -u)
runner_gid=$(id -g)
runner_home=$HOME
runner_config=${XDG_CONFIG_HOME:-"$HOME/.config"}
runner_resolv=${XDG_RUNTIME_DIR:-"/run/user/$runner_uid"}/forge-vpn-resolv.conf

preflight() {
	"$repo/scripts/live-qa-on-runner.sh"
}

tunnel_pid() {
	pid=$(docker inspect --format '{{.State.Pid}}' "$container")
	case "$pid" in
		''|*[!0-9]*) echo "forge-vpn-qa: $container has no running network namespace" >&2; exit 1 ;;
	esac
	printf '%s\n' "$pid"
}

wait_healthy() {
	attempt=0
	while [ "$attempt" -lt 30 ]; do
		[ "$(docker inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$container")" = "running healthy" ] && return 0
		attempt=$((attempt + 1))
		sleep 2
	done
	echo "forge-vpn-qa: $container did not become healthy after restart" >&2
	return 1
}

run_in_tunnel() {
	pid=$1
	shift
	install -d -m 0700 "$(dirname "$runner_resolv")"
	printf 'nameserver 127.0.0.1\noptions ndots:0\n' >"$runner_resolv"
	chmod 0600 "$runner_resolv"
	exec sudo env HOME="$runner_home" XDG_CONFIG_HOME="$runner_config" unshare --mount sh -ceu '
		mount --make-rprivate /
		mount --bind "$1" /etc/resolv.conf
		pid=$2
		uid=$3
		gid=$4
		shift 4
		exec nsenter -t "$pid" -n --setuid "$uid" --setgid "$gid" -- "$@"
	' sh "$runner_resolv" "$pid" "$runner_uid" "$runner_gid" "$@"
}

case ${1:-status} in
	up)
		cd "$repo"
		exec ./scripts/forge-compose.sh -f docker-compose.yml -f docker-compose.tunnel.yml up -d vpn-tunnel
		;;
	down)
		exec docker stop "$container"
		;;
	status)
		preflight
		;;
	exec)
		shift
		[ "$#" -gt 0 ] || { echo "usage: forge-vpn-qa.sh exec <command> [args...]" >&2; exit 2; }
		preflight
		run_in_tunnel "$(tunnel_pid)" "$@"
		;;
	kill-switch-test)
		preflight
		pid=$(tunnel_pid)
		restore() { docker restart "$container" >/dev/null 2>&1 || true; }
		trap restore EXIT HUP INT TERM
		docker exec "$container" /sbin/ip link set tun0 down
		if run_in_tunnel "$pid" /usr/bin/wget -q -T 10 -O - https://api.ipify.org >/dev/null 2>&1; then
			echo "forge-vpn-qa: tunnel-down namespace egress unexpectedly succeeded" >&2
			exit 1
		fi
		restore
		trap - EXIT HUP INT TERM
		wait_healthy
		preflight
		;;
	*)
		echo "usage: forge-vpn-qa.sh {up|down|status|exec|kill-switch-test}" >&2
		exit 2
		;;
esac
