#!/usr/bin/env bash
# Supported Compose entrypoint. Resolves a validated decimal NORDVPN_GID before
# Compose interpolation, then execs docker compose. The operator .env is parsed
# as data only -- it is never sourced or evaluated.
set -euo pipefail

forge_compose_repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# The selected compose directory is the one whose .env is read. deploy-compose.sh
# sets the same variable, so an explicit shell or literal .env override survives.
forge_compose_dir=${FORGE_COMPOSE_DIR:-$forge_compose_repo_dir}

# Print the literal decimal NORDVPN_GID from the selected .env, or nothing when
# absent. Fails closed on an ambiguous or non-decimal assignment. Never prints
# the assignment value (the .env is operator-private).
forge_compose_env_gid() {
	local env_file="$forge_compose_dir/.env"
	[[ -f "$env_file" ]] || return 0
	local line value count=0 found=""
	while IFS= read -r line || [[ -n "$line" ]]; do
		line=${line%$'\r'}
		[[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
		[[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?NORDVPN_GID=(.*)$ ]] || continue
		value=${BASH_REMATCH[2]}
		value=${value#"${value%%[![:space:]]*}"}
		value=${value%"${value##*[![:space:]]}"}
		if [[ -z "$value" ]]; then
			continue
		fi
		if [[ ! "$value" =~ ^[0-9]+$ ]]; then
			echo "forge-compose: malformed NORDVPN_GID in $env_file (expected a bare decimal)" >&2
			return 1
		fi
		count=$((count + 1))
		if [[ $count -gt 1 && "$value" != "$found" ]]; then
			echo "forge-compose: ambiguous NORDVPN_GID in $env_file" >&2
			return 1
		fi
		found=$value
	done < "$env_file"
	[[ -n "$found" ]] && printf '%s\n' "$found"
	return 0
}

# Resolve by precedence: exported non-empty env > literal .env > getent group.
# Prints exactly one validated decimal gid; fails closed otherwise.
forge_compose_resolve_gid() {
	local gid=""
	if [[ -n ${NORDVPN_GID:-} ]]; then
		gid=$NORDVPN_GID
	else
		gid=$(forge_compose_env_gid) || return 1
	fi
	if [[ -z "$gid" ]] && command -v getent >/dev/null 2>&1; then
		gid=$(getent group nordvpn 2>/dev/null | cut -d: -f3) || gid=""
	fi
	if [[ ! "$gid" =~ ^[0-9]+$ ]]; then
		echo "forge-compose: NORDVPN_GID must be a single decimal gid; export it, set it in the compose .env, or run on a host with a 'nordvpn' group (see scripts/forge-compose.sh)" >&2
		return 1
	fi
	printf '%s\n' "$gid"
}

forge_compose_main() {
	local gid
	gid=$(forge_compose_resolve_gid) || exit 1
	export NORDVPN_GID="$gid"
	exec docker compose "$@"
}

# Run only when executed; deploy-compose.sh sources this file for the resolver.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	forge_compose_main "$@"
fi
