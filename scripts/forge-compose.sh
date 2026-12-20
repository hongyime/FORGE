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

# Print the literal POSTGRES_PASSWORD from the selected .env, or nothing when
# absent/empty. Fails closed on ambiguous duplicate assignments. The .env is
# parsed as data only, never sourced, and the value is never printed here.
forge_compose_env_value() {
	local key=$1 env_file="$forge_compose_dir/.env"
	[[ -f "$env_file" ]] || return 0
	local line value count=0 found=""
	while IFS= read -r line || [[ -n "$line" ]]; do
		line=${line%$'\r'}
		[[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
		[[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?${key}=(.*)$ ]] || continue
		value=${BASH_REMATCH[2]}
		value=${value#"${value%%[![:space:]]*}"}
		value=${value%"${value##*[![:space:]]}"}
		if [[ ${#value} -ge 2 && ${value:0:1} == '"' && ${value: -1} == '"' ]]; then
			value=${value:1:${#value}-2}
		elif [[ ${#value} -ge 2 && ${value:0:1} == "'" && ${value: -1} == "'" ]]; then
			value=${value:1:${#value}-2}
		fi
		[[ -z "$value" ]] && continue
		count=$((count + 1))
		if [[ $count -gt 1 && "$value" != "$found" ]]; then
			echo "forge-compose: ambiguous $key in $env_file" >&2
			return 1
		fi
		found=$value
	done < "$env_file"
	[[ -n "$found" ]] && printf '%s\n' "$found"
	return 0
}

forge_compose_pg_fingerprint() {
	printf '%s' "$1" | sha256sum | cut -c1-8
}

# Ensure POSTGRES_PASSWORD is available to Compose without ever printing it.
# Precedence: exported env > literal .env entry. When neither exists, a fresh
# install (no forge_forge-pgdata volume yet) gets a generated password written
# generate-if-absent into the gitignored .env (mode 0600); Postgres applies it
# at first init of the volume. When the volume already exists, a missing
# password fails closed instead of inventing one Postgres would ignore.
forge_compose_ensure_pg_password() {
	local pw="" source=""
	if [[ -n ${POSTGRES_PASSWORD:-} ]]; then
		pw=$POSTGRES_PASSWORD
		source="exported environment"
	else
		pw=$(forge_compose_env_value POSTGRES_PASSWORD) || return 1
		[[ -n "$pw" ]] && source="$forge_compose_dir/.env"
	fi
	if [[ -z "$pw" ]]; then
		if docker volume inspect forge_forge-pgdata >/dev/null 2>&1; then
			echo "forge-compose: POSTGRES_PASSWORD is unset but data volume forge_forge-pgdata exists; refusing to invent a new password (Postgres only applies it when initializing a fresh volume, your data would become unreachable)." >&2
			echo "forge-compose: restore POSTGRES_PASSWORD in $forge_compose_dir/.env from your backup, or reset it inside Postgres (single-user mode; see README 'Lost POSTGRES_PASSWORD')." >&2
			return 1
		fi
		pw=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
		[[ -n "$pw" ]] || { echo "forge-compose: failed to generate POSTGRES_PASSWORD" >&2; return 1; }
		local env_file="$forge_compose_dir/.env"
		[[ -f "$env_file" ]] || : > "$env_file"
		if grep -qE '^[[:space:]]*(export[[:space:]]+)?POSTGRES_PASSWORD=' "$env_file"; then
			local tmp_env
			tmp_env=$(mktemp "$forge_compose_dir/.env.tmp.XXXXXX") || return 1
			awk -v pw="$pw" 'BEGIN{done=0} !done && /^[[:space:]]*(export[[:space:]]+)?POSTGRES_PASSWORD=/{print "POSTGRES_PASSWORD=" pw; done=1; next} {print}' "$env_file" > "$tmp_env" && mv "$tmp_env" "$env_file"
		else
			printf 'POSTGRES_PASSWORD=%s\n' "$pw" >> "$env_file"
		fi
		chmod 600 "$env_file" || true
		source="generated into $env_file"
	fi
	export POSTGRES_PASSWORD="$pw"
	echo "forge-compose: POSTGRES_PASSWORD fingerprint $(forge_compose_pg_fingerprint "$pw") (source: $source)" >&2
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

forge_compose_uses_tunnel() {
	for arg in "$@"; do
		case "$arg" in
			*docker-compose.tunnel.yml) return 0 ;;
		esac
	done
	return 1
}

forge_compose_validate_vpn_env() {
	local vpn_env=${FORGE_VPN_ENV_FILE:-}
	if [[ -z "$vpn_env" ]]; then
		vpn_env=$(forge_compose_env_value FORGE_VPN_ENV_FILE) || return 1
	fi
	vpn_env=${vpn_env:-"$HOME/.config/forge/vpn/wireguard.env"}
	if [[ ! -f "$vpn_env" ]] || [[ $(stat -c %a "$vpn_env") != 600 ]] || [[ $(stat -c %u "$vpn_env") != $(id -u) ]] || ! grep -qE '^WIREGUARD_PRIVATE_KEY=.+$' "$vpn_env"; then
		echo "forge-compose: external VPN environment must be mode 0600, owned by $(id -un), and contain WIREGUARD_PRIVATE_KEY" >&2
		return 1
	fi
	export FORGE_VPN_ENV_FILE="$vpn_env"
}

forge_compose_main() {
	local gid
	gid=$(forge_compose_resolve_gid) || exit 1
	export NORDVPN_GID="$gid"
	if forge_compose_uses_tunnel "$@"; then
		forge_compose_validate_vpn_env || exit 1
	fi
	# Provisioning is skipped for read-only `config` renders, which must not
	# create or fail on a missing password.
	if [[ ${1:-} != "config" ]]; then
		forge_compose_ensure_pg_password || exit 1
	fi
	exec docker compose "$@"
}

# Run only when executed; deploy-compose.sh sources this file for the resolver.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	forge_compose_main "$@"
fi
