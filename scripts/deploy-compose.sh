#!/usr/bin/env bash
# Build, adopt, and verify one immutable FORGE image. A failed post-adopt check
# restores the rollback tag created immediately before adoption.
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
compose_dir=${FORGE_COMPOSE_DIR:-$repo_dir}
compose_file=${FORGE_COMPOSE_FILE:-$compose_dir/docker-compose.yml}
url=${FORGE_DEPLOY_URL:-http://127.0.0.1:8787}
revision=${FORGE_DEPLOY_REVISION:-$(git -C "$repo_dir" rev-parse --verify HEAD)}
version_tag="forge:combined-final-v${revision}"
candidate_tag="forge:candidate-${revision}"
rollback_tag="forge:rollback-$(date +%Y%m%d)-$(date +%H%M%S)"
compose=(docker compose --project-directory "$compose_dir" -f "$compose_file")
die() { echo "deploy: $*" >&2; exit 1; }
# Container-egress tunnel mode: when an operator WireGuard key is configured
# in the mode-0600 external VPN environment file (the value is never printed), layer the tunnel override
# so deploys recreate forge inside the tunnel netns instead of silently
# reverting to host routing. Opt-in by key presence only.
tunnel_override="$compose_dir/docker-compose.tunnel.yml"
if [[ -f "$tunnel_override" ]]; then
	_tunnel_env=${FORGE_VPN_ENV_FILE:-}
	_tunnel_env_configured=0
	[[ -n "$_tunnel_env" ]] && _tunnel_env_configured=1
	if [[ -z "$_tunnel_env" && -f "$compose_dir/.env" ]]; then
		_tunnel_env=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\+\)\?FORGE_VPN_ENV_FILE=//p' "$compose_dir/.env" | head -n 1)
		[[ -n "$_tunnel_env" ]] && _tunnel_env_configured=1
	fi
	if [[ ${#_tunnel_env} -ge 2 && ${_tunnel_env:0:1} == '"' && ${_tunnel_env: -1} == '"' ]]; then _tunnel_env=${_tunnel_env:1:${#_tunnel_env}-2}; fi
	if [[ ${#_tunnel_env} -ge 2 && ${_tunnel_env:0:1} == "'" && ${_tunnel_env: -1} == "'" ]]; then _tunnel_env=${_tunnel_env:1:${#_tunnel_env}-2}; fi
	_tunnel_env=${_tunnel_env:-"$HOME/.config/forge/vpn/wireguard.env"}
	if [[ -f "$_tunnel_env" ]] && [[ $(stat -c %a "$_tunnel_env") == 600 ]] && [[ $(stat -c %u "$_tunnel_env") == $(id -u) ]] && grep -qE '^WIREGUARD_PRIVATE_KEY=.+$' "$_tunnel_env"; then
		compose+=( -f "$tunnel_override" )
		export FORGE_VPN_ENV_FILE="$_tunnel_env"
		echo "deploy: container tunnel override active (external key present, value not shown)"
	elif [[ $_tunnel_env_configured -eq 1 || -f "$_tunnel_env" ]]; then
		die "external VPN environment must be mode 0600, owned by $(id -un), and contain WIREGUARD_PRIVATE_KEY"
	fi
	unset _tunnel_env _tunnel_env_configured
fi
# Host-published port curl can fail under the O-01 host-to-bridge condition
# (NordVPN tunnel) while the service is healthy in-container; fall back to an
# in-container curl on the same loopback port.
forge_http_get() {
	local path=$1; shift
	curl --fail --silent --show-error --max-time 15 "$@" "$url$path" 2>/dev/null ||
		"${compose[@]}" exec -T forge curl --fail --silent --show-error --max-time 15 "$@" "http://127.0.0.1:8787$path"
}
# load_deploy_credentials sources the operator .env for credentials; keep an
# explicit shell NORDVPN_GID ahead of that sourced value so precedence holds.
forge_deploy_shell_gid=${NORDVPN_GID:-}
adopt_started=0

need() { command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"; }
for command in docker curl jq git npm go; do need "$command"; done
[[ -f "$compose_file" ]] || die "compose file not found: $compose_file"

load_deploy_credentials() {
	if [[ -n ${FORGE_DEPLOY_BEARER_TOKEN:-} ]]; then return; fi
	[[ -f "$compose_dir/.env" ]] || return 0
	set -a
	# shellcheck disable=SC1090
	source "$compose_dir/.env"
	set +a
	[[ -n ${FORGE_ADMIN_PASSWORD:-} ]] || return 0
	local response login_data
	login_data=$(jq -nc --arg password "$FORGE_ADMIN_PASSWORD" '{username:"FORGE",password:$password}')
	response=$(curl --fail --silent --show-error --max-time 15 -H 'Content-Type: application/json' --data "$login_data" "$url/api/auth/login" 2>/dev/null ||
		printf '%s' "$login_data" | "${compose[@]}" exec -T forge curl --fail --silent --show-error --max-time 15 -X POST -H 'Content-Type: application/json' --data @- http://127.0.0.1:8787/api/auth/login) || die "could not obtain deployment verification token"
	FORGE_DEPLOY_BEARER_TOKEN=$(jq -er '.token | strings | select(length > 0)' <<<"$response") || die "login returned no deployment verification token"
	export FORGE_DEPLOY_BEARER_TOKEN
}

verify_live() {
	local health tasks findings
	forge_http_get "/" >/dev/null
	health=$(forge_http_get "/api/health")
	jq -e --arg revision "$revision" '.ok == true and .version == $revision' <<<"$health" >/dev/null || return 1
	if [[ -n ${FORGE_DEPLOY_BEARER_TOKEN:-} ]]; then
		tasks=$(forge_http_get "/api/tasks" -H "Authorization: Bearer $FORGE_DEPLOY_BEARER_TOKEN")
		findings=$(forge_http_get "/api/exploration/findings" -H "Authorization: Bearer $FORGE_DEPLOY_BEARER_TOKEN")
		jq -e '.tasks | arrays' <<<"$tasks" >/dev/null
		jq -e 'arrays or (.items | arrays)' <<<"$findings" >/dev/null
		return
	fi
	"${compose[@]}" exec -T postgres psql -U "${POSTGRES_USER:-forge}" -d "${POSTGRES_DB:-forge}" -Atqc 'SELECT count(*) FROM tasks' | grep -Eq '^[0-9]+$'
	"${compose[@]}" exec -T postgres psql -U "${POSTGRES_USER:-forge}" -d "${POSTGRES_DB:-forge}" -Atqc 'SELECT count(*) FROM findings' | grep -Eq '^[0-9]+$'
}

rollback() {
	if [[ $adopt_started -eq 0 ]]; then return; fi
	echo "deploy: verification failed; restoring $rollback_tag" >&2
	docker tag "$rollback_tag" forge:local
	"${compose[@]}" up -d --force-recreate --no-build forge
	forge_http_get "/api/health" >/dev/null || die "rollback health check failed"
}
trap rollback ERR

load_deploy_credentials
# Resolve the gid with the same logic as the supported wrapper (no duplicated
# parsing). Restore the shell override first, otherwise drop the .env-sourced
# value so the wrapper re-reads the literal assignment itself.
# shellcheck source=forge-compose.sh
source "$repo_dir/scripts/forge-compose.sh"
if [[ -n "$forge_deploy_shell_gid" ]]; then
	export NORDVPN_GID="$forge_deploy_shell_gid"
else
	unset NORDVPN_GID
fi
forge_deploy_gid=$(forge_compose_resolve_gid) || die "cannot resolve NORDVPN_GID; use scripts/forge-compose.sh"
export NORDVPN_GID="$forge_deploy_gid"
forge_compose_ensure_pg_password || die "POSTGRES_PASSWORD unavailable (see forge-compose message above)"
docker image inspect forge:local >/dev/null 2>&1 || die "forge:local is required to create a rollback"
echo "deploy: building $version_tag"
# Rebuild the embedded UI only when web/ content actually changed. The stamp
# lives in dist/ (not committed); a dirty web tree also invalidates it.
web_stamp="$repo_dir/dist/.deploy-web.sha256"
web_hash=$(
	cd "$repo_dir"
	{ git ls-files -z web | xargs -0 -r sha256sum; git ls-files -o --exclude-standard -z web | xargs -0 -r sha256sum; } 2>/dev/null | sha256sum | cut -d' ' -f1
)
if [[ -f "$web_stamp" && "$(cat "$web_stamp")" == "$web_hash" && -d "$repo_dir/web/out" && -d "$repo_dir/server/webui/dist" ]]; then
	echo "deploy: web/ unchanged since last build; reusing server/webui/dist"
else
	(cd "$repo_dir/web" && npm ci && npm run build:static)
	rm -rf "$repo_dir/server/webui/dist"
	mkdir -p "$repo_dir/server/webui/dist" "$repo_dir/dist/amd64"
	cp -r "$repo_dir/web/out/." "$repo_dir/server/webui/dist/"
	printf '%s' "$web_hash" >"$web_stamp"
fi
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -trimpath -ldflags "-X main.version=$revision" -o "$repo_dir/dist/amd64/forge" "$repo_dir/cmd/forge"
docker build --label "org.opencontainers.image.revision=$revision" --build-arg "WITH_METASPLOIT=${FORGE_WITH_METASPLOIT:-1}" -t "$version_tag" -t "$candidate_tag" "$repo_dir"
docker run --rm --entrypoint /app/forge "$candidate_tag" -h >/dev/null
docker tag forge:local "$rollback_tag"
docker tag "$candidate_tag" forge:local
adopt_started=1
"${compose[@]}" up -d --force-recreate --no-build forge
verify_live
adopt_started=0
trap - ERR
echo "deploy: adopted $revision; rollback retained as $rollback_tag"
