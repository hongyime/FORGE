#!/usr/bin/env bash
# Deterministic proof for scripts/forge-compose.sh. Uses fake getent/docker in
# PATH; no real Docker daemon or nordvpn group is required.
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/compose"

cat > "$tmp/bin/getent" <<'EOF'
#!/usr/bin/env bash
if [[ ${FAKE_GETENT_FAIL:-0} == 1 ]]; then exit 1; fi
if [[ ${1:-} == group && ${2:-} == nordvpn ]]; then
	printf 'nordvpn:x:%s:\n' "${FAKE_GETENT_GID:-}"
	exit 0
fi
exit 1
EOF

cat > "$tmp/bin/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_DOCKER_LOG:?}"
if [[ ${1:-} == volume && ${2:-} == inspect ]]; then
	if [[ ${FAKE_VOLUME_EXISTS:-0} == 1 ]]; then exit 0; fi
	exit 1
fi
if [[ ${1:-} == compose && ${2:-} == config ]]; then
	printf 'group_add:\n  - "%s"\n' "${NORDVPN_GID:-<unset>}"
fi
EOF
chmod +x "$tmp/bin/getent" "$tmp/bin/docker"

export PATH="$tmp/bin:$PATH"
export FORGE_COMPOSE_DIR="$tmp/compose"
export FAKE_DOCKER_LOG="$tmp/docker.log"
wrapper="$repo_dir/scripts/forge-compose.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
reset_log() { : > "$FAKE_DOCKER_LOG"; }
assert_invoked() { grep -q '^compose config$' "$FAKE_DOCKER_LOG" || fail "docker compose was not invoked"; }
assert_not_invoked() { [[ ! -s "$FAKE_DOCKER_LOG" ]] || fail "docker was invoked when it must not be"; }

# 1. Unset gid resolves the host getent gid and passes it to compose.
reset_log
FAKE_GETENT_GID=777 env -u NORDVPN_GID "$wrapper" config > "$tmp/out"
grep -q '"777"' "$tmp/out" || fail "getent gid 777 not rendered: $(cat "$tmp/out")"
assert_invoked

# 2. An exported shell gid wins over getent.
reset_log
FAKE_GETENT_GID=777 NORDVPN_GID=985 "$wrapper" config > "$tmp/out"
grep -q '"985"' "$tmp/out" || fail "shell gid 985 did not win: $(cat "$tmp/out")"
grep -q '777' "$tmp/out" && fail "getent gid leaked past shell override"
assert_invoked

# 3. A literal decimal .env gid wins over getent, and .env is never sourced.
printf 'NORDVPN_GID=991\nPWNED=$(touch %s/pwned)\n' "$tmp" > "$tmp/compose/.env"
reset_log
FAKE_GETENT_GID=777 env -u NORDVPN_GID "$wrapper" config > "$tmp/out"
grep -q '"991"' "$tmp/out" || fail ".env gid 991 did not win: $(cat "$tmp/out")"
grep -q '777' "$tmp/out" && fail "getent gid leaked past .env override"
grep -q 'PWNED' "$tmp/out" && fail ".env contents leaked into output"
[[ ! -e "$tmp/pwned" ]] || fail "operator .env was sourced"
assert_invoked
rm -f "$tmp/compose/.env"

# 4. Missing group exits nonzero without invoking docker.
reset_log
FAKE_GETENT_FAIL=1 env -u NORDVPN_GID "$wrapper" config > "$tmp/out" 2> "$tmp/err" && fail "missing group must exit nonzero"
assert_not_invoked

# 5. Non-numeric getent gid exits nonzero without invoking docker.
reset_log
FAKE_GETENT_GID=abc env -u NORDVPN_GID "$wrapper" config > "$tmp/out" 2> "$tmp/err" && fail "non-numeric gid must exit nonzero"
assert_not_invoked

# 6. Non-numeric exported gid exits nonzero without invoking docker.
reset_log
NORDVPN_GID=abc "$wrapper" config > "$tmp/out" 2> "$tmp/err" && fail "non-numeric env gid must exit nonzero"
assert_not_invoked

# 7. A malformed .env assignment fails closed without invoking docker.
printf 'NORDVPN_GID="985"\n' > "$tmp/compose/.env"
reset_log
FAKE_GETENT_GID=777 env -u NORDVPN_GID "$wrapper" config > "$tmp/out" 2> "$tmp/err" && fail "malformed .env gid must exit nonzero"
assert_not_invoked
rm -f "$tmp/compose/.env"

# 8. Fresh install (no .env entry, no volume): password generated once into
# .env (0600), stable across invocations, never printed; fingerprint logged.
rm -f "$tmp/compose/.env"
reset_log
FAKE_VOLUME_EXISTS=0 FAKE_GETENT_GID=777 env -u NORDVPN_GID -u POSTGRES_PASSWORD "$wrapper" up -d > "$tmp/out" 2> "$tmp/err" || fail "fresh install must provision a password"
grep -q '^POSTGRES_PASSWORD=.\+' "$tmp/compose/.env" || fail "generated password missing from .env"
first_pw=$(sed -n 's/^POSTGRES_PASSWORD=//p' "$tmp/compose/.env" | head -1)
grep -q "$first_pw" "$tmp/out" "$tmp/err" && fail "password value leaked to output"
expected_fp=$(printf '%s' "$first_pw" | sha256sum | cut -c1-8)
grep -q "fingerprint $expected_fp" "$tmp/err" || fail "fingerprint not logged: $(cat "$tmp/err")"
[[ $(stat -c %a "$tmp/compose/.env") == 600 ]] || fail ".env mode is not 0600: $(stat -c %a "$tmp/compose/.env")"
reset_log
FAKE_VOLUME_EXISTS=1 FAKE_GETENT_GID=777 env -u NORDVPN_GID -u POSTGRES_PASSWORD "$wrapper" up -d > "$tmp/out" 2> "$tmp/err" || fail "recreate with existing .env entry must succeed"
second_pw=$(sed -n 's/^POSTGRES_PASSWORD=//p' "$tmp/compose/.env" | head -1)
[[ "$first_pw" == "$second_pw" ]] || fail "password changed across invocations"
[[ $(grep -c '^POSTGRES_PASSWORD=' "$tmp/compose/.env") == 1 ]] || fail "duplicate POSTGRES_PASSWORD lines generated"

# 9. Existing volume + missing password: fail closed, invent nothing, no compose.
printf 'OTHER=value\n' > "$tmp/compose/.env"
reset_log
FAKE_VOLUME_EXISTS=1 FAKE_GETENT_GID=777 env -u NORDVPN_GID -u POSTGRES_PASSWORD "$wrapper" up -d > "$tmp/out" 2> "$tmp/err" && fail "missing password with existing volume must fail closed"
grep -q '^POSTGRES_PASSWORD=' "$tmp/compose/.env" && fail "a password was invented for an existing volume"
grep -q '^compose' "$FAKE_DOCKER_LOG" && fail "docker compose was invoked when it must not be"
grep -q 'refusing to invent' "$tmp/err" || fail "fail-closed message missing: $(cat "$tmp/err")"

# 10. An existing .env password is used unchanged, even with the volume present.
printf 'POSTGRES_PASSWORD=operator-chosen-pw\n' > "$tmp/compose/.env"
reset_log
FAKE_VOLUME_EXISTS=1 FAKE_GETENT_GID=777 env -u NORDVPN_GID -u POSTGRES_PASSWORD "$wrapper" up -d > "$tmp/out" 2> "$tmp/err" || fail "existing .env password must be accepted"
grep -qx 'POSTGRES_PASSWORD=operator-chosen-pw' "$tmp/compose/.env" || fail ".env password was rewritten"
grep -q "fingerprint $(printf '%s' 'operator-chosen-pw' | sha256sum | cut -c1-8)" "$tmp/err" || fail "fingerprint for existing password missing"

# 11. Exported env wins and satisfies the check when the volume exists.
rm -f "$tmp/compose/.env"
reset_log
FAKE_VOLUME_EXISTS=1 FAKE_GETENT_GID=777 POSTGRES_PASSWORD=exported-pw env -u NORDVPN_GID "$wrapper" up -d > "$tmp/out" 2> "$tmp/err" || fail "exported password must be accepted"
[[ ! -f "$tmp/compose/.env" ]] || fail ".env was created despite exported password"
rm -f "$tmp/compose/.env"

# 12. Tunnel Compose refuses a readable-by-others external WireGuard file.
vpn_env="$tmp/wireguard.env"
printf 'WIREGUARD_PRIVATE_KEY=test-key\n' > "$vpn_env"
chmod 600 "$vpn_env"
reset_log
FAKE_GETENT_GID=777 FORGE_VPN_ENV_FILE="$vpn_env" "$wrapper" -f docker-compose.yml -f docker-compose.tunnel.yml config > "$tmp/out" || fail "secure external VPN environment must be accepted"
grep -q '^compose -f docker-compose.yml -f docker-compose.tunnel.yml config$' "$FAKE_DOCKER_LOG" || fail "tunnel Compose was not invoked"
chmod 644 "$vpn_env"
reset_log
FAKE_GETENT_GID=777 FORGE_VPN_ENV_FILE="$vpn_env" "$wrapper" -f docker-compose.yml -f docker-compose.tunnel.yml config > "$tmp/out" 2> "$tmp/err" && fail "insecure external VPN environment must fail"
assert_not_invoked

echo "PASS: forge-compose gid resolution + POSTGRES_PASSWORD provisioning"
