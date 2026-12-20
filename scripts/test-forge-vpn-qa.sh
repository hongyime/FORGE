#!/usr/bin/env bash
# Proves runner attestation and namespace entry fail closed without real Docker.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/config/.config/forge"

cat >"$tmp/bin/go" <<'EOF'
#!/bin/sh
printf 'preflight runner=%s container=%s\n' "${FORGE_LIVE_QA_RUNNER:-}" "${FORGE_LIVE_QA_VPN_CONTAINER:-}" >>"$FAKE_LOG"
EOF
cat >"$tmp/bin/docker" <<'EOF'
#!/bin/sh
printf 'docker %s\n' "$*" >>"$FAKE_LOG"
if [ "$1" = inspect ]; then printf '4242\n'; fi
EOF
cat >"$tmp/bin/sudo" <<'EOF'
#!/bin/sh
printf 'sudo %s\n' "$*" >>"$FAKE_LOG"
EOF
chmod +x "$tmp/bin/go" "$tmp/bin/docker" "$tmp/bin/sudo"

fail() { echo "FAIL: $*" >&2; exit 1; }
log=$tmp/log
export PATH="$tmp/bin:$PATH" HOME="$tmp/config" FAKE_LOG="$log"

"$repo/scripts/live-qa-on-runner.sh" >"$tmp/out" 2>"$tmp/err" && fail "unattested runner was accepted"
[[ ! -e "$log" ]] || fail "unattested runner ran preflight"

printf 'FORGE_LIVE_QA_RUNNER=1\n' >"$HOME/.config/forge/live-qa-runner.env"
chmod 600 "$HOME/.config/forge/live-qa-runner.env"
"$repo/scripts/forge-vpn-qa.sh" exec nuclei -version
grep -qx 'preflight runner=1 container=forge-vpn-tunnel' "$log" || fail "preflight did not receive strict runner environment"
grep -q "^sudo env HOME=$HOME XDG_CONFIG_HOME=$HOME/.config unshare --mount sh -ceu" "$log" || fail "tool did not enter a private resolver mount namespace"
grep -q 'nsenter -t .* -n --setuid .* --setgid' "$log" || fail "tool did not enter tunnel network namespace"
grep -q 'nuclei -version' "$log" || fail "tool command did not reach namespace runner"
if [[ $(grep -n '^preflight' "$log" | cut -d: -f1) -ge $(grep -n '^sudo ' "$log" | cut -d: -f1) ]]; then
	fail "namespace execution was not gated by preflight"
fi

chmod 644 "$HOME/.config/forge/live-qa-runner.env"
"$repo/scripts/live-qa-on-runner.sh" >"$tmp/out" 2>"$tmp/err" && fail "insecure attestation mode was accepted"

echo "PASS: live-QA runner attestation and namespace entry fail closed"
