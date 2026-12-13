#!/usr/bin/env bash
# Deterministic proof for scripts/ops-pipeline-probe.sh with fake curl/jq.
# Asserts the probe never calls nordvpn or docker.
set -uo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

cat > "$tmp/bin/curl" <<'EOF'
#!/usr/bin/env bash
for a in "$@"; do last=$a; done
case "$last" in
  *"/api/health")
    [[ ${FAKE_HEALTH_FAIL:-0} == 1 ]] && exit 28
    printf '{"ok":true}\n'
    ;;
  *"campaign/telemetry"*)
    [[ ${FAKE_TELEMETRY_FAIL:-0} == 1 ]] && exit 22
    cat "${FAKE_TELEMETRY_FILE:?}"
    ;;
  *) echo "unexpected curl url: $last" >&2; exit 99 ;;
esac
EOF

cat > "$tmp/bin/jq" <<'EOF'
#!/usr/bin/env python3
import json, sys, datetime
args = [a for a in sys.argv[1:] if a != "-r" and a != "-e"]
data = sys.stdin.read()
filt = args[-1] if args else "."
if filt == ".":
    try:
        json.loads(data)
    except Exception:
        sys.exit(1)
    print(data)
    raise SystemExit(0)
if filt == "fromdateiso8601":
    s = data.strip().strip('"')
    dt = datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    print(int(dt.timestamp()))
    raise SystemExit(0)
obj = json.loads(data)
key = filt.strip(".").split(" ")[0].split("//")[0].strip()
val = obj.get(key)
if val is None:
    if "// empty" in filt:
        raise SystemExit(0)
    val = "unknown" if "//" in filt and '"unknown"' in filt else 0
print(val)
EOF

for banned in nordvpn docker tailscale; do
	cat > "$tmp/bin/$banned" <<EOF
#!/usr/bin/env bash
echo "BANNED-CALLED: $banned" >> "$tmp/banned.log"
exit 99
EOF
done
chmod +x "$tmp/bin/"*

export PATH="$tmp/bin:$PATH"
probe="$repo_dir/scripts/ops-pipeline-probe.sh"
export FORGE_DEPLOY_BEARER_TOKEN="test-token-not-real"

fail() { echo "FAIL: $*" >&2; exit 1; }

write_telemetry() {
	cat > "$FAKE_TELEMETRY_FILE" <<EOF
{"generated_at":"2026-12-13T04:00:00Z","vpn_state":"$1","consecutive_intake_failures":$2,"last_intake_failure_class":"$3","last_successful_feed_intake_at":$4}
EOF
}
export FAKE_TELEMETRY_FILE="$tmp/telemetry.json"

run_probe() { "$probe" > "$tmp/out" 2>&1; echo $?; }

# Healthy: fresh intake (04:00 generated, 03:50 success = 10m <= 15m).
write_telemetry connected 0 "" '"2026-12-13T03:50:00Z"'
rc=$(run_probe); [[ $rc -eq 0 ]] || fail "healthy probe rc=$rc: $(cat "$tmp/out")"
grep -q '^PASS: host health' "$tmp/out" || fail "healthy missing health PASS"

# Host timeout.
write_telemetry connected 0 "" '"2026-12-13T03:50:00Z"'
rc=$(FAKE_HEALTH_FAIL=1 run_probe); [[ $rc -ne 0 ]] || fail "host timeout must fail"
grep -q '^FAIL: host health' "$tmp/out" || fail "host timeout missing FAIL line"

# 401 / transport failure on telemetry.
write_telemetry connected 0 "" '"2026-12-13T03:50:00Z"'
rc=$(FAKE_TELEMETRY_FAIL=1 run_probe); [[ $rc -ne 0 ]] || fail "telemetry failure must fail"

# VPN disconnected.
write_telemetry disconnected 0 "" '"2026-12-13T03:50:00Z"'
rc=$(run_probe); [[ $rc -ne 0 ]] || fail "disconnected VPN must fail"
grep -q 'vpn_state=disconnected' "$tmp/out" || fail "missing vpn FAIL detail"

# Intake failure streak.
write_telemetry connected 3 intake_http_403 '"2026-12-13T03:50:00Z"'
rc=$(run_probe); [[ $rc -ne 0 ]] || fail "failure streak must fail"

# Stale intake (2h old).
write_telemetry connected 0 "" '"2026-12-13T02:00:00Z"'
rc=$(run_probe); [[ $rc -ne 0 ]] || fail "stale intake must fail"

# Missing last-success: strict fails, grace override passes freshness check.
write_telemetry connected 0 "" 'null'
rc=$(run_probe); [[ $rc -ne 0 ]] || fail "missing last-success must fail strictly"
rc=$(FORGE_PIPELINE_ALLOW_NO_INTAKE=1 run_probe); [[ $rc -eq 0 ]] || fail "grace override must pass: $(cat "$tmp/out")"

# Missing token.
rc=$(env -u FORGE_DEPLOY_BEARER_TOKEN "$probe" > "$tmp/out" 2>&1; echo $?)
[[ $rc -ne 0 ]] || fail "missing token must fail"
grep -q 'FAIL: FORGE_DEPLOY_BEARER_TOKEN is not set' "$tmp/out" || fail "missing token message wrong"

[[ ! -e "$tmp/banned.log" ]] || fail "probe called a banned command: $(cat "$tmp/banned.log")"

echo "PASS: ops-pipeline-probe"
