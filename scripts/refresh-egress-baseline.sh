#!/bin/sh
# Automatic residential-baseline maintenance for the egress gate.
#
# The enforce-mode leak check compares the live egress IP against
# FORGE_EGRESS_RESIDENTIAL_BASELINE in .env. That baseline goes stale when
# the ISP rotates the home IP. The home IP can only be measured while the
# tunnel is DOWN (while connected, probes return the VPN exit IP), so this
# script runs on a user cron (every 15 min):
#
#   - tunnel Connected        -> nothing to measure, exit 0 (baseline stands)
#   - tunnel Disconnected     -> measure public IP; if it differs from the
#                                stored baseline, update .env and recreate
#                                ONLY the forge service (same image, no
#                                rebuild) so the new baseline takes effect.
#
# It never connects/disconnects the VPN, never touches routes/firewall, and
# never prints the IP address. Residual window: if the ISP rotates the IP
# while the tunnel stays up for weeks, the baseline is stale until the next
# tunnel-down measurement; the structural fix is a container tunnel sidecar
# (see docs/egress-nordvpn.md), after which no baseline is needed at all.
set -eu

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_dir"

status=$(nordvpn status 2>/dev/null | head -n 1 || true)
case "$status" in
*Connected*)
	exit 0
	;;
esac

home_ip=$(curl -fsS --max-time 10 https://api.ipify.org 2>/dev/null || true)
case "$home_ip" in
*.*.*.*) ;;
*)
	exit 0
	;;
esac

current=$(sed -n 's/^FORGE_EGRESS_RESIDENTIAL_BASELINE=//p' .env 2>/dev/null | head -n 1)
if [ "$home_ip" = "$current" ]; then
	exit 0
fi

HOME_IP="$home_ip" python3 - <<'PYEOF'
import os, pathlib

ip = os.environ["HOME_IP"].strip()
p = pathlib.Path(".env")
lines = p.read_text().splitlines() if p.exists() else []
out, done = [], False
for line in lines:
    if line.startswith("FORGE_EGRESS_RESIDENTIAL_BASELINE="):
        out.append("FORGE_EGRESS_RESIDENTIAL_BASELINE=" + ip)
        done = True
    else:
        out.append(line)
if not done:
    out.append("FORGE_EGRESS_RESIDENTIAL_BASELINE=" + ip)
p.write_text("\n".join(out) + "\n")
PYEOF

echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) baseline rotated; recreating forge service (same image)"
./scripts/forge-compose.sh up -d --force-recreate forge >/dev/null 2>&1 || true
