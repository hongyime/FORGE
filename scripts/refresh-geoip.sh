#!/bin/sh
# Monthly GeoLite2 refresh: re-download City + ASN databases into the
# gitignored data/geoip/ runtime dir (container paths
# /app/data/geoip/*.mmdb via the ./data bind mount). Source is the P3TERX
# weekly mirror of MaxMind GeoLite2 (official downloads need a MaxMind
# account/license key). Downloads land in .tmp and replace atomically only
# when they look like real databases (>1MB), so a failed fetch never
# clobbers the working copy. No forge restart needed: the reader path is
# unchanged and Lookup reopens on path change only; data refreshes are
# picked up on next forge restart (monthly cadence is fine for GeoIP).
set -eu

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_dir"
mkdir -p data/geoip

fetch() {
	url=$1
	dest=$2
	tmp="$dest.tmp"
	if curl -fsSL --max-time 600 -o "$tmp" "$url" && [ "$(stat -c %s "$tmp")" -gt 1000000 ]; then
		mv "$tmp" "$dest"
		echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) refreshed $dest ($(stat -c %s "$dest") bytes)"
	else
		rm -f "$tmp"
		echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) WARNING refresh failed for $dest; keeping previous copy" >&2
		return 1
	fi
}

fetch https://git.io/GeoLite2-City.mmdb data/geoip/GeoLite2-City.mmdb || true
fetch https://git.io/GeoLite2-ASN.mmdb data/geoip/GeoLite2-ASN.mmdb || true
