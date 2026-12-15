#!/bin/sh
# Monthly GeoLite2 refresh: re-download City + ASN databases into the
# gitignored data/geoip/ runtime dir (container paths
# /app/data/geoip/*.mmdb via the ./data bind mount). Preferred source is
# official MaxMind download when FORGE_MAXMIND_LICENSE_KEY is present in
# .env (value never printed); falls back to the P3TERX weekly mirror of
# GeoLite2. Downloads land in .tmp and replace atomically only when they
# look like real databases (>1MB), so a failed fetch never clobbers the
# working copy. No forge restart needed: the reader path is unchanged and
# Lookup reopens on path change only; data refreshes are picked up on
# next forge restart (monthly cadence is fine for GeoIP).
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

license_key=$(sed -n 's/^FORGE_MAXMIND_LICENSE_KEY=//p' .env 2>/dev/null | head -n 1)

fetch_official() {
	edition=$1
	dest=$2
	tmpd=$(mktemp -d)
	url="https://download.maxmind.com/app/geoip_download?suffix=tar.gz&edition_id=$edition&license_key=$license_key"
	if curl -fsSL --max-time 600 -o "$tmpd/dl.bin" "$url"; then
		# Official endpoint returns a tar.gz containing the .mmdb (or the
		# raw database); normalize both shapes to a bare .mmdb candidate.
		if [ "$(head -c 2 "$tmpd/dl.bin" | od -An -tx1 | tr -d ' \n')" = "1f8b" ]; then
			tar -xzf "$tmpd/dl.bin" -C "$tmpd"
			candidate=$(find "$tmpd" -name '*.mmdb' -type f | head -n 1)
		else
			candidate="$tmpd/dl.bin"
		fi
		if [ -n "$candidate" ] && [ "$(stat -c %s "$candidate")" -gt 1000000 ]; then
			mv "$candidate" "$dest"
			rm -rf "$tmpd"
			echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) refreshed $dest from official MaxMind ($(stat -c %s "$dest") bytes)"
			return 0
		fi
	fi
	rm -rf "$tmpd"
	return 1
}

fetch_edition() {
	edition=$1
	dest=$2
	mirror=$3
	if [ -n "$license_key" ]; then
		if fetch_official "$edition" "$dest"; then
			return 0
		fi
		echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) official $edition download failed; falling back to mirror" >&2
	fi
	fetch "$mirror" "$dest" || true
}

fetch_edition GeoLite2-City data/geoip/GeoLite2-City.mmdb https://git.io/GeoLite2-City.mmdb
fetch_edition GeoLite2-ASN data/geoip/GeoLite2-ASN.mmdb https://git.io/GeoLite2-ASN.mmdb
