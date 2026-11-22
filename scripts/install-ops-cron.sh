#!/usr/bin/env bash
# Install safe image rotation while preserving unrelated crontab entries.
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bin_dir=${FORGE_OPS_BIN_DIR:-"$HOME/bin"}
mkdir -p "$bin_dir"
install -m 0755 "$repo_dir/scripts/forge-safe-image-prune.sh" "$bin_dir/forge-safe-image-prune.sh"

existing=$(mktemp)
updated=$(mktemp)
trap 'rm -f "$existing" "$updated"' EXIT
crontab -l >"$existing" 2>/dev/null || true
grep -v 'FORGE safe image prune' "$existing" >"$updated" || true
echo "45 4 * * 0 $bin_dir/forge-safe-image-prune.sh >> $HOME/docker-prune.log 2>&1 # FORGE safe image prune" >>"$updated"
echo "5 8 * * * $bin_dir/forge-safe-image-prune.sh --if-root-used-at-least=75 >> $HOME/docker-prune.log 2>&1 # FORGE safe image prune" >>"$updated"
crontab "$updated"
