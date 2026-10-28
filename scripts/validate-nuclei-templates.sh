#!/usr/bin/env bash
# Validate the self-authored FORGE nuclei exposure pack.
# Exits 0 when nuclei is absent (nothing to validate on this host), otherwise
# propagates nuclei's validation status.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
pack_dir="$script_dir/../skills/nuclei-templates"

if ! command -v nuclei >/dev/null 2>&1; then
  echo "skipped (nuclei not installed)"
  exit 0
fi

if [ ! -d "$pack_dir" ]; then
  echo "error: template pack not found: $pack_dir" >&2
  exit 1
fi

echo "validating nuclei templates in $pack_dir"
nuclei -validate -t "$pack_dir"
