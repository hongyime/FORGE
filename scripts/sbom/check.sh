#!/usr/bin/env bash
# Fail when the committed SBOM is stale. Timestamps and the random serial are
# ignored; everything else (components, versions, hashes) must match.
set -euo pipefail
cd "$(dirname "$0")/../.."
stage="$(mktemp -d)"
tmp="$(mktemp)"
trap 'rm -rf "$stage" "$tmp"' EXIT
git archive --format=tar HEAD | tar -xf - -C "$stage"
src="$stage"
if command -v cygpath >/dev/null 2>&1; then src="$(cygpath -w "$stage")"; fi
docker run --rm -v "$src:/src:ro" \
  anchore/syft@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a \
  dir:/src -o cyclonedx-json \
  --exclude './references/**' --exclude './extract/**' \
  --exclude './web/node_modules/**' --exclude './.git/**' \
  --exclude './dist/**' --exclude './data/**' --exclude './sbom/**' > "$tmp"

PY=python3
if ! command -v python3 >/dev/null 2>&1; then PY=python; fi
"$PY" - "$tmp" "sbom/forge.cdx.json" <<'PY'
import json, sys
def norm(p):
    d = json.load(open(p, encoding="utf-8"))
    d.pop("serialNumber", None)
    md = d.get("metadata") or {}
    md.pop("timestamp", None)
    d["metadata"] = md
    return d
a, b = (norm(p) for p in sys.argv[1:3])
if a != b:
    print("SBOM is stale: run scripts/sbom/generate.sh and commit sbom/forge.cdx.json", file=sys.stderr)
    raise SystemExit(1)
print("SBOM is current")
PY
