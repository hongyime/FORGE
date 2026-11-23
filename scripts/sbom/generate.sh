#!/usr/bin/env bash
# Regenerate the committed CycloneDX SBOM. The scanner image is digest-pinned.
set -euo pipefail
cd "$(dirname "$0")/../.."
src="$PWD"
if command -v cygpath >/dev/null 2>&1; then src="$(cygpath -w "$PWD")"; fi
mkdir -p sbom
docker run --rm -v "$src:/src" \
  anchore/syft@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a \
  dir:/src -o cyclonedx-json \
  --exclude './references/**' --exclude './extract/**' \
  --exclude './web/node_modules/**' --exclude './.git/**' \
  --exclude './dist/**' --exclude './data/**' --exclude './sbom/**' > sbom/forge.cdx.json
