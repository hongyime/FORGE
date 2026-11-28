#!/usr/bin/env bash
set -euo pipefail

# Render assigns PORT, so require it before starting the application.
# Keep the normal executable and skill/data paths.
: "${PORT:?PORT must be set}"
echo "[*] Starting FORGE Server on port :$PORT"
exec ./forge -addr ":$PORT"
