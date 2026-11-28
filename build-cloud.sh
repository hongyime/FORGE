#!/usr/bin/env bash
set -euo pipefail

echo "[*] Building Frontend..."
cd web
npm ci
npm run build:static
cd ..

echo "[*] Copying static assets..."
mkdir -p server/webui/dist
cp -r web/out/* server/webui/dist/

echo "[*] Compiling Go Backend..."
CGO_ENABLED=0 go build -tags embedui -o forge ./cmd/forge

echo "[+] Build Completed successfully!"
