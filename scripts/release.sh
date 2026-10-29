#!/usr/bin/env bash
# Build a self-contained FORGE release: embedded UI, linux binaries for amd64 and
# arm64, and a container that carries every tool the shipped recipes invoke.
#
# Nuclei templates are cloned inside the image at the tag pinned in the
# Dockerfile; they are never committed to this repository.
set -euo pipefail

cd "$(dirname "$0")/.."

IMAGE="${IMAGE:-forge}"
TAG="${TAG:-release}"

echo "==> building static UI"
(cd web && npm ci && npm run build:static)

echo "==> embedding UI"
rm -rf server/webui/dist
mkdir -p server/webui/dist
cp -r web/out/. server/webui/dist/

echo "==> building linux binaries"
for arch in amd64 arm64; do
  mkdir -p "dist/${arch}"
  CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" \
    go build -tags embedui -trimpath -o "dist/${arch}/forge" ./cmd/forge
done

echo "==> building image (clones nuclei templates, asserts every tool)"
docker build -t "${IMAGE}:${TAG}" .

echo "==> smoke-testing the bundle"
docker run --rm --entrypoint sh "${IMAGE}:${TAG}" -lc '
  set -e
  for b in bash nmap dig openssl jq curl nikto ffuf nuclei \
    aws gcloud az kubectl docker redis-cli mongosh snmpwalk showmount smbclient \
    ldapsearch enum4linux-ng xfreerdp socat swaks onesixtyone ssh-audit \
    cloudfox interactsh-client impacket-secretsdump netexec pacu roadrecon \
    certipy kube-hunter cloud_enum jwt_tool chisel; do
    command -v "$b" >/dev/null 2>&1 || { echo "missing: $b"; exit 1; }
  done
  test -d /opt/nuclei-templates
  test -f /app/forge
  test -d /app/skills
  echo "bundle ok: $(nuclei -version 2>&1 | head -n 1)"
'

echo "release image: ${IMAGE}:${TAG}"
