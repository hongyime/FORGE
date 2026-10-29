# release.ps1 - PowerShell counterpart of ./release.sh. Keep behaviour in sync with the .sh.
#
# Build a self-contained FORGE release: embedded UI, linux binaries for amd64 and
# arm64, and a container that carries every tool the shipped recipes invoke.
#
# Nuclei templates are cloned inside the image at the tag pinned in the
# Dockerfile; they are never committed to this repository.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)

$image = if ($env:IMAGE) { $env:IMAGE } else { 'forge' }
$tag = if ($env:TAG) { $env:TAG } else { 'release' }

$smoke = @'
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
'@

Write-Output '==> building static UI'
Push-Location -LiteralPath 'web'
try {
    & npm ci
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & npm run build:static
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Output '==> embedding UI'
if (Test-Path -LiteralPath 'server/webui/dist') {
    Remove-Item -LiteralPath 'server/webui/dist' -Recurse -Force
}
New-Item -ItemType Directory -Force -Path 'server/webui/dist' | Out-Null
Get-ChildItem -LiteralPath 'web/out' -Force | Copy-Item -Destination 'server/webui/dist' -Recurse -Force

Write-Output '==> building linux binaries'
$prevCgo = $env:CGO_ENABLED
$prevGoos = $env:GOOS
$prevGoarch = $env:GOARCH
try {
    foreach ($arch in @('amd64', 'arm64')) {
        New-Item -ItemType Directory -Force -Path "dist/$arch" | Out-Null
        $env:CGO_ENABLED = '0'
        $env:GOOS = 'linux'
        $env:GOARCH = $arch
        & go build -tags embedui -trimpath -o "dist/$arch/forge" ./cmd/forge
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
} finally {
    $env:CGO_ENABLED = $prevCgo
    $env:GOOS = $prevGoos
    $env:GOARCH = $prevGoarch
}

Write-Output '==> building image (clones nuclei templates, asserts every tool)'
& docker build -t "${image}:${tag}" .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output '==> smoke-testing the bundle'
& docker run --rm --entrypoint sh "${image}:${tag}" -lc $smoke
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output "release image: ${image}:${tag}"
