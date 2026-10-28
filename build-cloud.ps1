# build-cloud.ps1 - PowerShell counterpart of ./build-cloud.sh. Keep behaviour in sync with the .sh.
#
# 1. install frontend (Next.js) dependencies and build the static assets
# 2. copy the static output where Go can embed it
# 3. compile the single Go binary with the embedui tag
#
# Usage:
#   pwsh -File .\build-cloud.ps1

$ErrorActionPreference = 'Stop'

Write-Output '[*] Building Frontend...'
Push-Location -LiteralPath (Join-Path $PSScriptRoot 'web')
try {
    & npm ci
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & npm run build:static
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Output '[*] Copying static assets...'
$dist = Join-Path $PSScriptRoot 'server\webui\dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot 'web\out\*') -Destination $dist -Recurse -Force

Write-Output '[*] Compiling Go Backend...'
# -o forge.exe, not -o forge: Go writes an explicit -o verbatim on Windows, and the
# sibling launchers resolve .\forge.exe.
$prevCgo = $env:CGO_ENABLED
$env:CGO_ENABLED = '0'
Push-Location -LiteralPath $PSScriptRoot
try {
    & go build -tags embedui -o forge.exe ./cmd/forge
    $buildCode = $LASTEXITCODE
} finally {
    Pop-Location
    $env:CGO_ENABLED = $prevCgo
}
if ($buildCode -ne 0) { exit $buildCode }

Write-Output '[+] Build Completed successfully!'
