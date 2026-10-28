# generate.ps1 - PowerShell counterpart of ./sbom/generate.sh. Keep behaviour in sync with the .sh.
#
# Regenerate the committed CycloneDX SBOM. The scanner image is digest-pinned.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location -LiteralPath $root

# cygpath -w equivalent: docker needs the absolute Windows path.
$src = (Get-Location).Path
New-Item -ItemType Directory -Force -Path 'sbom' | Out-Null
& docker run --rm -v "${src}:/src" `
    anchore/syft@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a `
    dir:/src -o cyclonedx-json `
    --exclude './references/**' --exclude './extract/**' `
    --exclude './web/node_modules/**' --exclude './.git/**' `
    --exclude './dist/**' --exclude './data/**' > sbom/forge.cdx.json
exit $LASTEXITCODE
