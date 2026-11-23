# generate.ps1 - PowerShell counterpart of ./sbom/generate.sh. Keep behaviour in sync with the .sh.
#
# Regenerate the committed CycloneDX SBOM. The scanner image is digest-pinned.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location -LiteralPath $root

$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("forge-sbom-" + [guid]::NewGuid())
$tmp = [System.IO.Path]::GetTempFileName()
New-Item -ItemType Directory -Force -Path $stage | Out-Null
try {
    git archive --format=tar HEAD | tar -xf - -C $stage
    New-Item -ItemType Directory -Force -Path 'sbom' | Out-Null
    & docker run --rm -v "${stage}:/src:ro" `
        anchore/syft@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a `
        dir:/src -o cyclonedx-json `
        --exclude './references/**' --exclude './extract/**' `
        --exclude './web/node_modules/**' --exclude './.git/**' `
        --exclude './dist/**' --exclude './data/**' --exclude './sbom/**' > $tmp
    if ($LASTEXITCODE -eq 0) { Move-Item -Force $tmp 'sbom/forge.cdx.json' }
    exit $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
