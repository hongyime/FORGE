# check.ps1 - PowerShell counterpart of ./sbom/check.sh. Keep behaviour in sync with the .sh.
#
# Fail when the committed SBOM is stale. Timestamps and the random serial are
# ignored; everything else (components, versions, hashes) must match.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location -LiteralPath $root
$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("forge-sbom-" + [guid]::NewGuid())
$tmp = [System.IO.Path]::GetTempFileName()
New-Item -ItemType Directory -Force -Path $stage | Out-Null

# Same comparison as the .sh heredoc: drop the serial and the metadata
# timestamp, then require the remaining document to be identical.
$compare = @'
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
'@

try {
    git archive --format=tar HEAD | tar -xf - -C $stage
    & docker run --rm -v "${stage}:/src:ro" `
        anchore/syft@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a `
        dir:/src -o cyclonedx-json `
        --exclude './references/**' --exclude './extract/**' `
        --exclude './web/node_modules/**' --exclude './.git/**' `
        --exclude './dist/**' --exclude './data/**' --exclude './sbom/**' > $tmp
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $py = 'python3'
    if (-not (Get-Command python3 -ErrorAction SilentlyContinue)) { $py = 'python' }
    & $py -c $compare $tmp 'sbom/forge.cdx.json'
    exit $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
