# check.ps1 - PowerShell counterpart of ./sbom/check.sh. Keep behaviour in sync with the .sh.
#
# Fail when the committed SBOM is stale. Timestamps and the random serial are
# ignored; everything else (components, versions, hashes) must match.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location -LiteralPath $root
$tmp = Join-Path $root 'sbom\.check.cdx.json'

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
    # cygpath -w equivalent: docker needs the absolute Windows path.
    $src = (Get-Location).Path
    & docker run --rm -v "${src}:/src" `
        anchore/syft@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a `
        dir:/src -o cyclonedx-json `
        --exclude './references/**' --exclude './extract/**' `
        --exclude './web/node_modules/**' --exclude './.git/**' `
        --exclude './dist/**' --exclude './data/**' > $tmp
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $py = 'python3'
    if (-not (Get-Command python3 -ErrorAction SilentlyContinue)) { $py = 'python' }
    & $py -c $compare $tmp 'sbom/forge.cdx.json'
    exit $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
}
