# validate-nuclei-templates.ps1 - PowerShell counterpart of ./validate-nuclei-templates.sh. Keep behaviour in sync with the .sh.
#
# Validate the self-authored FORGE nuclei exposure pack.
# Exits 0 when nuclei is absent (nothing to validate on this host), otherwise
# propagates nuclei's validation status.
$ErrorActionPreference = 'Stop'

$packDir = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\skills\nuclei-templates'))

if (-not (Get-Command nuclei -ErrorAction SilentlyContinue)) {
    Write-Output 'skipped (nuclei not installed)'
    exit 0
}

if (-not (Test-Path -LiteralPath $packDir -PathType Container)) {
    [Console]::Error.WriteLine("error: template pack not found: $packDir")
    exit 1
}

Write-Output "validating nuclei templates in $packDir"
& nuclei -validate -t $packDir
exit $LASTEXITCODE
