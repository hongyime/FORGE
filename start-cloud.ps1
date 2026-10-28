# start-cloud.ps1 - PowerShell counterpart of ./start-cloud.sh. Keep behaviour in sync with the .sh.
#
# The cloud platform assigns PORT, so the app must listen on that port; default paths
# for skills and data are left untouched.
#
# Usage:
#   $env:PORT = '8080'; pwsh -File .\start-cloud.ps1

$ErrorActionPreference = 'Stop'

if (-not $env:PORT) {
    [Console]::Error.WriteLine('start-cloud.ps1: PORT environment variable must be set')
    exit 1
}

Set-Location -LiteralPath $PSScriptRoot
Write-Output "[*] Starting FORGE Server on port :$($env:PORT)"
& (Join-Path $PSScriptRoot 'forge.exe') -addr ":$($env:PORT)"
exit $LASTEXITCODE
