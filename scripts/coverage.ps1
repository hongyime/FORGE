# coverage.ps1 - PowerShell counterpart of ./coverage.sh. Keep behaviour in sync with the .sh.
#
# Coverage report for both halves of the repo.
#
#   pwsh -File scripts/coverage.ps1           # print per-package Go coverage + web coverage
#   $env:COVER_PROFILE = 'cover.out'; pwsh -File scripts/coverage.ps1
#
# Go coverage needs a reachable PostgreSQL (FORGE_PG_DSN or config.json); the
# DB-backed tests skip themselves when it is absent, and that skip is visible in
# the report. Web coverage uses the vitest v8 provider.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)

$profile = $env:COVER_PROFILE
$coverTxt = Join-Path $env:TEMP 'forge-cover.txt'

Write-Output '== Go coverage =='
if ($profile) {
    & go test -p 1 "-coverprofile=$profile" ./... | Tee-Object -FilePath $coverTxt
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Output ''
    Write-Output '-- total --'
    & go tool cover "-func=$profile" | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    & go test -p 1 -cover ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Output ''
Write-Output '== Web coverage (vitest v8) =='
if (Test-Path -LiteralPath 'web/node_modules/@vitest/coverage-v8' -PathType Container) {
    Push-Location -LiteralPath 'web'
    try {
        & npx vitest run --coverage
        $code = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    exit $code
} else {
    Write-Output 'skipped: @vitest/coverage-v8 is not installed (npm --prefix web i -D @vitest/coverage-v8)'
}
