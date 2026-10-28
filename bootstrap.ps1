# bootstrap.ps1 - thin wrapper around `forge bootstrap`.
#
# Resolves the forge binary in the following order:
#   1. $env:FORGE_BIN                       (authoritative when set; must exist)
#   2. dist/<arch>/forge.exe or forge        (arch from `go env GOARCH`, default amd64)
#   3. .\forge.exe
#   4. `forge` on PATH
#   5. `go run ./cmd/forge bootstrap` when no binary exists but Go is installed
#      (a fresh checkout needs no prebuilt artifact)
#
# Usage:
#   pwsh -File bootstrap.ps1 --dry-run
#   pwsh -File bootstrap.ps1 -DryRun
#   pwsh -File bootstrap.ps1 --dry-run --verbose
#
# Override the binary:
#   $env:FORGE_BIN = 'C:\path\to\forge.exe'; pwsh -File bootstrap.ps1 --dry-run
#
# Every argument is passed through verbatim to `forge bootstrap`; this
# wrapper does not parse or filter flags.

if ($env:FORGE_BIN) {
    $bin = $env:FORGE_BIN
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        Write-Error "bootstrap.ps1: forge binary not found; build it first (dist/<arch>/forge.exe) or set FORGE_BIN"
        exit 2
    }
} else {
    $arch = 'amd64'
    try {
        $goArch = & go env GOARCH 2>$null
        if ($LASTEXITCODE -eq 0 -and $goArch) { $arch = "$goArch".Trim() }
    } catch { }

    $bin = $null
    foreach ($cand in @("dist\$arch\forge.exe", "dist\$arch\forge", '.\forge.exe')) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) { $bin = $cand; break }
    }
    if (-not $bin) {
        $cmd = Get-Command forge -ErrorAction SilentlyContinue
        if ($cmd) { $bin = $cmd.Source }
    }
    if (-not $bin) {
        $go = Get-Command go -ErrorAction SilentlyContinue
        if ($go) {
            Push-Location -LiteralPath $PSScriptRoot
            try {
                & go run ./cmd/forge bootstrap @args
                exit $LASTEXITCODE
            } finally {
                Pop-Location
            }
        }
        Write-Error "bootstrap.ps1: forge binary not found; build it first (dist/<arch>/forge.exe), install Go, or set FORGE_BIN"
        exit 2
    }
}

& $bin bootstrap @args
exit $LASTEXITCODE
