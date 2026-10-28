# stack-up.ps1 - deterministic bring-up for the FORGE smoke stack. Idempotent.
# Usage: pwsh -File .\stack-up.ps1
# Exits 0 with "STACK OK" when PG 5433 + backend 9800 + DB-backed auth endpoint are all healthy.
$ErrorActionPreference = 'Continue'
$R = $PSScriptRoot
$Repo = $PSScriptRoot

function TP([int]$p) {
  try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', $p); $o = $c.Connected; $c.Close(); return $o } catch { return $false }
}

function KPG {
  Get-CimInstance Win32_Process -Filter "name='postgres.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*$R*" -or $_.CommandLine -like '*pgsmoke*' } |
    ForEach-Object { Write-Host "  kill orphan postgres PID $($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Seconds 1
  Remove-Item "$R\pgdata\postmaster.pid" -Force -ErrorAction SilentlyContinue
}

function SPG {
  if (-not (Test-Path "$R\pg\bin\pg_ctl.exe")) { Write-Host 'PG FATAL: pg_ctl missing'; return $false }
  if (-not (Test-Path "$R\pgdata\PG_VERSION")) { Write-Host 'PG FATAL: data dir missing'; return $false }
  KPG
  & "$R\pg\bin\pg_ctl.exe" start -D "$R\pgdata" -o '-p 5433' -w -l "$R\pg-ctl.log" | Write-Host
  if (TP 5433) { Write-Host 'PG: up (pg_ctl -w)'; return $true }
  Write-Host 'PG: FAILED'; Get-Content "$R\pg-ctl.log" -Tail 8 -ErrorAction SilentlyContinue | Write-Host
  return $false
}

function SBE {
  if (-not (Test-Path "$R\forge-smoke.exe")) {
    Write-Host 'BE: binary missing, rebuilding (embedui)'
    Push-Location $Repo
    go build -tags embedui -o "$R\forge-smoke.exe" ./cmd/forge
    $c = $LASTEXITCODE
    Pop-Location
    if ($c -ne 0) { Write-Host "BE FATAL: build exit $c"; return $false }
    Write-Host 'BE: rebuilt'
  }
  $env:FORGE_PG_DSN = 'postgres://forge@127.0.0.1:5433/postgres?sslmode=disable'
  Start-Process "$R\forge-smoke.exe" -ArgumentList @('-addr', '127.0.0.1:9800', '-proxy', '127.0.0.1:9801') -WorkingDirectory $Repo -WindowStyle Hidden -RedirectStandardOutput "$R\be-out.log" -RedirectStandardError "$R\be-err.log"
  foreach ($i in 1..40) {
    Start-Sleep -Milliseconds 500
    try { $r = Invoke-WebRequest 'http://127.0.0.1:9800/api/health' -UseBasicParsing -TimeoutSec 2; if ($r.StatusCode -eq 200) { Write-Host 'BE: up'; return $true } } catch {}
  }
  Write-Host 'BE: FAILED /api/health'; return $false
}

function AUTH {
  try {
    $r = Invoke-WebRequest 'http://127.0.0.1:9800/api/auth/status' -UseBasicParsing -TimeoutSec 5
    Write-Host "AUTH: $($r.StatusCode) $($r.Content)"
    return ($r.StatusCode -eq 200)
  } catch {
    $s = 0; if ($_.Exception.Response) { $s = [int]$_.Exception.Response.StatusCode }
    Write-Host "AUTH: ERR $s"
    return $false
  }
}

if (TP 5433) { Write-Host 'PG: port 5433 ok' } else { if (-not (SPG)) { Write-Host 'STACK FAIL'; exit 1 } }
if (TP 9800) { Write-Host 'BE: port 9800 ok' } else { if (-not (SBE)) { Write-Host 'STACK FAIL'; exit 1 } }
$ok = AUTH
if (-not $ok) {
  Write-Host 'auth 503: DB link sick, full PG cycle'
  if (-not (SPG)) { Write-Host 'STACK FAIL'; exit 1 }
  foreach ($i in 1..20) { Start-Sleep -Milliseconds 500; if (AUTH) { $ok = $true; break } }
}
if ($ok) { Write-Host 'STACK OK'; exit 0 } else { Write-Host 'STACK FAIL'; exit 1 }
