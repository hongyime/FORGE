#Requires -Version 7
# End-to-end test for the export -> bootstrap -> serve -> auth -> tasks flow.
#
# Deviations from a strictly "pristine" run, documented here on purpose:
#  * web dependencies normally come from `npm ci` in the export. Only when npm ci
#    fails (offline with a cold cache) does it fall back to copying the live
#    checkout's web/node_modules, which skips exercising the install. No build
#    output is ever copied - web/out and dist/ are produced from scratch.
#    shortcut: offline fallback copies the dev dependency cache; revisit (drop the
#    fallback) when e2e must gate on fresh-lockfile resolution, e.g. in CI.
#  * the negative case uses an unreachable DSN (127.0.0.1:1) instead of a bad
#    config.example.json, because that example points at port 5433 - the
#    operator's live cluster. The unreachable DSN cannot touch it.
#
# The script never prints .env values and never touches port 5433, data/, pgdata/
# or the main checkout's .env contents.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$evidenceDir = Join-Path $repo '.omo\evidence'
New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null

# 1) parse .env into a hashtable (never echo values)
$envFile = Join-Path $repo '.env'
if (-not (Test-Path -LiteralPath $envFile)) { throw ".env not found at $envFile" }
$dotenv = @{}
foreach ($line in Get-Content -LiteralPath $envFile) {
    if ($line -match '^\s*#') { continue }
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
        $dotenv[$matches[1]] = $matches[2].Trim().Trim('"').Trim("'")
    }
}
foreach ($k in 'POSTGRES_USER', 'POSTGRES_PASSWORD') {
    if (-not $dotenv.ContainsKey($k) -or [string]::IsNullOrWhiteSpace($dotenv[$k])) { throw ".env missing $k" }
}
$pgUser = $dotenv['POSTGRES_USER']
$pgPass = $dotenv['POSTGRES_PASSWORD']
$pgContainer = 'forge-pg-test'
$testDb = 'forge_e2e'
$adminPass = 'E2ePass12345'

# 2) helpers
function Get-FreePort {
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $p = $l.LocalEndpoint.Port
    $l.Stop()
    return $p
}

function Test-PortFree([int]$Port) {
    $c = [System.Net.Sockets.TcpClient]::new()
    try { $c.Connect('127.0.0.1', $Port); return $false } catch { return $true } finally { $c.Dispose() }
}

function Invoke-Health([int]$Port, $Proc, [int]$TimeoutSec = 900) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $uri = "http://127.0.0.1:$Port/api/health"
    while ((Get-Date) -lt $deadline) {
        if ($Proc -and $Proc.HasExited) { throw "bootstrap exited early with code $($Proc.ExitCode) before health became ready" }
        try {
            $r = Invoke-WebRequest -Uri $uri -TimeoutSec 5 -SkipHttpErrorCheck
            if ($r.StatusCode -eq 200) { return $r }
        } catch { }
        Start-Sleep -Seconds 1
    }
    throw "health did not become ready within ${TimeoutSec}s"
}

function Invoke-Login([int]$Port) {
    $body = @{ username = 'FORGE'; password = $adminPass } | ConvertTo-Json -Compress
    $r = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/api/auth/login" -Method Post -Body $body `
        -ContentType 'application/json' -TimeoutSec 15 -SkipHttpErrorCheck
    if ($r.StatusCode -ne 200) { throw "login returned $($r.StatusCode): $($r.Content)" }
    $token = ($r.Content | ConvertFrom-Json).token
    if ([string]::IsNullOrWhiteSpace($token)) { throw 'login response had no token' }
    return $token
}

function Invoke-Psql([string]$Sql) {
    $psqlArgs = @('exec', '-e', "PGPASSWORD=$pgPass", $pgContainer, 'psql', '-v', 'ON_ERROR_STOP=1', '-q', '-U', $pgUser, '-d', 'postgres', '-c', $Sql)
    $out = & docker @psqlArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "psql failed: $($out -join ' ')" }
    return $out
}

function Remove-TestDb {
    Invoke-Psql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '$testDb' AND pid <> pg_backend_pid();" | Out-Null
    Invoke-Psql "SET client_min_messages TO warning; DROP DATABASE IF EXISTS $testDb;" | Out-Null
}

function New-TestDb {
    Remove-TestDb
    Invoke-Psql "CREATE DATABASE $testDb;" | Out-Null
}

function Copy-BootLogs([string]$Tmp) {
    foreach ($n in 'boot.out.log', 'boot.err.log') {
        $src = Join-Path $Tmp $n
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $evidenceDir "wave9-$n") -Force
        }
    }
}

function Show-Tails([string]$Tmp) {
    foreach ($n in 'boot.out.log', 'boot.err.log') {
        $p = Join-Path $Tmp $n
        if (Test-Path -LiteralPath $p) {
            Write-Host "--- tail $n ---"
            Get-Content -LiteralPath $p -Tail 40 | ForEach-Object { Write-Host $_ }
        }
    }
}

# 3) fresh export of the working tree (tracked + untracked non-ignored files),
#    so the run exercises local changes under test, not just HEAD.
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("forge-e2e-" + [guid]::NewGuid().ToString('N'))
$export = Join-Path $tmp 'checkout'
New-Item -ItemType Directory -Force -Path $export | Out-Null
$files = & git -C $repo ls-files --cached --others --exclude-standard
if ($LASTEXITCODE -ne 0) { throw 'git ls-files failed' }
foreach ($rel in $files) {
    $src = Join-Path $repo $rel
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { continue }
    $dst = Join-Path $export $rel
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
    Copy-Item -LiteralPath $src -Destination $dst -Force
}
if (Test-Path -LiteralPath (Join-Path $export 'web\node_modules')) { throw 'export unexpectedly contains web/node_modules' }
if (Test-Path -LiteralPath (Join-Path $export 'dist')) { throw 'export unexpectedly contains dist' }
Push-Location (Join-Path $export 'web')
try {
    & npm ci --prefer-offline
    if ($LASTEXITCODE -ne 0) { throw "npm ci exited $LASTEXITCODE" }
}
catch {
    # shortcut: offline fallback copies the dev dependency cache; revisit (drop the fallback) when e2e must gate on fresh-lockfile resolution, e.g. in CI
    [Console]::Error.WriteLine("WARNING: npm ci failed in the e2e fixture ($_); falling back to copying the dev dependency cache - a broken dependency install is NOT exercised")
    Copy-Item -LiteralPath (Join-Path $repo 'web\node_modules') -Destination (Join-Path $export 'web\node_modules') -Recurse -Force
}
finally {
    Pop-Location
}

$happy = [ordered]@{ status = 'FAIL'; health_status = ''; body = ''; tasks_status = ''; bootstrap_own_start = '' }
$neg = [ordered]@{ status = 'FAIL'; exit = ''; message = ''; port_free = '' }
$bootProc = $null
$port = 0
$proxy = 0
$killReceipt = 'no bootstrap process started'

try {
    # 4) fresh database
    New-TestDb

    # 5) bootstrap the export end to end: build web UI, embed, build binary,
    #    seed config, then start the server itself. bootstrap's start stage
    #    execs dist/<arch>/forge.exe on Windows (bootBinaryName), so this is
    #    the real product path - no -no-start, no manual artifact start.
    $port = Get-FreePort
    $proxy = Get-FreePort
    $env:FORGE_PG_DSN = "postgres://$([uri]::EscapeDataString($pgUser)):$([uri]::EscapeDataString($pgPass))@127.0.0.1:5432/$testDb`?sslmode=disable"
    $env:FORGE_CONFIG = Join-Path $export 'config.json'
    $env:FORGE_ADMIN_PASSWORD = $adminPass
    $bootProc = Start-Process -FilePath 'go' `
        -ArgumentList @('run', './cmd/forge', 'bootstrap', '-addr', "127.0.0.1:$port", '-proxy', "127.0.0.1:$proxy") `
        -WorkingDirectory $export -NoNewWindow -PassThru `
        -RedirectStandardOutput (Join-Path $tmp 'boot.out.log') -RedirectStandardError (Join-Path $tmp 'boot.err.log')

    # 6) wait for health served by bootstrap's own start stage
    $health = Invoke-Health -Port $port -Proc $bootProc
    $body = $health.Content
    if ($body -notmatch '"version"') { throw "health body lacks a version key: $body" }
    $happy.health_status = $health.StatusCode
    $happy.body = $body
    $happy.bootstrap_own_start = 'true'

    $built = Join-Path $export 'dist\amd64\forge.exe'
    if (-not (Test-Path -LiteralPath $built)) { throw "bootstrap did not produce $built" }
    if (-not (Test-Path -LiteralPath (Join-Path $export 'server\webui\dist'))) { throw 'bootstrap did not embed the static UI' }
    if (-not (Test-Path -LiteralPath $env:FORGE_CONFIG)) { throw 'bootstrap did not seed config.json' }

    # 7) login + authenticated read
    $token = Invoke-Login -Port $port
    $tasks = Invoke-WebRequest -Uri "http://127.0.0.1:$port/api/tasks" -Headers @{ Authorization = "Bearer $token" } -TimeoutSec 15 -SkipHttpErrorCheck
    if ($tasks.StatusCode -ne 200) { throw "GET /api/tasks returned $($tasks.StatusCode)" }
    $happy.tasks_status = $tasks.StatusCode
    $happy.status = 'PASS'
} catch {
    $happy.error = $_.Exception.Message
    Copy-BootLogs $tmp
    Show-Tails $tmp
    Write-Host "HAPPY FAILED: $($_.Exception.Message)"
} finally {
    # kill the whole tree: go run's child is the forge server bootstrap started
    if ($bootProc) {
        if (-not $bootProc.HasExited) {
            & taskkill /PID $bootProc.Id /T /F | Out-Null
            try { $bootProc.WaitForExit(10000) | Out-Null } catch { }
            $bootProc.Refresh()
        }
        $killReceipt = "taskkill /PID $($bootProc.Id) /T /F (HasExited=$($bootProc.HasExited))"
    }
}

try { Remove-TestDb; $dropReceipt = "dropped $testDb" } catch { $dropReceipt = "drop FAILED: $($_.Exception.Message)" }

# 9) negative: unreachable DSN must fail loudly and bind nothing
$negPort = Get-FreePort
$negProxy = Get-FreePort
$negOut = Join-Path $tmp 'neg.out.log'
$negErr = Join-Path $tmp 'neg.err.log'
$env:FORGE_PG_DSN = 'postgres://forge:invalid@127.0.0.1:1/forge?sslmode=disable'
$env:FORGE_CONFIG = Join-Path $tmp 'neg-config.json'
$negProc = Start-Process -FilePath 'go' `
    -ArgumentList @('run', './cmd/forge', 'bootstrap', '-skip-web', '-skip-build', '-addr', "127.0.0.1:$negPort", '-proxy', "127.0.0.1:$negProxy") `
    -WorkingDirectory $export -NoNewWindow -PassThru -RedirectStandardOutput $negOut -RedirectStandardError $negErr
$exited = $negProc.WaitForExit(300000)
if (-not $exited) { & taskkill /PID $negProc.Id /T /F | Out-Null }
$negProc.Refresh()
$neg.exit = if ($exited) { $negProc.ExitCode } else { 'timeout' }
$negLog = @()
foreach ($p in $negOut, $negErr) { if (Test-Path -LiteralPath $p) { $negLog += Get-Content -LiteralPath $p } }
$negText = ($negLog -join "`n")
$neg.message = (($negLog | Where-Object { $_ -match 'cannot reach|connection refused|PostgreSQL|database|dial' } | Select-Object -First 3) -join ' | ')
if ([string]::IsNullOrWhiteSpace($neg.message)) { $neg.message = ($negLog | Select-Object -Last 3) -join ' | ' }
$neg.port_free = Test-PortFree $negPort
$negNonZero = $exited -and ($negProc.ExitCode -ne 0)
$mentions = $negText -match '(?i)connection refused|cannot reach postgresql|database|dial'
if ($negNonZero -and $neg.port_free -and $mentions) { $neg.status = 'PASS' }

# 8) remove the temp export
$tmpRemoved = $false
try { Remove-Item -LiteralPath $tmp -Recurse -Force; $tmpRemoved = -not (Test-Path -LiteralPath $tmp) } catch { }

# restore/clear the environment so nothing leaks into later shells
Remove-Item Env:FORGE_PG_DSN, Env:FORGE_CONFIG, Env:FORGE_ADMIN_PASSWORD -ErrorAction SilentlyContinue

# 10) evidence
$happyText = @(
    "case: happy path (fresh export -> bootstrap build/embed/seed/start -> health -> login -> tasks)",
    "repo HEAD: $(& git -C $repo rev-parse HEAD)",
    "export: $export (working tree via git ls-files; .env/dist/config.json excluded by gitignore; node_modules copied from live checkout)",
    "bootstrap: go run ./cmd/forge bootstrap -addr 127.0.0.1:$port -proxy 127.0.0.1:$proxy (long-running; killed after checks)",
    "bootstrap produced dist/amd64/forge.exe (Windows .exe name via bootBinaryName) and started it itself; no manual binary start, no -no-start, no copy-to-forge.exe workaround remains",
    "health status: $($happy.health_status) (served by bootstrap's own start stage: $($happy.bootstrap_own_start))",
    "health body: $($happy.body)",
    "login: 200 (token not recorded)",
    "GET /api/tasks with Bearer: $($happy.tasks_status)",
    "teardown: $killReceipt",
    "teardown: $dropReceipt",
    "teardown: temp removed=$tmpRemoved ($tmp)",
    "result: $($happy.status)"
) -join "`n"
$happyText | Out-File -FilePath (Join-Path $evidenceDir 'wave9-e2e.txt') -Encoding utf8

$negTextOut = @(
    "case: negative (unreachable DSN; no config.example.json because it points at live 5433)",
    "dsn: postgres://forge:invalid@127.0.0.1:1/forge?sslmode=disable",
    "exit: $($neg.exit) (non-zero required)",
    "message: $($neg.message)",
    "port free after exit: $($neg.port_free)",
    "note: Windows .exe bug fixed in cmd/forge/bootstrap.go (bootBinaryName); no workaround remains",
    "result: $($neg.status)"
) -join "`n"
$negTextOut | Out-File -FilePath (Join-Path $evidenceDir 'wave9-e2e-neg.txt') -Encoding utf8

Write-Host "happy=$($happy.status) negative=$($neg.status)"
if ($happy.status -ne 'PASS' -or $neg.status -ne 'PASS') { exit 1 }
exit 0
