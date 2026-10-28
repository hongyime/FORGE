# reset-password.ps1 - PowerShell counterpart of ./reset-password.sh. Keep behaviour in sync with the .sh.
#
# =============================================================================
# FORGE administrator password reset.
#
# The login user name is fixed to FORGE. The password is stored as a bcrypt hash under the
# auth.password_hash key of the settings table. This script connects to the database, generates the
# bcrypt hash inside the database with pgcrypto, and writes it back to that key. It is fully
# compatible with the backend login check (golang.org/x/crypto/bcrypt).
#
# Two deployment modes:
#   local (default) -- connect to the database from the host with psql. Connection details come from,
#                      in order of precedence: command-line flags > --dsn/$env:FORGE_PG_DSN > config.json database.*
#   docker          -- run psql inside the postgres container via `docker compose exec` (or `docker exec`).
#                      Compose does not publish 5432 on the host by default, so psql runs inside the container.
#
# Examples:
#   ./reset-password.ps1                          # local: read config.json/environment, prompt for the new password
#   ./reset-password.ps1 -p 'NewPass!'            # local: supply the new password directly
#   ./reset-password.ps1 --dsn postgres://u:p@h:5432/forge
#   ./reset-password.ps1 -H 127.0.0.1 -P 5433 -U autopentest -W pass -d forge
#   ./reset-password.ps1 -m docker                # docker deployment (reads POSTGRES_* from .env)
#   ./reset-password.ps1 -m docker -c pg-container --exec docker
#
# Security: the new password is handed to psql through an environment variable and read with
# \getenv, so it never appears in a process argv. It is auto-escaped as :'var' (SQL injection safe).
# The database password is passed through PGPASSWORD and therefore also stays out of argv.
# =============================================================================

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
Set-Location -LiteralPath $Root

$PassKey = 'auth.password_hash'
$BcryptCost = 10

$Mode = ''          # local | docker (empty means auto-detect)
$Dsn = ''
$DbHost = ''; $DbPort = ''; $DbUser = ''; $DbPass = ''; $DbName = ''; $SslMode = ''
$Config = ''
$Container = ''     # postgres service/container name in docker mode (default postgres)
$ExecKind = ''      # compose | docker (which exec to use in docker mode; empty means auto)
$NewPass = ''
$AssumeYes = $false

function die($m) { [Console]::Error.WriteLine("Error: $m"); exit 1 }
function info($m) { [Console]::Error.WriteLine("- $m") }

function usage {
  Write-Output @'
FORGE administrator password reset.

The login user name is fixed to FORGE. The password is stored as a bcrypt hash under the
auth.password_hash key of the settings table; this script generates that hash inside the
database with pgcrypto.

Two deployment modes:
  local (default) -- connect from the host with psql. Connection details come from, in order of
                     precedence: command-line flags > --dsn/$env:FORGE_PG_DSN > config.json database.*
  docker          -- run psql inside the postgres container via `docker compose exec` (or `docker exec`).

Examples:
  ./reset-password.ps1                          # local: read config.json/environment, prompt for the new password
  ./reset-password.ps1 -p 'NewPass!'            # local: supply the new password directly
  ./reset-password.ps1 --dsn postgres://u:p@h:5432/forge
  ./reset-password.ps1 -H 127.0.0.1 -P 5433 -U autopentest -W pass -d forge
  ./reset-password.ps1 -m docker                # docker deployment (reads POSTGRES_* from .env)
  ./reset-password.ps1 -m docker -c pg-container --exec docker

Options:
  -m, --mode local|docker      Deployment mode (auto-detected when omitted).
      --dsn DSN                Full connection string; overrides the separate host/port/user fields.
  -H, --host HOST              Database host (default 127.0.0.1).
  -P, --port PORT              Database port (default 5432).
  -U, --user USER              Database user.
  -W, --db-password PASS       Database password (passed via PGPASSWORD, never argv).
  -d, --dbname NAME            Database name.
      --sslmode MODE           sslmode (default disable).
      --config PATH            config.json path (default config.json).
  -c, --container NAME         postgres container/service name in docker mode (default postgres).
      --exec compose|docker    Which exec command to use in docker mode (auto-detected when omitted).
  -p, --new-password PASS      New password (prompted twice, hidden, when omitted).
  -y, --yes                    Skip the confirmation prompt.
  -h, --help                   Show this help.
'@
  exit 0
}

# ---- argument parsing -------------------------------------------------------
$argv = @($args)
$i = 0
while ($i -lt $argv.Count) {
  $a = [string]$argv[$i]
  $val = if ($i + 1 -lt $argv.Count) { [string]$argv[$i + 1] } else { '' }
  switch -CaseSensitive ($a) {
    { $_ -cin @('-m', '--mode') } { $Mode = $val; $i += 2 }
    '--dsn' { $Dsn = $val; $i += 2 }
    { $_ -cin @('-H', '--host') } { $DbHost = $val; $i += 2 }
    { $_ -cin @('-P', '--port') } { $DbPort = $val; $i += 2 }
    { $_ -cin @('-U', '--user') } { $DbUser = $val; $i += 2 }
    { $_ -cin @('-W', '--db-password') } { $DbPass = $val; $i += 2 }
    { $_ -cin @('-d', '--dbname') } { $DbName = $val; $i += 2 }
    '--sslmode' { $SslMode = $val; $i += 2 }
    '--config' { $Config = $val; $i += 2 }
    { $_ -cin @('-c', '--container') } { $Container = $val; $i += 2 }
    '--exec' { $ExecKind = $val; $i += 2 }
    { $_ -cin @('-p', '--new-password') } { $NewPass = $val; $i += 2 }
    { $_ -cin @('-y', '--yes') } { $AssumeYes = $true; $i++ }
    { $_ -cin @('-h', '--help', '-help', '-Help') } { usage }
    default { die "unknown argument: $a (see -h for usage)" }
  }
}

# ---- read database.* from config.json (local mode, only when no connection details were given) ----
# The .sh prefers python3 and falls back to grep. PowerShell parses JSON natively instead.
function Read-ConfigJson($path) {
  $pairs = New-Object System.Collections.ArrayList
  try { $doc = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json } catch { return @() }
  $db = $doc.database
  if (-not $db) { return @() }
  # A dsn can be given directly, or the individual fields can be supplied.
  if ($db.dsn) {
    [void]$pairs.Add([pscustomobject]@{ Key = 'DSN'; Value = [string]$db.dsn })
    return $pairs
  }
  foreach ($k in @('host', 'port', 'user', 'password', 'dbname', 'sslmode')) {
    $v = $db.$k
    if ($null -ne $v) {
      [void]$pairs.Add([pscustomobject]@{ Key = $k.ToUpperInvariant(); Value = [string]$v })
    }
  }
  return $pairs
}

function Apply-ConfigFields($pairs) {
  foreach ($p in $pairs) {
    switch ($p.Key) {
      'DSN' { if (-not $Dsn) { $script:Dsn = $p.Value } }
      'HOST' { if (-not $DbHost) { $script:DbHost = $p.Value } }
      'PORT' { if (-not $DbPort) { $script:DbPort = $p.Value } }
      'USER' { if (-not $DbUser) { $script:DbUser = $p.Value } }
      'PASSWORD' { if (-not $DbPass) { $script:DbPass = $p.Value } }
      'DBNAME' { if (-not $DbName) { $script:DbName = $p.Value } }
      'SSLMODE' { if (-not $SslMode) { $script:SslMode = $p.Value } }
    }
  }
}

# ---- mode auto-detection ----------------------------------------------------
if (-not $Mode) {
  $cfgPath = if ($Config) { $Config } else { 'config.json' }
  if ($Dsn -or $DbHost -or $DbUser -or $DbName -or $env:FORGE_PG_DSN -or
      (Test-Path -LiteralPath $cfgPath -PathType Leaf)) {
    $Mode = 'local'
  } elseif ((Get-Command docker -ErrorAction SilentlyContinue) -and
            (Test-Path -LiteralPath 'docker-compose.yml' -PathType Leaf)) {
    $Mode = 'docker'
  } else {
    $Mode = 'local'
  }
}
info "Deployment mode: $Mode"

# ---- collect the new password ----------------------------------------------
if (-not $NewPass) {
  $secure = Read-Host 'New password (user name is fixed to FORGE)' -AsSecureString
  $NewPass = ConvertFrom-SecureString -SecureString $secure -AsPlainText
  if (-not $NewPass) { die 'the password must not be empty' }
  $secure2 = Read-Host 'Re-enter to confirm' -AsSecureString
  $NewPass2 = ConvertFrom-SecureString -SecureString $secure2 -AsPlainText
  if ($NewPass -ne $NewPass2) { die 'the two entries did not match' }
}
if (-not $NewPass) { die 'the password must not be empty' }

# Hand the password to psql through the environment (\getenv reads it, so it never reaches argv/ps).
$env:FORGE_RESET_NEWPASS = $NewPass

# Generate the bcrypt hash inside the database and upsert it. The password is auto-escaped as
# :'newpw'. CREATE EXTENSION is idempotent; it fails when the database role may not create
# extensions (see the failure branch of run below for guidance).
$sql = @"
\set ON_ERROR_STOP on
\getenv newpw FORGE_RESET_NEWPASS
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO settings(key, value)
VALUES ('$PassKey', crypt(:'newpw', gen_salt('bf', $BcryptCost)))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
"@

function Confirm-Reset($prompt) {
  if ($AssumeYes) { return $true }
  $ans = Read-Host "$prompt [y/N]"
  return ($ans -eq 'y' -or $ans -eq 'Y')
}

# ---- run -------------------------------------------------------------------
if ($Mode -eq 'local') {
  # Connection precedence: command line > --dsn/$env:FORGE_PG_DSN > config.json
  if (-not $Dsn -and -not ($DbHost -or $DbUser -or $DbName)) {
    if ($env:FORGE_PG_DSN) { $Dsn = $env:FORGE_PG_DSN }
  }
  if (-not $Dsn -and -not ($DbHost -or $DbUser -or $DbName)) {
    $cfg = if ($Config) { $Config } else { 'config.json' }
    if (Test-Path -LiteralPath $cfg -PathType Leaf) {
      info "Reading database settings from $cfg"
      Apply-ConfigFields (Read-ConfigJson $cfg)
    }
  }

  if (-not (Get-Command psql -ErrorAction SilentlyContinue)) {
    die 'psql was not found on this computer (install postgresql-client or use -m docker)'
  }

  $psqlArgs = @()
  if ($Dsn) {
    $psqlArgs = @($Dsn)
    $target = $Dsn
  } else {
    if (-not $DbUser) { die 'the database user (-U) is missing and there is no valid config.json/DSN' }
    if (-not $DbName) { die 'the database name (-d) is missing and there is no valid config.json/DSN' }
    if (-not $DbHost) { $DbHost = '127.0.0.1' }
    if (-not $DbPort) { $DbPort = '5432' }
    if (-not $SslMode) { $SslMode = 'disable' }
    $psqlArgs = @('-h', $DbHost, '-p', $DbPort, '-U', $DbUser, '-d', $DbName)
    $env:PGSSLMODE = $SslMode
    if ($DbPass) { $env:PGPASSWORD = $DbPass }
    $target = "$DbUser@$DbHost" + ":$DbPort/$DbName"
  }

  info "Target database: $target"
  if (-not (Confirm-Reset 'Reset the FORGE password on this database?')) { die 'cancelled' }

  $sql | & psql @psqlArgs -v ON_ERROR_STOP=1 -q > $null
  if ($LASTEXITCODE -ne 0) {
    die 'write failed. If pgcrypto reports a missing privilege, use a role that may create extensions, or run CREATE EXTENSION pgcrypto yourself first.'
  }
} else {
  # ---- docker ----
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { die 'docker was not found' }
  if (-not $Container) { $Container = 'postgres' }

  # exec choice: prefer docker compose exec (service name), otherwise docker exec (container name).
  if (-not $ExecKind) {
    & docker compose version *> $null
    if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath 'docker-compose.yml' -PathType Leaf)) {
      $ExecKind = 'compose'
    } else {
      $ExecKind = 'docker'
    }
  }

  # psql credentials inside the container: command line first, then POSTGRES_* from .env, then the
  # compose defaults (forge). The .sh sources .env with `set -a`; only plain KEY=VALUE lines are read here.
  if (Test-Path -LiteralPath '.env' -PathType Leaf) {
    foreach ($line in (Get-Content -LiteralPath '.env')) {
      if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
        $name = $Matches[1]
        $value = $Matches[2]
        if ($value -match '^"(.*)"$' -or $value -match "^'(.*)'$") { $value = $Matches[1] }
        Set-Item -LiteralPath "Env:$name" -Value $value
      }
    }
  }
  $duser = if ($DbUser) { $DbUser } elseif ($env:POSTGRES_USER) { $env:POSTGRES_USER } else { 'forge' }
  $dname = if ($DbName) { $DbName } elseif ($env:POSTGRES_DB) { $env:POSTGRES_DB } else { 'forge' }
  if ($DbPass) { $env:PGPASSWORD = $DbPass }
  if (-not $env:PGPASSWORD -and $env:POSTGRES_PASSWORD) { $env:PGPASSWORD = $env:POSTGRES_PASSWORD }

  info "Target: psql -U $duser -d $dname inside container $Container (exec=$ExecKind)"
  if (-not (Confirm-Reset 'Reset the FORGE password on this database container?')) { die 'cancelled' }

  # -e names the variable without its value, so it is inherited from the current environment and the
  # passwords never appear in the docker command argv.
  $execArgs = @()
  if ($ExecKind -eq 'compose') {
    $execArgs = @('compose', 'exec', '-T', '-e', 'FORGE_RESET_NEWPASS', '-e', 'PGPASSWORD', $Container,
                  'psql', '-U', $duser, '-d', $dname, '-v', 'ON_ERROR_STOP=1', '-q')
  } else {
    $execArgs = @('exec', '-i', '-e', 'FORGE_RESET_NEWPASS', '-e', 'PGPASSWORD', $Container,
                  'psql', '-U', $duser, '-d', $dname, '-v', 'ON_ERROR_STOP=1', '-q')
  }

  $sql | & docker @execArgs > $null
  if ($LASTEXITCODE -ne 0) {
    die 'write failed. Check the container name (-c), the database account (POSTGRES_* in .env) and the role''s pgcrypto privileges.'
  }
}

Remove-Item -LiteralPath 'Env:FORGE_RESET_NEWPASS' -ErrorAction SilentlyContinue
Write-Output '[+] FORGE administrator password reset. Log in with user name FORGE and the new password (no service restart is needed).'
Write-Output '  Previously issued login sessions (tokens) are all invalidated within seconds. If you are recovering from a hijacked or leaked account, also review the custom tool, MCP, LLM and notification settings.'
