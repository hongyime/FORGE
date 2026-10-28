# install.ps1 - PowerShell counterpart of ./install.sh. Keep behaviour in sync with the .sh.
#
# FORGE install script: (1) everything in Docker, or (2) build and run locally.

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
Set-Location -LiteralPath $Root

$esc = [char]27
function info($m) { Write-Host "$esc[36m[*]$esc[0m $m" }
function ok($m) { Write-Host "$esc[32m[+]$esc[0m $m" }
function warn($m) { Write-Host "$esc[33m[!]$esc[0m $m" }
function die($m) { Write-Host "$esc[31m[x]$esc[0m $m"; exit 1 }

function ask($prompt, $default = '') {
  $suffix = ''
  if ($default) { $suffix = " [$default]" }
  $answer = Read-Host "$prompt$suffix`: "
  if ([string]::IsNullOrEmpty($answer)) { return $default }
  return $answer
}

function rand {
  $bytes = New-Object byte[] 32
  [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
  $alnum = [Convert]::ToBase64String($bytes) -replace '[^A-Za-z0-9]', ''
  return $alnum.Substring(0, 24)
}

function Test-Docker {
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return $false }
  & docker compose version *> $null
  return ($LASTEXITCODE -eq 0)
}

function Set-EnvValue($path, $key, $value) {
  $lines = @(Get-Content -LiteralPath $path)
  $found = $false
  $out = foreach ($line in $lines) {
    if ($line -match "^\s*$([regex]::Escape($key))=") {
      $found = $true
      "$key=$value"
    } else {
      $line
    }
  }
  if (-not $found) { $out = @($out) + "$key=$value" }
  Set-Content -LiteralPath $path -Value $out -Encoding utf8NoBOM
}

function Sync-Directory($source, $destination) {
  if (Test-Path -LiteralPath $destination) { Remove-Item -LiteralPath $destination -Recurse -Force }
  $parent = Split-Path -Parent $destination
  if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
  }
  Copy-Item -LiteralPath $source -Destination $destination -Recurse -Force
}

# --- docker environment detection -------------------------------------------
function Ensure-Docker {
  if (Test-Docker) {
    ok 'docker and docker compose are available'
    return
  }
  warn 'docker / docker compose was not found'
  # Windows has no automatic-install path: the Linux get.docker.com installer does not apply.
  die 'Install Docker Desktop (which provides docker and docker compose), start it, then run this script again: https://www.docker.com/products/docker-desktop/'
}

# --- (1) everything in Docker ------------------------------------------------
function Install-Docker {
  Ensure-Docker
  if (-not (Test-Path -LiteralPath '.env' -PathType Leaf)) {
    if (Test-Path -LiteralPath '.env.example' -PathType Leaf) {
      Copy-Item -LiteralPath '.env.example' -Destination '.env' -Force
    }
    $pw = ask 'Postgres password (press Enter to generate a random one)' (rand)
    $key = ask 'ANTHROPIC_API_KEY (may be left empty and set later in the UI)' ''
    Set-EnvValue '.env' 'POSTGRES_PASSWORD' $pw
    Set-EnvValue '.env' 'ANTHROPIC_API_KEY' $key
    ok '.env file created (POSTGRES_PASSWORD set)'
  } else {
    info 'Using the existing .env file as-is'
  }
  info 'Building the images and starting up...'
  & docker compose up -d --build
  if ($LASTEXITCODE -ne 0) {
    warn 'Failed to build the images (check that the dist/<arch>/forge binary exists in Dockerfile and that the network works)'
    warn 'You can re-run this script and choose "2) Local run (go compile)", or follow the README "compile a single binary from source" path instead'
    die 'Docker Compose (everything in Docker) startup failed'
  }
  ok 'Startup complete -> http://localhost:8787'
  info 'On first visit, set the administrator password on the /setup screen (at least 8 characters; there is no setup token)'
  info 'For unattended initialization use FORGE_ADMIN_PASSWORD (at least 8 characters) in .env   (the default bind address is 127.0.0.1; change it with FORGE_BIND in .env)'
  info 'View logs: docker compose logs -f forge'
}

# --- (2) build and run locally ----------------------------------------------
function Install-Local {
  Write-Host 'Database setup:'
  Write-Host '  1) Connect to an existing PostgreSQL'
  Write-Host '  2) Start one PostgreSQL in Docker (requires docker)'
  $DB_HOST = ''; $DB_PORT = ''; $DB_USER = ''; $DB_PASS = ''; $DB_NAME = ''; $DB_SSL = ''
  switch (ask 'Choice' 1) {
    '2' {
      Ensure-Docker
      $pw = ask 'Postgres password (press Enter to generate a random one)' (rand)
      & docker run -d --name forge-pg -p 5432:5432 `
        -e POSTGRES_USER=forge -e "POSTGRES_PASSWORD=$pw" -e POSTGRES_DB=forge `
        -v forge-pg:/var/lib/postgresql/data postgres:16-alpine
      if ($LASTEXITCODE -ne 0) { die 'docker run failed (the forge-pg container may already exist)' }
      $DB_HOST = '127.0.0.1'; $DB_PORT = '5432'; $DB_USER = 'forge'; $DB_PASS = $pw; $DB_NAME = 'forge'; $DB_SSL = 'disable'
    }
    default {
      $DB_HOST = ask 'Database host' '127.0.0.1'
      $DB_PORT = ask 'Port' '5432'
      $DB_USER = ask 'User' 'forge'
      $DB_PASS = ask 'Password' ''
      $DB_NAME = ask 'Database name' 'forge'
      $DB_SSL = ask 'sslmode (disable/require)' 'disable'
    }
  }

  # config.json
  $json = @"
{
  "database": {
    "host": "$DB_HOST",
    "port": $DB_PORT,
    "user": "$DB_USER",
    "password": "$DB_PASS",
    "dbname": "$DB_NAME",
    "sslmode": "$DB_SSL"
  }
}
"@
  Set-Content -LiteralPath 'config.json' -Value $json -Encoding utf8NoBOM
  ok 'config.json created'

  # go environment
  if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    die 'Go was not found. Install Go (>=1.26) first: https://go.dev/dl/'
  }
  ok "Go: $(& go version)"

  # Embedding the frontend needs the static output built with node.
  if (Get-Command npm -ErrorAction SilentlyContinue) {
    info 'Building the frontend static assets...'
    Push-Location -LiteralPath 'web'
    try {
      & npm ci
      if ($LASTEXITCODE -eq 0) { & npm run build:static }
      $code = $LASTEXITCODE
    } finally { Pop-Location }
    if ($code -ne 0) { exit $code }
    Sync-Directory 'web/out' 'server/webui/dist'
    info 'Compiling a single binary with the frontend embedded...'
    $env:CGO_ENABLED = '0'
    & go build -tags embedui -trimpath -o forge ./cmd/forge
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } else {
    warn 'npm was not found: compiling the backend only without an embedded frontend (run the frontend separately with npm run dev)'
    $env:CGO_ENABLED = '0'
    & go build -o forge ./cmd/forge
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
  ok 'Build complete -> ./forge'

  info 'Starting... (Ctrl-C to stop). The default bind is 127.0.0.1:8787; on first visit set the administrator password on the /setup screen (at least 8 characters)'
  # `go build -o forge` writes the exact file name, so prefer it and fall back to a prebuilt forge.exe.
  if (Test-Path -LiteralPath 'forge' -PathType Leaf) {
    & .\forge
  } else {
    & .\forge.exe
  }
  exit $LASTEXITCODE
}

Write-Host '=============================='
Write-Host '  FORGE install'
Write-Host '  1) Install everything in Docker'
Write-Host '  2) Local run (go compile)'
Write-Host '=============================='
switch (ask 'Choice' 1) {
  '1' { Install-Docker }
  '2' { Install-Local }
  default { die 'Invalid choice' }
}
