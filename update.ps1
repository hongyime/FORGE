# update.ps1 - PowerShell counterpart of ./update.sh. Keep behaviour in sync with the .sh.
#
# FORGE update script: (1) Docker update (rebuild the image and recreate), or
# (2) local compile update (rebuild the binary).
# It pairs with install.ps1: install does the first deployment, update upgrades to a new version.
# Database migrations do not need to be run manually: forge re-runs schema.sql idempotently on every
# start (including ADD COLUMN / CREATE INDEX IF NOT EXISTS), so "restart is the migration".
# Data (the pgdata volume, ./data, ./skills) is unaffected.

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

function Test-Docker {
  if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { return $false }
  & docker compose version *> $null
  return ($LASTEXITCODE -eq 0)
}

function Sync-Directory($source, $destination) {
  if (Test-Path -LiteralPath $destination) { Remove-Item -LiteralPath $destination -Recurse -Force }
  $parent = Split-Path -Parent $destination
  if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
  }
  Copy-Item -LiteralPath $source -Destination $destination -Recurse -Force
}

# --- optional: sync the repository to the latest code (compose, scripts and local sources) ---
function Sync-Repo {
  if (-not (Test-Path -LiteralPath '.git' -PathType Container) -or -not (Get-Command git -ErrorAction SilentlyContinue)) {
    warn 'Not a git work tree, skipping git pull'
    return
  }
  if ((ask 'Fetch the latest code (git pull --ff-only)? (y/n)' 'y') -ne 'y') { return }
  & git pull --ff-only
  if ($LASTEXITCODE -ne 0) {
    warn 'git pull could not fast-forward (local changes exist or the branch diverged). Resolve it manually and retry. Using the current code for this run'
  }
}

# --- (1) Docker update -------------------------------------------------------
function Update-Docker {
  if (-not (Test-Docker)) {
    die 'docker / docker compose was not found. Run ./install.ps1 first to install and deploy'
  }
  if (-not (Test-Path -LiteralPath '.env' -PathType Leaf)) {
    die '.env was not found. Complete the first deployment with ./install.ps1 first'
  }

  # Optional: upgrade to a specific image tag (leave empty to follow .env's FORGE_TAG, default latest).
  $tag = ask 'Target image tag (press Enter to use .env / latest)' ''
  if ($tag) {
    $lines = @(Get-Content -LiteralPath '.env')
    if ($lines -match '^FORGE_TAG=') {
      $out = foreach ($line in $lines) {
        if ($line -match '^FORGE_TAG=') { "FORGE_TAG=$tag" } else { $line }
      }
      Set-Content -LiteralPath '.env' -Value $out -Encoding utf8NoBOM
    } else {
      Add-Content -LiteralPath '.env' -Value ''
      Add-Content -LiteralPath '.env' -Value "FORGE_TAG=$tag"
    }
    ok "FORGE_TAG set to $tag"
  }

  # Touch only forge. postgres is pinned to 16-alpine and does not need to move with it (pulling it
  # would waste bandwidth, and a major version change carries compatibility risk). forge declares
  # depends_on postgres, so naming the service on up starts pg when it is down and leaves it alone otherwise.
  info 'Building the new image (forge only)...'
  & docker compose build forge
  if ($LASTEXITCODE -ne 0) {
    warn 'Failed to build the image (check that dist/<arch>/forge exists and that the network works)'
    die 'Image update failed. You can also update via "2) Local update (recompile with go)"'
  }
  info 'Recreating and starting (forge migrates its schema automatically on restart)...'
  & docker compose up -d forge
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  ok 'Update complete -> http://localhost:8787'
  info 'View logs: docker compose logs -f forge'
  info 'Clean up old images (optional): docker image prune -f'
}

# --- (2) local compile update -----------------------------------------------
function Update-Local {
  if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    die 'Go was not found (>=1.26): https://go.dev/dl/'
  }
  if (-not (Test-Path -LiteralPath 'config.json' -PathType Leaf)) {
    warn 'config.json was not found. For a first deployment use ./install.ps1'
  }
  ok "Go: $(& go version)"

  if (Get-Command npm -ErrorAction SilentlyContinue) {
    info 'Rebuilding the frontend static assets...'
    Push-Location -LiteralPath 'web'
    try {
      & npm ci
      if ($LASTEXITCODE -eq 0) { & npm run build:static }
      $code = $LASTEXITCODE
    } finally { Pop-Location }
    if ($code -ne 0) { exit $code }
    Sync-Directory 'web/out' 'server/webui/dist'
    info 'Recompiling a single binary with the frontend embedded...'
    $env:CGO_ENABLED = '0'
    & go build -tags embedui -trimpath -o forge ./cmd/forge
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } else {
    warn 'npm was not found. Compiling the backend only without an embedded frontend (run the frontend separately with npm run dev)'
    $env:CGO_ENABLED = '0'
    & go build -o forge ./cmd/forge
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
  ok 'Build complete -> ./forge'
  warn 'Restart the running forge process to apply the change (it migrates the schema automatically on restart)'
}

Write-Host '=============================='
Write-Host '  FORGE update'
Write-Host '  1) Docker update (rebuild the image and recreate)'
Write-Host '  2) Local update (recompile with go)'
Write-Host '=============================='
switch (ask 'Choice' 1) {
  '1' { Sync-Repo; Update-Docker }
  '2' { Sync-Repo; Update-Local }
  default { die 'Invalid choice' }
}
