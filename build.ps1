# build.ps1 - PowerShell counterpart of ./build.sh. Keep behaviour in sync with the .sh.
#
# FORGE cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.ps1 --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   FORGE_TARGET_OS=linux             One target OS in single-target mode.
#   FORGE_TARGET_ARCH=amd64           One target arch in single-target mode.
#   FORGE_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   FORGE_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   FORGE_OUTPUT=/path/to/forge       Explicit binary path in single-target mode.
#   FORGE_OUTPUT_DIR=dist             Directory for default binary paths.
#   FORGE_PACKAGE=1                   Create a zip archive for each target.
#   FORGE_PACKAGE_DIR=dist            Directory for release archives.
#   FORGE_COMPRESS=off                UPX mode: off, auto, or required.
#   FORGE_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   FORGE_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   FORGE_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   FORGE_GOSUMDB=sum.golang.org      Go checksum database.

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
Set-Location -LiteralPath $Root

$esc = [char]27
function info($m) { Write-Host "$esc[36m[*]$esc[0m $m" }
function ok($m) { Write-Host "$esc[32m[+]$esc[0m $m" }
function warn($m) { [Console]::Error.WriteLine("$esc[33m[!]$esc[0m $m") }
function die($m) { [Console]::Error.WriteLine("$esc[31m[x]$esc[0m $m"); exit 1 }

function usage {
  Write-Output @'
Usage:
  ./build.ps1                         Compile for the current system and architecture.
  ./build.ps1 --target linux/amd64    Compile one specified target.
  ./build.ps1 --release               Compile and package every supported target.

Options:
  --release              Build the linux, macOS and Windows amd64/arm64 targets and create a zip archive.
  --target OS/ARCH       Set a single target. Example: windows/amd64
  --upx                  Force UPX compression of the binary (may affect compatibility on some Linux systems).
  --no-compress          Do not use UPX; shrink with the Go linker only, then zip the archive.
  --help                 Show this help.

The multi-target list can be overridden with FORGE_TARGETS. Example:
  FORGE_TARGETS=linux/amd64,windows/amd64 ./build.ps1 --release
'@
}

$ReleaseTargetsDefault = 'linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64'
$ForgeRelease = if ($env:FORGE_RELEASE) { $env:FORGE_RELEASE } else { '0' }
$ForgeCompress = if ($env:FORGE_COMPRESS) { $env:FORGE_COMPRESS } else { 'off' }
$ForgePackage = if ($env:FORGE_PACKAGE) { $env:FORGE_PACKAGE } else { '0' }

$argv = @($args)
$i = 0
while ($i -lt $argv.Count) {
  $a = "$($argv[$i])"
  switch -CaseSensitive ($a) {
    '--release' {
      $ForgeRelease = '1'
      $ForgePackage = '1'
      $i++
    }
    '--target' {
      if ($i + 1 -ge $argv.Count) { die '--target requires an OS/ARCH argument' }
      $targetArg = "$($argv[$i + 1])"
      if ($targetArg -notmatch '/') { die 'target must be OS/ARCH, for example: linux/amd64' }
      $parts = $targetArg -split '/', 2
      $env:FORGE_TARGET_OS = $parts[0]
      $env:FORGE_TARGET_ARCH = $parts[1]
      $env:FORGE_TARGETS = $targetArg
      $i += 2
    }
    '--no-compress' {
      $ForgeCompress = '0'
      $i++
    }
    '--upx' {
      $ForgeCompress = 'required'
      $i++
    }
    { $_ -cin @('--help', '-h', '-help', '-Help') } {
      usage
      exit 0
    }
    default { die "unknown argument: $a (see --help for usage)" }
  }
}

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
  die 'Go was not found (this project requires Go 1.26 or newer)'
}

$ForgeGosumdb = if ($env:FORGE_GOSUMDB) { $env:FORGE_GOSUMDB } else { 'sum.golang.org' }
if (-not $env:FORGE_BUILD_VERSION) {
  $version = 'dev'
  if (Get-Command git -ErrorAction SilentlyContinue) {
    & git rev-parse --is-inside-work-tree 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
      $described = & git describe --tags --always --dirty 2>$null
      if ($LASTEXITCODE -eq 0 -and $described) { $version = "$described".Trim() }
    }
  }
  $env:FORGE_BUILD_VERSION = $version
}
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
if ($env:FORGE_BUILD_VERSION -match '^v') {
  $env:FORGE_BUILD_VERSION = $env:FORGE_BUILD_VERSION.Substring(1)
}
$BuildVersion = $env:FORGE_BUILD_VERSION
$ForgeOutputDir = if ($env:FORGE_OUTPUT_DIR) { $env:FORGE_OUTPUT_DIR } else { 'dist' }
$ForgePackageDir = if ($env:FORGE_PACKAGE_DIR) { $env:FORGE_PACKAGE_DIR } else { $ForgeOutputDir }
$ForgeUpxArgs = if ($env:FORGE_UPX_ARGS) { $env:FORGE_UPX_ARGS } else { '--best --lzma' }

$env:GOSUMDB = $ForgeGosumdb

if ($ForgeRelease -eq '1') {
  $ForgeTargets = if ($env:FORGE_TARGETS) { $env:FORGE_TARGETS } else { $ReleaseTargetsDefault }
} else {
  if (-not $env:FORGE_TARGET_OS) { $env:FORGE_TARGET_OS = "$(& go env GOOS)".Trim() }
  if (-not $env:FORGE_TARGET_ARCH) { $env:FORGE_TARGET_ARCH = "$(& go env GOARCH)".Trim() }
  $ForgeTargets = if ($env:FORGE_TARGETS) { $env:FORGE_TARGETS } else { "$($env:FORGE_TARGET_OS)/$($env:FORGE_TARGET_ARCH)" }
}

# Mirror a directory: replays `rsync -a --delete src/ dst/` without needing rsync on Windows.
function Sync-Directory($source, $destination) {
  if (Test-Path -LiteralPath $destination) { Remove-Item -LiteralPath $destination -Recurse -Force }
  $parent = Split-Path -Parent $destination
  if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
  }
  Copy-Item -LiteralPath $source -Destination $destination -Recurse -Force
}

if ($env:FORGE_SKIP_FRONTEND -eq '1') {
  if (-not (Test-Path -LiteralPath 'server/webui/dist' -PathType Container)) {
    die 'FORGE_SKIP_FRONTEND=1 but server/webui/dist does not exist'
  }
} else {
  if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    die 'npm was not found (building the static frontend requires Node.js/npm)'
  }
  info 'Building the frontend static assets'
  if ($env:FORGE_SKIP_NPM_CI -ne '1') {
    Push-Location -LiteralPath 'web'
    try {
      & npm ci
      if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally { Pop-Location }
  }
  Push-Location -LiteralPath 'web'
  try {
    & npm run build:static
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } finally { Pop-Location }
  info 'Syncing frontend assets into server/webui/dist'
  Sync-Directory 'web/out' 'server/webui/dist'
}

function Compress-Binary($binary, $goos) {
  switch ($ForgeCompress) {
    { $_ -cin @('0', 'off', 'false', 'none') } {
      info "Skipping UPX: $binary"
      return
    }
    { $_ -cin @('auto', 'required', 'true', '1') } { }
    default { die 'FORGE_COMPRESS must be one of off, auto, required' }
  }

  if (-not (Get-Command upx -ErrorAction SilentlyContinue)) {
    if ($ForgeCompress -eq 'required') { die 'FORGE_COMPRESS=required but upx was not found' }
    warn "upx not found, keeping the linker-compressed result: $binary"
    return
  }

  $before = (Get-Item -LiteralPath $binary).Length
  $upxArgs = @($ForgeUpxArgs -split '\s+' | Where-Object { $_ })
  if ($goos -eq 'darwin') { $upxArgs += '--force-macos' }
  & upx @upxArgs -- $binary
  if ($LASTEXITCODE -ne 0) {
    if ($ForgeCompress -eq 'required') { die "UPX compression failed: $binary" }
    warn "UPX does not support this target format, keeping the uncompressed binary: $binary"
    return
  }
  $after = (Get-Item -LiteralPath $binary).Length
  ok "UPX compression complete: $binary ($before -> $after bytes)"
}

function Package-Binary($binary, $goos, $goarch) {
  $packageName = "forge-$BuildVersion-$goos-$goarch"
  $packageRoot = Join-Path $ForgePackageDir $packageName
  $archive = Join-Path $ForgePackageDir "$packageName.zip"

  if (Test-Path -LiteralPath $packageRoot) { Remove-Item -LiteralPath $packageRoot -Recurse -Force }
  if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
  New-Item -ItemType Directory -Path $packageRoot -Force | Out-Null
  Copy-Item -LiteralPath $binary -Destination $packageRoot -Force
  # The daemon start script is the real entry point. Ship one set matching the target system.
  if ($goos -eq 'windows') {
    Copy-Item -LiteralPath 'start.bat' -Destination $packageRoot -Force
  } else {
    Copy-Item -LiteralPath 'start.sh' -Destination $packageRoot -Force
    # chmod has no Windows equivalent; the executable bit must be set on the target system.
  }
  Copy-Item -LiteralPath 'skills' -Destination $packageRoot -Recurse -Force
  Copy-Item -LiteralPath 'config.example.json' -Destination $packageRoot -Force
  if (Test-Path -LiteralPath 'README.md' -PathType Leaf) {
    Copy-Item -LiteralPath 'README.md' -Destination $packageRoot -Force
  }
  Compress-Archive -LiteralPath $packageRoot -DestinationPath $archive -CompressionLevel Optimal
  Remove-Item -LiteralPath $packageRoot -Recurse -Force
  ok "Release archive: $archive"
}

function Build-Target($target) {
  if ($target -notmatch '/') { die "invalid target: $target (must be OS/ARCH)" }
  $parts = $target -split '/', 2
  $goos = $parts[0]
  $goarch = $parts[1]
  if ($goos -notin @('linux', 'darwin', 'windows')) {
    die "unsupported system: $goos (supported: linux, darwin, windows)"
  }

  $binaryName = 'forge'
  if ($goos -eq 'windows') { $binaryName = 'forge.exe' }
  if ($env:FORGE_OUTPUT -and $ForgeRelease -ne '1') {
    $output = $env:FORGE_OUTPUT
  } else {
    $output = Join-Path (Join-Path $ForgeOutputDir "forge-$goos-$goarch") $binaryName
  }
  $outputParent = Split-Path -Parent $output
  if ($outputParent -and -not (Test-Path -LiteralPath $outputParent)) {
    New-Item -ItemType Directory -Path $outputParent -Force | Out-Null
  }

  info "Compiling ${goos}/${goarch}, version $BuildVersion"
  $env:GOSUMDB = $ForgeGosumdb
  $env:CGO_ENABLED = '0'
  $env:GOOS = $goos
  $env:GOARCH = $goarch
  & go build `
    -tags embedui `
    -trimpath `
    -ldflags "-s -w -buildid= -X main.version=$BuildVersion" `
    -o $output `
    ./cmd/forge
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  Compress-Binary $output $goos
  if (Get-Command file -ErrorAction SilentlyContinue) { & file $output }
  if ($ForgePackage -eq '1') { Package-Binary $output $goos $goarch }
  ok "Build complete: $output"
}

function Write-Checksums {
  if ($ForgePackage -ne '1') { return }
  $checksumFile = Join-Path $ForgePackageDir 'SHA256SUMS'
  # Get-FileHash replaces sha256sum; the file format matches sha256sum output.
  $archives = @(Get-ChildItem -LiteralPath $ForgePackageDir -Filter '*.zip' -File -ErrorAction SilentlyContinue | Sort-Object Name)
  $lines = foreach ($archive in $archives) {
    $hash = (Get-FileHash -LiteralPath $archive.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($archive.Name)"
  }
  Set-Content -LiteralPath $checksumFile -Value $lines -Encoding utf8NoBOM
  ok "Checksum file: $checksumFile"
}

New-Item -ItemType Directory -Path $ForgeOutputDir -Force | Out-Null
if ($ForgePackage -eq '1') { New-Item -ItemType Directory -Path $ForgePackageDir -Force | Out-Null }

if ([string]::IsNullOrWhiteSpace($ForgeTargets)) { die 'FORGE_TARGETS must not be empty' }
foreach ($target in ($ForgeTargets -split ',')) {
  $trimmed = $target -replace '\s', ''
  if (-not $trimmed) { continue }
  Build-Target $trimmed
}

if ($ForgePackage -eq '1') {
  Write-Checksums
  info "Release packages created: $ForgePackageDir"
}
