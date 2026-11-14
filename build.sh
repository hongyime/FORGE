#!/usr/bin/env bash
# FORGE cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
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
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         Build for the current OS and architecture
  ./build.sh --target linux/amd64   Build for one specified target
  ./build.sh --release               Build and package all supported targets

Options:
  --release              Build Linux, macOS, and Windows amd64/arm64 targets and create zips
  --target OS/ARCH       Specify one target, for example windows/amd64
  --upx                  Require UPX compression (may affect compatibility on some Linux systems)
  --no-compress          Skip UPX and only reduce the binary with the Go linker
  --help                 Show this help

Override the target list with FORGE_TARGETS. Example:
  FORGE_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
FORGE_RELEASE="${FORGE_RELEASE:-0}"
FORGE_COMPRESS="${FORGE_COMPRESS:-off}"
FORGE_PACKAGE="${FORGE_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      FORGE_RELEASE=1
      FORGE_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          FORGE_TARGET_OS="${target_arg%%/*}"
          FORGE_TARGET_ARCH="${target_arg##*/}"
          FORGE_TARGETS="$target_arg"
          ;;
        *) die "Target must use OS/ARCH format, for example linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      FORGE_COMPRESS=0
      shift
      ;;
    --upx)
      FORGE_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "Unknown argument: $1 (see --help for usage)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go was not found (this project requires Go 1.26 or later)"

FORGE_GOSUMDB="${FORGE_GOSUMDB:-sum.golang.org}"
if [ -z "${FORGE_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    FORGE_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    FORGE_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
FORGE_BUILD_VERSION="${FORGE_BUILD_VERSION#v}"
FORGE_OUTPUT_DIR="${FORGE_OUTPUT_DIR:-dist}"
FORGE_PACKAGE_DIR="${FORGE_PACKAGE_DIR:-$FORGE_OUTPUT_DIR}"
FORGE_UPX_ARGS="${FORGE_UPX_ARGS:---best --lzma}"

if [ "${FORGE_RELEASE}" = "1" ]; then
  FORGE_TARGETS="${FORGE_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  FORGE_TARGET_OS="${FORGE_TARGET_OS:-$(GOSUMDB="$FORGE_GOSUMDB" go env GOOS)}"
  FORGE_TARGET_ARCH="${FORGE_TARGET_ARCH:-$(GOSUMDB="$FORGE_GOSUMDB" go env GOARCH)}"
  FORGE_TARGETS="${FORGE_TARGETS:-${FORGE_TARGET_OS}/${FORGE_TARGET_ARCH}}"
fi

if [ "${FORGE_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "FORGE_SKIP_FRONTEND=1 but server/webui/dist does not exist"
else
  command -v npm >/dev/null 2>&1 || die "npm was not found (Node.js/npm is required to build the static frontend)"
  command -v rsync >/dev/null 2>&1 || die "rsync was not found"
  info "Building static frontend assets"
  if [ "${FORGE_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "Syncing frontend assets to server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$FORGE_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "FORGE_COMPRESS must be off, auto, or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$FORGE_COMPRESS" = "required" ]; then
      die "FORGE_COMPRESS=required but upx was not found"
    fi
    warn "upx was not found; keeping the linker-compressed binary: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$FORGE_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$FORGE_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format; keeping the uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression complete: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="forge-${FORGE_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${FORGE_PACKAGE_DIR}/${package_name}"
  archive="${FORGE_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "zip is required for packaging"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # The daemon start script is the entry point; include only the script for the target OS.
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$FORGE_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "Invalid target: $target (expected OS/ARCH format)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "Unsupported operating system: $goos (supported: linux, darwin, windows)" ;;
  esac

  binary_name="forge"
  [ "$goos" = "windows" ] && binary_name="forge.exe"
  if [ -n "${FORGE_OUTPUT:-}" ] && [ "$FORGE_RELEASE" != "1" ]; then
    output="$FORGE_OUTPUT"
  else
    output="${FORGE_OUTPUT_DIR}/forge-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Building ${goos}/${goarch}, version ${FORGE_BUILD_VERSION}"
  GOSUMDB="$FORGE_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${FORGE_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/forge

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$FORGE_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Build complete: $output"
}

write_checksums() {
  [ "$FORGE_PACKAGE" = "1" ] || return 0
  checksum_file="$FORGE_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$FORGE_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$FORGE_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "sha256sum or shasum was not found; skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$FORGE_OUTPUT_DIR"
if [ "$FORGE_PACKAGE" = "1" ]; then mkdir -p "$FORGE_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$FORGE_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "FORGE_TARGETS cannot be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$FORGE_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages created: $FORGE_PACKAGE_DIR"
fi
