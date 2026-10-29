#!/bin/sh
# bootstrap.sh - thin wrapper around `forge bootstrap`.
#
# Resolves the forge binary in the following order:
#   1. $FORGE_BIN                (authoritative when set; must exist)
#   2. ./dist/$(go env GOARCH)/forge  (arch falls back to amd64)
#   3. ./forge
#   4. ./forge.exe
#   5. `forge` on PATH
#   6. `go run ./cmd/forge bootstrap` when no binary exists but Go is installed
#      (a fresh checkout needs no prebuilt artifact)
#
# Usage:
#   ./bootstrap.sh --dry-run
#   ./bootstrap.sh --dry-run --verbose
#   ./bootstrap.sh <forge-bootstrap flags...>
#
# Override the binary:
#   FORGE_BIN=/path/to/forge ./bootstrap.sh --dry-run
#
# Every argument is passed through verbatim to `forge bootstrap`; this
# wrapper does not parse or filter flags.

if [ -n "$FORGE_BIN" ]; then
	BIN=$FORGE_BIN
	if [ ! -f "$BIN" ]; then
		echo "bootstrap.sh: forge binary not found; build it first (./dist/<arch>/forge) or set FORGE_BIN" >&2
		exit 2
	fi
else
	BIN=
	ARCH=$(go env GOARCH 2>/dev/null) || ARCH=
	[ -n "$ARCH" ] || ARCH=amd64
	case "$(uname -s 2>/dev/null)" in
		MINGW*|MSYS*|CYGWIN*) CANDIDATES="./dist/$ARCH/forge.exe ./forge.exe ./dist/$ARCH/forge ./forge" ;;
		*) CANDIDATES="./dist/$ARCH/forge ./forge ./forge.exe" ;;
	esac
	for cand in $CANDIDATES; do
		if [ -f "$cand" ]; then
			BIN=$cand
			break
		fi
	done
	if [ -z "$BIN" ]; then
		BIN=$(command -v forge 2>/dev/null) || BIN=
	fi
	if [ -z "$BIN" ]; then
		if command -v go >/dev/null 2>&1; then
			ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 2
			cd "$ROOT" || exit 2
			exec go run ./cmd/forge bootstrap "$@"
		fi
		echo "bootstrap.sh: forge binary not found; build it first (./dist/<arch>/forge), install Go, or set FORGE_BIN" >&2
		exit 2
	fi
fi

exec "$BIN" bootstrap "$@"
