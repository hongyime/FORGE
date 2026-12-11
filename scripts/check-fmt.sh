#!/bin/sh
# Formatting gate over owned, tracked Go source only.
# Excludes references/ (read-only corpus) and server/webui/ (generated embed).
set -eu
cd "$(dirname "$0")/.."
bad=$(git ls-files '*.go' | grep -v '^references/' | grep -v '^server/webui/' | xargs gofmt -l)
if [ -n "$bad" ]; then
	echo "check-fmt: unformatted Go files:" >&2
	echo "$bad" >&2
	exit 1
fi
