#!/bin/sh
# Gate the final wave on live-QA prerequisites: VPN, targets, binaries, Postgres.
# Pass --allow-no-vpn / --allow-empty-targets only for dry runs.
set -eu
cd "$(dirname "$0")/.."
exec go run ./cmd/forge-work preflight "$@"
