#!/bin/sh
# Run the Go suite without the operator's ambient DB environment.
# Extra arguments (for example -run TestName -count=1) pass through to go test.
set -eu

unset FORGE_PG_DSN FORGE_TEST_PG_DSN FORGE_CONFIG POSTGRES_HOST POSTGRES_PORT \
	POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB

packages=$(git ls-files -co --exclude-standard -- '*.go' ':!:references/**' ':!:**/vendor/**' | sed 's|/[^/]*$||' | sort -u | sed 's|^|./|')
# Tracked and non-ignored Go files avoid traversing runtime data, generated
# binaries, references, and vendored trees left by older container runs.
exec go test -p 1 -timeout 30m $packages "$@"
