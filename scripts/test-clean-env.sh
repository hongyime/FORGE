#!/bin/sh
# Run the Go suite without the operator's ambient DB environment.
# Extra arguments (for example -run TestName -count=1) pass through to go test.
set -eu

unset FORGE_PG_DSN FORGE_CONFIG POSTGRES_HOST POSTGRES_PORT \
	POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB

exec go test -p 1 ./... "$@"
