#!/bin/sh
# In-network PostgreSQL test lane for the run-contract suites (O3).
#
# Runs go test inside a disposable container on the compose network against
# forge-postgres-1's disposable forge_test database (never the live forge
# database). Use this when the host bridge to the container network is
# unavailable (O-01): host-side scripts/test-with-pg.sh dial failures are an
# environment classification, not a product result.
#
# Usage: scripts/test-innetwork-pg.sh [go test args...]
#   extra args pass through to go test, e.g. -run TestRunContract -count=1 -v
set -eu

container=${FORGE_PG_CONTAINER:-forge-postgres-1}
network=${FORGE_PG_NETWORK:-forge_default}
image=${FORGE_TEST_IMAGE:-golang:1.27-bookworm}

if ! env_dump=$(docker inspect "$container" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null); then
	echo "test-innetwork-pg: cannot inspect container $container; run: docker compose up -d postgres" >&2
	exit 1
fi
user=$(printf '%s\n' "$env_dump" | sed -n 's/^POSTGRES_USER=//p' | head -n 1)
password=$(printf '%s\n' "$env_dump" | sed -n 's/^POSTGRES_PASSWORD=//p' | head -n 1)
: "${user:?POSTGRES_USER is missing in $container}"
: "${password:?POSTGRES_PASSWORD is missing in $container}"

docker exec "$container" sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '\''forge_test'\'' AND pid <> pg_backend_pid()" -c "DROP DATABASE IF EXISTS forge_test" -c "CREATE DATABASE forge_test"' >/dev/null

dsn="postgres://${user}:${password}@${container}:5432/forge_test?sslmode=disable"
exec docker run --rm --network "$network" -v "$PWD:/work" -w /work \
	-e FORGE_PG_DSN="$dsn" -e FORGE_TEST_PG_DSN="$dsn" -e HOME=/root \
	-e FORGE_SKIP_VPN_CHECK=1 \
	"$image" go test -p 1 -timeout 30m ./db/ ./server/ "$@"
