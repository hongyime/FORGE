#!/bin/sh
# Run the DB-backed packages against the compose Postgres instance.
# The DSN is derived from the container environment and is never printed.
# Extra arguments (for example -run TestName -count=1) pass through to go test.
set -eu

container=${FORGE_PG_CONTAINER:-forge-postgres-1}

if ! env_dump=$(docker inspect "$container" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null); then
	echo "test-with-pg: cannot inspect container $container; run: docker compose up -d postgres" >&2
	exit 1
fi

user=$(printf '%s\n' "$env_dump" | sed -n 's/^POSTGRES_USER=//p' | head -n 1)
password=$(printf '%s\n' "$env_dump" | sed -n 's/^POSTGRES_PASSWORD=//p' | head -n 1)
dbname=forge_test
hostport=$(docker port "$container" 5432/tcp 2>/dev/null | head -n 1)
if [ -z "$hostport" ]; then
	container_ip=$(docker inspect "$container" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' 2>/dev/null)
	if [ -n "$container_ip" ]; then
		hostport="$container_ip:5432"
	fi
fi

: "${user:?POSTGRES_USER is missing in $container}"
: "${password:?POSTGRES_PASSWORD is missing in $container}"
: "${hostport:?port 5432 is not published by $container}"

# Recreate only the dedicated test database. Never reset POSTGRES_DB (the live
# application database); this helper is specifically for disposable test data.
docker exec "$container" sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '\''forge_test'\'' AND pid <> pg_backend_pid()" -c "DROP DATABASE IF EXISTS forge_test" -c "CREATE DATABASE forge_test"' >/dev/null

FORGE_PG_DSN="postgres://${user}:${password}@${hostport}/${dbname}?sslmode=disable"
export FORGE_PG_DSN
FORGE_TEST_PG_DSN="$FORGE_PG_DSN"
export FORGE_TEST_PG_DSN
export FORGE_SKIP_VPN_CHECK=1

exec go test -p 1 -timeout 30m ./db/ ./agent/ ./server/ ./evidence/ ./traffic/ ./cmd/forge-work/ "$@"
