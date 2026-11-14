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
dbname=$(printf '%s\n' "$env_dump" | sed -n 's/^POSTGRES_DB=//p' | head -n 1)
hostport=$(docker port "$container" 5432/tcp 2>/dev/null | head -n 1)
if [ -z "$hostport" ]; then
	container_ip=$(docker inspect "$container" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' 2>/dev/null)
	if [ -n "$container_ip" ]; then
		hostport="$container_ip:5432"
	fi
fi

: "${user:?POSTGRES_USER is missing in $container}"
: "${password:?POSTGRES_PASSWORD is missing in $container}"
: "${dbname:?POSTGRES_DB is missing in $container}"
: "${hostport:?port 5432 is not published by $container}"

FORGE_PG_DSN="postgres://${user}:${password}@${hostport}/${dbname}?sslmode=disable"
export FORGE_PG_DSN
export FORGE_SKIP_VPN_CHECK=1

exec go test -p 1 ./db/ ./server/ ./evidence/ ./traffic/ "$@"
