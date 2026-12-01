#!/bin/bash
# Disposable DB runner: creates a unique database for each test run.
# The database is dropped after the run (unless --keep is passed).
# Usage: scripts/test-disposable-db.sh [--keep] [go test args...]

set -e

KEEP_DB=false
GO_ARGS=()

while [[ $# -gt 0 ]]; do
    case $1 in
        --keep)
            KEEP_DB=true
            shift
            ;;
        *)
            GO_ARGS+=("$1")
            shift
            ;;
    esac
done

# Generate unique DB name
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RANDOM_SUFFIX=$(head -c 4 /dev/urandom | xxd -p)
DB_NAME="forge_disposable_${TIMESTAMP}_${RANDOM_SUFFIX}"

echo "=== Disposable DB Runner ==="
echo "DB Name: $DB_NAME"
echo "Keep: $KEEP_DB"
echo ""

# Check for PostgreSQL connection
if ! docker ps --format '{{.Names}}' | grep -q forge-postgres; then
    echo "Error: forge-postgres container not running"
    echo "Start it with: docker run -d --name forge-postgres -e POSTGRES_PASSWORD=forge -p 5432:5432 postgres:16"
    exit 1
fi

# Create the database
echo "Creating database $DB_NAME..."
docker exec forge-postgres-1 psql -U forge -c "CREATE DATABASE $DB_NAME;" || {
    echo "Error: Failed to create database"
    exit 1
}

# Set the DSN for tests
export FORGE_PG_DSN="postgres://forge:forge@localhost:5432/$DB_NAME?sslmode=disable"

# Run tests
echo "Running tests..."
EXIT_CODE=0
if [[ ${#GO_ARGS[@]} -eq 0 ]]; then
    go test -count=1 ./... 2>&1 || EXIT_CODE=$?
else
    go test -count=1 "${GO_ARGS[@]}" 2>&1 || EXIT_CODE=$?
fi

# Drop the database unless --keep was passed
if [[ "$KEEP_DB" != "true" ]]; then
    echo ""
    echo "Dropping database $DB_NAME..."
    docker exec forge-postgres-1 psql -U forge -c "DROP DATABASE IF EXISTS $DB_NAME;" || true
else
    echo ""
    echo "Keeping database $DB_NAME (use --keep was passed)"
fi

echo ""
echo "=== Done (exit code: $EXIT_CODE) ==="
exit $EXIT_CODE
