#!/usr/bin/env bash
# Back up the three things that must move together: the Postgres data, the
# vault key that encrypts stored credentials, and the operator .env.
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=${1:-$repo_dir/backups/forge-$(date +%Y%m%d-%H%M%S)}
umask 077
mkdir -p "$out"

if [[ -n ${FORGE_PG_DSN:-} ]]; then
	pg_dump "$FORGE_PG_DSN" >"$out/forge.sql"
else
	"$repo_dir/scripts/forge-compose.sh" exec -T postgres \
		pg_dump -U "${POSTGRES_USER:-forge}" -d "${POSTGRES_DB:-forge}" >"$out/forge.sql"
fi

if [[ ! -f "$repo_dir/data/vault.key" ]]; then
	echo "backup: missing $repo_dir/data/vault.key (sealed credentials would be unrecoverable)" >&2
	exit 1
fi
cp "$repo_dir/data/vault.key" "$out/vault.key"
if [[ -f "$repo_dir/.env" ]]; then
	cp "$repo_dir/.env" "$out/env.backup"
fi

tar -C "$out" -czf "$out.tar.gz" .
rm -rf "$out"
echo "backup: $out.tar.gz (contains secrets, mode 0600; restore: docs/portability.md)"
