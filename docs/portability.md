# Moving FORGE to another machine

Three things must move together or stored credentials are lost:

1. **PostgreSQL data** - the `forge-pgdata` volume, or a `pg_dump`.
2. **`data/vault.key`** - encrypts stored credentials (OAuth token bundles and sealed settings). It lives in the bind-mounted data directory, NOT in the database. Without it the database ciphertext is unrecoverable.
3. **`.env`** - `POSTGRES_PASSWORD` and other operator secrets.

## Backup

```sh
./scripts/backup-forge-state.sh [output-dir]
```

Writes `<output-dir>.tar.gz` (mode 0600) containing `forge.sql`, `vault.key` and `env.backup`. With `FORGE_PG_DSN` set it uses `pg_dump` directly; otherwise it dumps through the running `postgres` Compose service.

## Restore

1. Stop the stack (`scripts/forge-compose.sh stop`); never delete the old volume until the restore is verified.
2. Put `.env` and `data/vault.key` back at the same relative paths on the new machine.
3. Start PostgreSQL and load `forge.sql` (`psql`), or restore the `forge-pgdata` volume.
4. Start FORGE and check `GET /api/health`; then verify one existing OAuth profile in the LLM settings.
5. Only after verification, remove the old machine's data.

Losing `vault.key` does not break the app, but every OAuth profile must be re-enrolled and sealed settings re-entered.
