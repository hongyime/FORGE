# Schema migrations

Numbered `NNNN_name.sql` files applied in order by `db.Open` under the
schema-migration advisory lock. `schema_version(version, hash)` holds one
row per applied migration.

- `0001_initial.sql` is the pre-ledger whole schema (formerly
  `db/schema.sql`), moved verbatim. Databases created before the ledger
  carry a single legacy `schema_version` row (version 2, whole-file hash);
  on first startup with this code it is backfilled to the v1 row when the
  hash matches and no DDL is re-applied.
- The legacy `NNNN_*.up.sql` / `NNNN_*.down.sql` pairs in this directory
  predate the ledger (no runner ever applied them) and their DDL is folded
  into `0001_initial.sql`; the loader ignores them. Do not add migrations
  in that style.
- New migrations: add the next contiguous `NNNN_name.sql`. It must be
  idempotent (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`):
  a hash mismatch re-applies that migration and updates its ledger row.
- Forward-only: there are no down migrations. To downgrade, restore a
  `pg_dump` taken before upgrading.
