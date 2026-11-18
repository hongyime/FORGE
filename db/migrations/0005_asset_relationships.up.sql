CREATE TABLE IF NOT EXISTS asset_relationships (
    id             BIGSERIAL PRIMARY KEY,
    from_asset_id  BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    to_asset_id    BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    from_asset     BIGINT GENERATED ALWAYS AS (from_asset_id) STORED,
    to_asset       BIGINT GENERATED ALWAYS AS (to_asset_id) STORED,
    edge_type      TEXT NOT NULL CHECK (edge_type IN (
                       'subdomain_of','hosts','hosted_on','routes_to',
                       'accesses','pivots_to','depends_on','same_segment',
                       'owned_by_company','company_asset','exposes','connects_to'
                   )),
    evidence_ref   TEXT NOT NULL DEFAULT '',
    weight         DOUBLE PRECISION NOT NULL DEFAULT 1.0 CHECK (weight >= 0),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_asset_relationships UNIQUE (from_asset_id, to_asset_id, edge_type)
);
CREATE INDEX IF NOT EXISTS idx_asset_relationships_from ON asset_relationships(from_asset_id);
CREATE INDEX IF NOT EXISTS idx_asset_relationships_to ON asset_relationships(to_asset_id);
CREATE INDEX IF NOT EXISTS idx_asset_relationships_edge_type ON asset_relationships(edge_type);
