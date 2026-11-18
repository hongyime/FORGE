CREATE TABLE campaign_work_items (
    id            BIGSERIAL PRIMARY KEY,
    target        TEXT NOT NULL,
    kind          TEXT NOT NULL DEFAULT 'campaign',
    class         TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','leased','done','failed')),
    organization  TEXT NOT NULL DEFAULT '',
    lease_owner   TEXT NOT NULL DEFAULT '',
    leased_until  TIMESTAMPTZ,
    attempts      INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    priority_tier SMALLINT NOT NULL DEFAULT 3 CHECK (priority_tier BETWEEN 0 AND 3),
    priority      INTEGER NOT NULL DEFAULT 0,
    payload       JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_campaign_work_target_kind UNIQUE (target, kind)
);
CREATE INDEX idx_campaign_work_status_lease ON campaign_work_items(status, leased_until);
CREATE INDEX idx_campaign_work_target ON campaign_work_items(target);
CREATE TRIGGER trg_campaign_work_items_upd BEFORE UPDATE ON campaign_work_items
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
