-- Free-model pool with fenced leases. One row per (provider instance, model):
-- cooldown state survives restarts and a fencing token makes a stale lease
-- holder's release a no-op.
CREATE TABLE IF NOT EXISTS provider_model_pool (
    instance_key         TEXT NOT NULL,
    model                TEXT NOT NULL,
    state                TEXT NOT NULL DEFAULT 'healthy',
    priority             INT NOT NULL DEFAULT 0,
    cooldown_until       TIMESTAMPTZ,
    last_error_class     TEXT NOT NULL DEFAULT '',
    consecutive_failures INT NOT NULL DEFAULT 0,
    last_used_at         TIMESTAMPTZ,
    lease_owner          TEXT NOT NULL DEFAULT '',
    lease_expires_at     TIMESTAMPTZ,
    fencing_token        BIGINT NOT NULL DEFAULT 0,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (instance_key, model)
);
CREATE INDEX IF NOT EXISTS idx_provider_model_pool_selection
    ON provider_model_pool(instance_key, priority, last_used_at);
