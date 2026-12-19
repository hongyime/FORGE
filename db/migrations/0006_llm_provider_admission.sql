-- Per-profile LLM request admission and role-scoped HTTP credential overlays.
-- api_key uses the same server vault codec as llm_profiles.api_key.
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS max_concurrent INTEGER NOT NULL DEFAULT 0
    CHECK (max_concurrent >= 0);

CREATE TABLE IF NOT EXISTS llm_role_overrides (
    profile_id   BIGINT NOT NULL REFERENCES llm_profiles(id) ON DELETE CASCADE,
    role         TEXT NOT NULL,
    base_url     TEXT,
    api_key      TEXT,
    api_key_hint TEXT,
    PRIMARY KEY (profile_id, role),
    CHECK (length(trim(role)) > 0)
);
