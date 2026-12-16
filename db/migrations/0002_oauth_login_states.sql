CREATE TABLE IF NOT EXISTS oauth_login_states (
    state_hash    TEXT PRIMARY KEY,
    provider      TEXT NOT NULL,
    profile_id    BIGINT NOT NULL DEFAULT 0,
    session_nonce TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    redirect_uri  TEXT NOT NULL DEFAULT '',
    client_id     TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    consumed_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_oauth_login_states_expiry ON oauth_login_states(expires_at);
CREATE INDEX IF NOT EXISTS idx_oauth_login_states_session ON oauth_login_states(session_nonce, created_at DESC);
