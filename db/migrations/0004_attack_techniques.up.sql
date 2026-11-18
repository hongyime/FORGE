CREATE TABLE IF NOT EXISTS attack_techniques (
    id             BIGSERIAL PRIMARY KEY,
    technique_id   TEXT NOT NULL UNIQUE,
    name           TEXT NOT NULL,
    tactic         TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'unsupported' CHECK (status IN ('implemented','tested','unsupported')),
    description    TEXT NOT NULL DEFAULT '',
    url            TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_attack_techniques_tactic ON attack_techniques(tactic);
CREATE INDEX IF NOT EXISTS idx_attack_techniques_status ON attack_techniques(status);
