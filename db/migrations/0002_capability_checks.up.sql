CREATE TABLE capability_checks (
    id             BIGSERIAL PRIMARY KEY,
    technique      TEXT NOT NULL,
    check_id       TEXT NOT NULL,
    read_only      BOOLEAN NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('implemented','tested','unsupported')),
    duration_ms    BIGINT NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    failure_reason TEXT NOT NULL DEFAULT '',
    evidence_ref   TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_capability_checks_technique_check
    ON capability_checks(technique, check_id, id DESC);
