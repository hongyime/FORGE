-- Add idempotency key to task_event_outbox for exactly-once semantics.
-- The idempotency key is a client-provided identifier that allows
-- retries without duplicate events. Upsert semantics: if a row with
-- the same (task_id, idempotency_key) exists, update the payload
-- instead of inserting a new row.

ALTER TABLE task_event_outbox ADD COLUMN IF NOT EXISTS idempotency_key TEXT NOT NULL DEFAULT '';

-- Create a unique index for idempotency lookups. Null keys are treated
-- as distinct (multiple null-key events allowed per task).
CREATE UNIQUE INDEX IF NOT EXISTS idx_task_event_outbox_idempotency
    ON task_event_outbox(task_id, idempotency_key)
    WHERE idempotency_key != '';
