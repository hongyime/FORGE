-- Remove idempotency key from task_event_outbox.

DROP INDEX IF EXISTS idx_task_event_outbox_idempotency;
ALTER TABLE task_event_outbox DROP COLUMN IF EXISTS idempotency_key;
