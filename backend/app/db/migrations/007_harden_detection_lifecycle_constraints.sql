-- AutoSOC Day 30 Migration 007: Lifecycle Concurrency & History Transition Constraints
-- Enforces single-transition-per-source-state uniqueness and canonical forward-only
-- transition edges directly at the PostgreSQL layer to prevent duplicate or
-- contradictory history entries under concurrent updates.
-- Idempotent PostgreSQL DDL matching app.detection.models.DetectionLifecycleHistoryRecord.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'uq_dlh_detection_prev_status'
    ) THEN
        ALTER TABLE detection_lifecycle_history
            ADD CONSTRAINT uq_dlh_detection_prev_status
            UNIQUE (detection_id, previous_status);
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ck_dlh_valid_transition'
    ) THEN
        ALTER TABLE detection_lifecycle_history
            ADD CONSTRAINT ck_dlh_valid_transition
            CHECK (
                (previous_status = 'open' AND new_status IN ('acknowledged', 'closed', 'false_positive'))
                OR (previous_status = 'acknowledged' AND new_status IN ('closed', 'false_positive'))
            );
    END IF;
END $$;
