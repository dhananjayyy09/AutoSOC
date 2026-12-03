-- AutoSOC Day 33 Migration 008: Normalized Events Index & Constraint Hardening
-- 1. Adds case-insensitive functional index `idx_normalized_events_host_lower`.
-- 2. Adds JSONB GIN index `idx_normalized_events_metadata_gin` on `metadata`.
-- 3. Safely ensures canonical `ix_normalized_events_status` exists before removing
--    the redundant ORM-generated `ix_normalized_events_normalization_status`.
-- 4. Enforces nullable-safe domain CHECK constraints for severity (1-5) and
--    TCP/UDP ports (0-65535) matching app.events.models.NormalizedEvent.

CREATE INDEX IF NOT EXISTS ix_normalized_events_status
    ON normalized_events (normalization_status);

DROP INDEX IF EXISTS ix_normalized_events_normalization_status;

CREATE INDEX IF NOT EXISTS idx_normalized_events_host_lower
    ON normalized_events (LOWER(host));

CREATE INDEX IF NOT EXISTS idx_normalized_events_metadata_gin
    ON normalized_events USING GIN (metadata);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ck_normalized_events_severity_range'
          AND conrelid = 'normalized_events'::regclass
    ) THEN
        ALTER TABLE normalized_events
            ADD CONSTRAINT ck_normalized_events_severity_range
            CHECK (severity IS NULL OR (severity >= 1 AND severity <= 5));
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ck_normalized_events_source_port_range'
          AND conrelid = 'normalized_events'::regclass
    ) THEN
        ALTER TABLE normalized_events
            ADD CONSTRAINT ck_normalized_events_source_port_range
            CHECK (source_port IS NULL OR (source_port >= 0 AND source_port <= 65535));
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ck_normalized_events_destination_port_range'
          AND conrelid = 'normalized_events'::regclass
    ) THEN
        ALTER TABLE normalized_events
            ADD CONSTRAINT ck_normalized_events_destination_port_range
            CHECK (destination_port IS NULL OR (destination_port >= 0 AND destination_port <= 65535));
    END IF;
END $$;
