-- AutoSOC Day 29 Migration 006: Detection Lifecycle Status Tracking & History
-- Extends `detections` with additive lifecycle metadata columns and creates the
-- append-only `detection_lifecycle_history` table linked via ON DELETE RESTRICT.
-- Idempotent PostgreSQL DDL matching app.detection.models.

ALTER TABLE detections
    ADD COLUMN IF NOT EXISTS status_updated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS status_updated_by VARCHAR(255);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'ck_detections_status_valid'
    ) THEN
        ALTER TABLE detections
            ADD CONSTRAINT ck_detections_status_valid
            CHECK (status IN ('open', 'acknowledged', 'closed', 'false_positive'));
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS detection_lifecycle_history (
    id              SERIAL PRIMARY KEY,
    history_id      VARCHAR(36) NOT NULL,
    detection_id    VARCHAR(36) NOT NULL,
    previous_status VARCHAR(32) NOT NULL,
    new_status      VARCHAR(32) NOT NULL,
    changed_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor           VARCHAR(255),
    reason          TEXT,

    CONSTRAINT uq_detection_lifecycle_history_id UNIQUE (history_id),
    CONSTRAINT fk_dlh_detection_id
        FOREIGN KEY (detection_id) REFERENCES detections(detection_id) ON DELETE RESTRICT,
    CONSTRAINT ck_dlh_prev_status_valid
        CHECK (previous_status IN ('open', 'acknowledged', 'closed', 'false_positive')),
    CONSTRAINT ck_dlh_new_status_valid
        CHECK (new_status IN ('open', 'acknowledged', 'closed', 'false_positive')),
    CONSTRAINT ck_dlh_status_changed
        CHECK (previous_status <> new_status)
);

CREATE INDEX IF NOT EXISTS idx_dlh_detection_changed_id
    ON detection_lifecycle_history (detection_id, changed_at ASC, id ASC);
