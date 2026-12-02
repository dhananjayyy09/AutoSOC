-- AutoSOC Day 28 Migration 005: Deterministic Security Detections
-- Stores persisted deterministic rule matches with deduplication keys,
-- bounded timestamps, and normalized-event evidence references.
-- Idempotent PostgreSQL DDL matching app.detection.models.DetectionRecord.

CREATE TABLE IF NOT EXISTS detections (
    id                        SERIAL PRIMARY KEY,
    detection_id              VARCHAR(36) NOT NULL,
    dedup_key                 VARCHAR(128) NOT NULL,
    rule_id                   VARCHAR(64) NOT NULL,
    rule_name                 VARCHAR(255) NOT NULL,
    severity                  INTEGER NOT NULL,
    status                    VARCHAR(32) NOT NULL DEFAULT 'open',
    detection_timestamp       VARCHAR(64) NOT NULL,
    first_observed_timestamp  VARCHAR(64) NOT NULL,
    last_observed_timestamp   VARCHAR(64) NOT NULL,
    matched_event_count       INTEGER NOT NULL,
    source_ip                 VARCHAR(45),
    destination_ip            VARCHAR(45),
    destination_port          INTEGER,
    host                      TEXT,
    user_name                 TEXT,
    domain                    TEXT,
    matched_condition_summary TEXT NOT NULL,
    evidence_event_ids        JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_refs             JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_detections_detection_id UNIQUE (detection_id),
    CONSTRAINT uq_detections_dedup_key UNIQUE (dedup_key),
    CONSTRAINT ck_detections_severity_range CHECK (severity >= 1 AND severity <= 5),
    CONSTRAINT ck_detections_matched_count_pos CHECK (matched_event_count >= 1)
);

CREATE INDEX IF NOT EXISTS idx_detections_created_at_id
    ON detections (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_detections_detection_timestamp_id
    ON detections (detection_timestamp DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_detections_rule_id
    ON detections (rule_id);

CREATE INDEX IF NOT EXISTS idx_detections_severity
    ON detections (severity);

CREATE INDEX IF NOT EXISTS idx_detections_status
    ON detections (status);
