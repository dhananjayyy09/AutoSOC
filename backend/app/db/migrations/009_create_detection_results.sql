-- AutoSOC Day 36 Migration 009: Per-Event Detection Results (Week 6 Foundation)
-- Stores deterministic per-event detection findings (Sigma rules and future detectors)
-- matching app.detection.schemas.DetectionResult and docs/security/security-data-contract.md §5,
-- linked to normalized_events via ON DELETE RESTRICT foreign keys with strict per-(event, detector, version)
-- idempotency and multi-rule support per event.

CREATE TABLE IF NOT EXISTS detection_results (
    id                      SERIAL PRIMARY KEY,
    detection_id            VARCHAR(36) NOT NULL,
    normalized_event_row_id INTEGER NOT NULL,
    source_event_id         VARCHAR(36) NOT NULL,
    ingestion_id            VARCHAR(36) NOT NULL,
    source_event_ref        JSONB NOT NULL DEFAULT '{}'::jsonb,
    event_timestamp         VARCHAR(64),
    detector_type           VARCHAR(32) NOT NULL,
    detector_id             VARCHAR(128) NOT NULL,
    detector_version        VARCHAR(64) NOT NULL,
    severity                INTEGER NOT NULL,
    confidence              DOUBLE PRECISION NOT NULL,
    matched_indicators      JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence                JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_tactics           JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_techniques        JSONB NOT NULL DEFAULT '[]'::jsonb,
    explanation             TEXT,
    explanation_data        JSONB,
    rule_metadata           JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw_score               DOUBLE PRECISION,
    feature_snapshot        JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_detection_results_detection_id UNIQUE (detection_id),
    CONSTRAINT uq_detection_results_event_detector
        UNIQUE (source_event_id, detector_type, detector_id, detector_version),
    CONSTRAINT fk_detection_results_norm_row
        FOREIGN KEY (normalized_event_row_id) REFERENCES normalized_events(id) ON DELETE RESTRICT,
    CONSTRAINT fk_detection_results_source_event
        FOREIGN KEY (source_event_id) REFERENCES normalized_events(event_id) ON DELETE RESTRICT,
    CONSTRAINT ck_detection_results_severity_range
        CHECK (severity >= 1 AND severity <= 5),
    CONSTRAINT ck_detection_results_confidence_range
        CHECK (confidence >= 0.0 AND confidence <= 1.0),
    CONSTRAINT ck_detection_results_detector_type_valid
        CHECK (
            detector_type IN (
                'rule_sigma',
                'ml_classification',
                'ml_anomaly',
                'correlation',
                'threat_intel'
            )
        )
);

CREATE INDEX IF NOT EXISTS idx_detection_results_source_event_id
    ON detection_results (source_event_id);

CREATE INDEX IF NOT EXISTS idx_detection_results_norm_row_id
    ON detection_results (normalized_event_row_id);

CREATE INDEX IF NOT EXISTS idx_detection_results_detector_id
    ON detection_results (detector_id);

CREATE INDEX IF NOT EXISTS idx_detection_results_detector_type
    ON detection_results (detector_type);

CREATE INDEX IF NOT EXISTS idx_detection_results_severity
    ON detection_results (severity);

CREATE INDEX IF NOT EXISTS idx_detection_results_event_timestamp
    ON detection_results (event_timestamp, id);

CREATE INDEX IF NOT EXISTS idx_detection_results_created_at_id
    ON detection_results (created_at DESC, id DESC);
