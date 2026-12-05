-- AutoSOC Day 44 Migration 010: Alerts, Detection Links, and Alert Lifecycle History
-- Idempotent PostgreSQL DDL matching app.alerts.models (non-destructive forward migration;
-- see docs/security/weekly-plans/Week7_DJ_Daily_Plan.md for manual rollback procedure).

CREATE TABLE IF NOT EXISTS alerts (
    id                         SERIAL PRIMARY KEY,
    alert_id                   VARCHAR(36) NOT NULL,
    dedup_hash                 VARCHAR(64) NOT NULL,
    dedup_bucket               BIGINT NOT NULL,
    dedup_window_seconds       INTEGER NOT NULL DEFAULT 300,
    detection_count            INTEGER NOT NULL DEFAULT 1,
    detector_type              VARCHAR(32) NOT NULL,
    detector_id                VARCHAR(128) NOT NULL,
    detector_version           VARCHAR(64) NOT NULL DEFAULT '1.0.0',
    rule_family                VARCHAR(128),
    rule_id                    VARCHAR(64),
    model_id                   VARCHAR(128),
    rule_name                  VARCHAR(255) NOT NULL,
    title                      VARCHAR(255),
    description                TEXT,
    severity                   INTEGER NOT NULL,
    confidence                 DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    status                     VARCHAR(32) NOT NULL DEFAULT 'open',
    host                       VARCHAR(255) NOT NULL,
    user_name                  TEXT,
    source_ip                  VARCHAR(45),
    destination_ip             VARCHAR(45),
    destination_port           INTEGER,
    source_type                VARCHAR(32),
    latest_detection_result_id VARCHAR(36),
    incident_id                VARCHAR(36),
    assigned_to                VARCHAR(128),
    notes                      TEXT,
    event_ids                  JSONB NOT NULL DEFAULT '[]'::jsonb,
    detection_result_ids       JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence                   JSONB NOT NULL DEFAULT '[]'::jsonb,
    matched_indicators         JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_tactics              JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_techniques           JSONB NOT NULL DEFAULT '[]'::jsonb,
    explanation                TEXT,
    alert_metadata             JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen                 TIMESTAMPTZ NOT NULL,
    last_seen                  TIMESTAMPTZ NOT NULL,
    status_updated_at          TIMESTAMPTZ,
    status_updated_by          VARCHAR(255),
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_alerts_alert_id UNIQUE (alert_id),
    CONSTRAINT uq_alerts_dedup_hash UNIQUE (dedup_hash),
    CONSTRAINT fk_alerts_latest_detection_result
        FOREIGN KEY (latest_detection_result_id)
        REFERENCES detection_results(detection_id)
        ON DELETE RESTRICT,
    CONSTRAINT ck_alerts_dedup_bucket_nonneg CHECK (dedup_bucket >= 0),
    CONSTRAINT ck_alerts_dedup_window_range
        CHECK (dedup_window_seconds >= 1 AND dedup_window_seconds <= 86400),
    CONSTRAINT ck_alerts_detection_count_pos CHECK (detection_count >= 1),
    CONSTRAINT ck_alerts_severity_range CHECK (severity >= 1 AND severity <= 5),
    CONSTRAINT ck_alerts_confidence_range CHECK (confidence >= 0.0 AND confidence <= 1.0),
    CONSTRAINT ck_alerts_dest_port_range
        CHECK (destination_port IS NULL OR (destination_port >= 0 AND destination_port <= 65535)),
    CONSTRAINT ck_alerts_status_valid
        CHECK (status IN ('open', 'acknowledged', 'closed', 'false_positive')),
    CONSTRAINT ck_alerts_detector_type_valid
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

CREATE TABLE IF NOT EXISTS alert_detection_links (
    id                  SERIAL PRIMARY KEY,
    link_id             VARCHAR(36) NOT NULL,
    alert_id            VARCHAR(36) NOT NULL,
    detection_result_id VARCHAR(36) NOT NULL,
    source_event_id     VARCHAR(36) NOT NULL,
    linked_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_adl_link_id UNIQUE (link_id),
    CONSTRAINT uq_adl_detection_result_id UNIQUE (detection_result_id),
    CONSTRAINT fk_adl_alert_id
        FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE RESTRICT,
    CONSTRAINT fk_adl_detection_result_id
        FOREIGN KEY (detection_result_id) REFERENCES detection_results(detection_id) ON DELETE RESTRICT,
    CONSTRAINT fk_adl_source_event_id
        FOREIGN KEY (source_event_id) REFERENCES normalized_events(event_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS alert_lifecycle_history (
    id              SERIAL PRIMARY KEY,
    history_id      VARCHAR(36) NOT NULL,
    alert_id        VARCHAR(36) NOT NULL,
    previous_status VARCHAR(32) NOT NULL,
    new_status      VARCHAR(32) NOT NULL,
    changed_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor           VARCHAR(255),
    reason          TEXT,

    CONSTRAINT uq_alh_history_id UNIQUE (history_id),
    CONSTRAINT uq_alh_alert_prev_status UNIQUE (alert_id, previous_status),
    CONSTRAINT fk_alh_alert_id
        FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE RESTRICT,
    CONSTRAINT ck_alh_prev_status_valid
        CHECK (previous_status IN ('open', 'acknowledged', 'closed', 'false_positive')),
    CONSTRAINT ck_alh_new_status_valid
        CHECK (new_status IN ('open', 'acknowledged', 'closed', 'false_positive')),
    CONSTRAINT ck_alh_status_changed CHECK (previous_status <> new_status),
    CONSTRAINT ck_alh_valid_transition
        CHECK (
            (previous_status = 'open' AND new_status IN ('acknowledged', 'closed', 'false_positive'))
            OR (previous_status = 'acknowledged' AND new_status IN ('closed', 'false_positive'))
        )
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at_id
    ON alerts (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_updated_at_alert_id
    ON alerts (updated_at ASC, alert_id ASC);

CREATE INDEX IF NOT EXISTS idx_alerts_status_severity_created
    ON alerts (status, severity DESC, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_host_lower
    ON alerts (LOWER(host));

CREATE INDEX IF NOT EXISTS idx_alerts_detector_id
    ON alerts (detector_id);

CREATE INDEX IF NOT EXISTS idx_alerts_rule_family
    ON alerts (rule_family);

CREATE INDEX IF NOT EXISTS idx_alerts_incident_id
    ON alerts (incident_id);

CREATE INDEX IF NOT EXISTS idx_alerts_first_seen
    ON alerts (first_seen DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_last_seen
    ON alerts (last_seen DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_assigned_to
    ON alerts (assigned_to);

CREATE INDEX IF NOT EXISTS idx_adl_alert_id
    ON alert_detection_links (alert_id);

CREATE INDEX IF NOT EXISTS idx_adl_source_event_id
    ON alert_detection_links (source_event_id);

CREATE INDEX IF NOT EXISTS idx_alh_alert_changed_id
    ON alert_lifecycle_history (alert_id, changed_at ASC, id ASC);
