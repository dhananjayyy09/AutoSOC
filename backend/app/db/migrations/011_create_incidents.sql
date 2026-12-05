-- AutoSOC Day 44 Migration 011: Incidents, Incident-Alert Links & Incident Lifecycle History
-- Idempotent PostgreSQL DDL matching app.incidents.models (non-destructive forward migration;
-- see docs/security/weekly-plans/Week7_DJ_Daily_Plan.md for manual rollback procedure).

CREATE TABLE IF NOT EXISTS incidents (
    id                      SERIAL PRIMARY KEY,
    incident_id             VARCHAR(36) NOT NULL,
    grouping_key            VARCHAR(128) NOT NULL,
    grouping_window_seconds INTEGER NOT NULL DEFAULT 900,
    title                   VARCHAR(255) NOT NULL,
    description             TEXT,
    summary                 TEXT,
    rule_family             VARCHAR(128) NOT NULL,
    primary_host            VARCHAR(255) NOT NULL,
    affected_hosts          JSONB NOT NULL DEFAULT '[]'::jsonb,
    affected_users          JSONB NOT NULL DEFAULT '[]'::jsonb,
    severity                INTEGER NOT NULL,
    status                  VARCHAR(32) NOT NULL DEFAULT 'new',
    alert_count             INTEGER NOT NULL DEFAULT 1,
    alert_ids               JSONB NOT NULL DEFAULT '[]'::jsonb,
    event_ids               JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_tactics           JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_techniques        JSONB NOT NULL DEFAULT '[]'::jsonb,
    assigned_to             VARCHAR(128),
    notes                   TEXT,
    llm_triage_summary      TEXT DEFAULT NULL,
    llm_recommended_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    timeline                JSONB NOT NULL DEFAULT '[]'::jsonb,
    first_seen              TIMESTAMPTZ NOT NULL,
    last_seen               TIMESTAMPTZ NOT NULL,
    closed_at               TIMESTAMPTZ,
    status_updated_at       TIMESTAMPTZ,
    status_updated_by       VARCHAR(255),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_incidents_incident_id UNIQUE (incident_id),
    CONSTRAINT ck_incidents_grouping_window_range
        CHECK (grouping_window_seconds >= 1 AND grouping_window_seconds <= 86400),
    CONSTRAINT ck_incidents_severity_range CHECK (severity >= 1 AND severity <= 5),
    CONSTRAINT ck_incidents_alert_count_pos CHECK (alert_count >= 1),
    CONSTRAINT ck_incidents_status_valid
        CHECK (status IN ('new', 'investigating', 'contained', 'closed', 'false_positive'))
);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'fk_alerts_incident_id'
          AND conrelid = 'alerts'::regclass
    ) THEN
        ALTER TABLE alerts
            ADD CONSTRAINT fk_alerts_incident_id
            FOREIGN KEY (incident_id)
            REFERENCES incidents(incident_id)
            ON DELETE RESTRICT;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS incident_alerts (
    id          SERIAL PRIMARY KEY,
    link_id     VARCHAR(36) NOT NULL,
    incident_id VARCHAR(36) NOT NULL,
    alert_id    VARCHAR(36) NOT NULL,
    linked_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_incident_alerts_link_id UNIQUE (link_id),
    CONSTRAINT uq_incident_alerts_alert_id UNIQUE (alert_id),
    CONSTRAINT fk_ia_incident_id
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE RESTRICT,
    CONSTRAINT fk_ia_alert_id
        FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS incident_lifecycle_history (
    id              SERIAL PRIMARY KEY,
    history_id      VARCHAR(36) NOT NULL,
    incident_id     VARCHAR(36) NOT NULL,
    previous_status VARCHAR(32) NOT NULL,
    new_status      VARCHAR(32) NOT NULL,
    changed_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor           VARCHAR(255),
    reason          TEXT,

    CONSTRAINT uq_ilh_history_id UNIQUE (history_id),
    CONSTRAINT uq_ilh_incident_prev_status UNIQUE (incident_id, previous_status),
    CONSTRAINT fk_ilh_incident_id
        FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE RESTRICT,
    CONSTRAINT ck_ilh_prev_status_valid
        CHECK (previous_status IN ('new', 'investigating', 'contained', 'closed', 'false_positive')),
    CONSTRAINT ck_ilh_new_status_valid
        CHECK (new_status IN ('new', 'investigating', 'contained', 'closed', 'false_positive')),
    CONSTRAINT ck_ilh_status_changed CHECK (previous_status <> new_status),
    CONSTRAINT ck_ilh_valid_transition
        CHECK (
            (previous_status = 'new' AND new_status = 'investigating')
            OR (previous_status = 'investigating' AND new_status IN ('contained', 'false_positive'))
            OR (previous_status = 'contained' AND new_status = 'closed')
        )
);

CREATE INDEX IF NOT EXISTS idx_incidents_created_at_id
    ON incidents (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_status_severity_last
    ON incidents (status, severity DESC, last_seen DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_active_cluster
    ON incidents (LOWER(primary_host), rule_family, last_seen DESC)
    WHERE status IN ('new', 'investigating');

CREATE INDEX IF NOT EXISTS idx_incidents_grouping_key
    ON incidents (grouping_key);

CREATE INDEX IF NOT EXISTS idx_incidents_primary_host_lower
    ON incidents (LOWER(primary_host));

CREATE INDEX IF NOT EXISTS idx_incidents_rule_family
    ON incidents (rule_family);

CREATE INDEX IF NOT EXISTS idx_ia_incident_id
    ON incident_alerts (incident_id);

CREATE INDEX IF NOT EXISTS idx_ilh_incident_changed_id
    ON incident_lifecycle_history (incident_id, changed_at ASC, id ASC);
