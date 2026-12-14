-- AutoSOC Post-Day 77 Approved Migration 014: SCH-71-01 Native SQL tenant_id Columns
-- Project Owner Approved: Adds nullable VARCHAR(64) tenant_id columns, strict syntax CHECK
-- constraints matching tenant.py::_TENANT_ID_RE, composite tenant-scoped B-tree/partial indexes,
-- tenant-scoped deduplication unique indexes, and unanimous fail-closed bottom-up backfill
-- across all 12 pipeline tables (001-012 remain immutable; Slot 013 remains reserved for Decision #6).

-- ---------------------------------------------------------------------------
-- 1. Additive nullable tenant_id columns (idempotent across all 12 tables)
-- ---------------------------------------------------------------------------
ALTER TABLE raw_event_envelopes
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE normalized_events
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE event_enrichments
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE detections
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE detection_lifecycle_history
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE detection_results
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE alert_detection_links
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE alert_lifecycle_history
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE incident_alerts
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

ALTER TABLE incident_lifecycle_history
    ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(64) NULL;

-- ---------------------------------------------------------------------------
-- 2. Strict server-aligned tenant syntax CHECK constraints (12 tables)
-- ---------------------------------------------------------------------------
DO $$
DECLARE
    tbl_name TEXT;
    con_name TEXT;
BEGIN
    FOR tbl_name, con_name IN
        VALUES
            ('raw_event_envelopes', 'ck_raw_event_envelopes_tenant_id_format'),
            ('normalized_events', 'ck_normalized_events_tenant_id_format'),
            ('event_enrichments', 'ck_event_enrichments_tenant_id_format'),
            ('detections', 'ck_detections_tenant_id_format'),
            ('detection_lifecycle_history', 'ck_dlh_tenant_id_format'),
            ('detection_results', 'ck_detection_results_tenant_id_format'),
            ('alerts', 'ck_alerts_tenant_id_format'),
            ('alert_detection_links', 'ck_adl_tenant_id_format'),
            ('alert_lifecycle_history', 'ck_alh_tenant_id_format'),
            ('incidents', 'ck_incidents_tenant_id_format'),
            ('incident_alerts', 'ck_incident_alerts_tenant_id_format'),
            ('incident_lifecycle_history', 'ck_ilh_tenant_id_format')
    LOOP
        IF NOT EXISTS (
            SELECT 1
            FROM pg_constraint
            WHERE conname = con_name
              AND conrelid = tbl_name::regclass
        ) THEN
            EXECUTE format(
                'ALTER TABLE %I ADD CONSTRAINT %I CHECK ('
                'tenant_id IS NULL OR ('
                'tenant_id ~ ''^[a-z0-9][a-z0-9._:-]{1,63}$'' '
                'AND tenant_id NOT LIKE ''%%..%%'''
                '))',
                tbl_name,
                con_name
            );
        END IF;
    END LOOP;
END $$;

-- ---------------------------------------------------------------------------
-- 3. Bottom-up unanimous fail-closed backfill from authoritative server metadata
--    Never fabricates synthetic tenants; mixed or invalid chains stay NULL.
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    -- 3a. normalized_events <- metadata->>'tenant_id'
    UPDATE normalized_events
    SET tenant_id = metadata->>'tenant_id'
    WHERE tenant_id IS NULL
      AND metadata ? 'tenant_id'
      AND (metadata->>'tenant_id') ~ '^[a-z0-9][a-z0-9._:-]{1,63}$'
      AND (metadata->>'tenant_id') NOT LIKE '%..%';

    -- 3b. raw_event_envelopes <- unanimous non-null normalized_events.tenant_id
    UPDATE raw_event_envelopes AS r
    SET tenant_id = sub.resolved_tenant
    FROM (
        SELECT
            ne.raw_envelope_id,
            MIN(ne.tenant_id) AS resolved_tenant
        FROM normalized_events AS ne
        GROUP BY ne.raw_envelope_id
        HAVING COUNT(*) > 0
           AND COUNT(DISTINCT ne.tenant_id) = 1
           AND COUNT(*) FILTER (WHERE ne.tenant_id IS NULL) = 0
    ) AS sub
    WHERE r.id = sub.raw_envelope_id
      AND r.tenant_id IS NULL;

    -- 3c. event_enrichments <- non-conflicting provenance->>'tenant_id' / normalized_events.tenant_id
    UPDATE event_enrichments AS ee
    SET tenant_id = CASE
        WHEN (ee.provenance ? 'tenant_id')
             AND (ee.provenance->>'tenant_id') ~ '^[a-z0-9][a-z0-9._:-]{1,63}$'
             AND (ee.provenance->>'tenant_id') NOT LIKE '%..%'
             AND (ne.tenant_id IS NULL OR ne.tenant_id = ee.provenance->>'tenant_id')
            THEN ee.provenance->>'tenant_id'
        WHEN ne.tenant_id IS NOT NULL
             AND NOT (
                 (ee.provenance ? 'tenant_id')
                 AND NULLIF(ee.provenance->>'tenant_id', '') IS NOT NULL
                 AND ee.provenance->>'tenant_id' <> ne.tenant_id
             )
            THEN ne.tenant_id
        ELSE NULL
    END
    FROM normalized_events AS ne
    WHERE ee.normalized_event_row_id = ne.id
      AND ee.tenant_id IS NULL
      AND (
          ((ee.provenance ? 'tenant_id')
           AND (ee.provenance->>'tenant_id') ~ '^[a-z0-9][a-z0-9._:-]{1,63}$'
           AND (ee.provenance->>'tenant_id') NOT LIKE '%..%'
           AND (ne.tenant_id IS NULL OR ne.tenant_id = ee.provenance->>'tenant_id'))
          OR (ne.tenant_id IS NOT NULL
              AND NOT (
                  (ee.provenance ? 'tenant_id')
                  AND NULLIF(ee.provenance->>'tenant_id', '') IS NOT NULL
                  AND ee.provenance->>'tenant_id' <> ne.tenant_id
              ))
      );

    -- 3d. detections <- unanimous non-null tenant across ALL JSONB evidence_event_ids
    UPDATE detections AS d
    SET tenant_id = sub.resolved_tenant
    FROM (
        SELECT
            det.id AS det_row_id,
            MIN(ne.tenant_id) AS resolved_tenant
        FROM detections AS det
        CROSS JOIN LATERAL jsonb_array_elements_text(det.evidence_event_ids) AS ev_id(val)
        LEFT JOIN normalized_events AS ne ON ne.event_id = ev_id.val
        WHERE jsonb_typeof(det.evidence_event_ids) = 'array'
          AND jsonb_array_length(det.evidence_event_ids) > 0
        GROUP BY det.id
        HAVING COUNT(*) > 0
           AND COUNT(*) FILTER (WHERE ne.event_id IS NULL) = 0
           AND COUNT(DISTINCT ne.tenant_id) = 1
           AND COUNT(*) FILTER (WHERE ne.tenant_id IS NULL) = 0
    ) AS sub
    WHERE d.id = sub.det_row_id
      AND d.tenant_id IS NULL;

    -- 3e. detection_lifecycle_history <- parent detections.tenant_id
    UPDATE detection_lifecycle_history AS dlh
    SET tenant_id = d.tenant_id
    FROM detections AS d
    WHERE dlh.detection_id = d.detection_id
      AND dlh.tenant_id IS NULL
      AND d.tenant_id IS NOT NULL;

    -- 3f. detection_results <- linked normalized_events.tenant_id (non-conflicting JSONB)
    UPDATE detection_results AS dr
    SET tenant_id = ne.tenant_id
    FROM normalized_events AS ne
    WHERE dr.normalized_event_row_id = ne.id
      AND dr.tenant_id IS NULL
      AND ne.tenant_id IS NOT NULL
      AND COALESCE(NULLIF(dr.source_event_ref->>'tenant_id', ''), ne.tenant_id) = ne.tenant_id
      AND COALESCE(NULLIF(dr.rule_metadata->>'tenant_id', ''), ne.tenant_id) = ne.tenant_id
      AND COALESCE(NULLIF(dr.explanation_data->>'tenant_id', ''), ne.tenant_id) = ne.tenant_id;

    -- 3g. alerts <- alert_metadata->>'tenant_id' / unanimous non-conflicting linked detection_results
    UPDATE alerts AS a
    SET tenant_id = sub.resolved_tenant
    FROM (
        SELECT
            al.id AS alert_row_id,
            COALESCE(
                NULLIF(
                    CASE
                        WHEN (al.alert_metadata ? 'tenant_id')
                             AND (al.alert_metadata->>'tenant_id') ~ '^[a-z0-9][a-z0-9._:-]{1,63}$'
                             AND (al.alert_metadata->>'tenant_id') NOT LIKE '%..%'
                            THEN al.alert_metadata->>'tenant_id'
                        ELSE NULL
                    END,
                    ''
                ),
                MIN(dr.tenant_id)
            ) AS resolved_tenant
        FROM alerts AS al
        LEFT JOIN alert_detection_links AS adl ON adl.alert_id = al.alert_id
        LEFT JOIN detection_results AS dr
               ON dr.detection_id = COALESCE(adl.detection_result_id, al.latest_detection_result_id)
        GROUP BY al.id, al.alert_metadata
        HAVING (
            -- Unanimous non-null metadata tenant without conflicting linked detection result
            (
                (al.alert_metadata ? 'tenant_id')
                AND (al.alert_metadata->>'tenant_id') ~ '^[a-z0-9][a-z0-9._:-]{1,63}$'
                AND (al.alert_metadata->>'tenant_id') NOT LIKE '%..%'
                AND COUNT(*) FILTER (
                    WHERE dr.tenant_id IS NOT NULL
                      AND dr.tenant_id <> (al.alert_metadata->>'tenant_id')
                ) = 0
            )
            OR (
                NOT (
                    (al.alert_metadata ? 'tenant_id')
                    AND NULLIF(al.alert_metadata->>'tenant_id', '') IS NOT NULL
                )
                AND COUNT(dr.detection_id) > 0
                AND COUNT(DISTINCT dr.tenant_id) = 1
                AND COUNT(*) FILTER (WHERE dr.tenant_id IS NULL) = 0
            )
        )
    ) AS sub
    WHERE a.id = sub.alert_row_id
      AND a.tenant_id IS NULL
      AND sub.resolved_tenant IS NOT NULL;

    -- 3h. alert_detection_links & alert_lifecycle_history <- parent alerts.tenant_id
    UPDATE alert_detection_links AS adl
    SET tenant_id = a.tenant_id
    FROM alerts AS a
    WHERE adl.alert_id = a.alert_id
      AND adl.tenant_id IS NULL
      AND a.tenant_id IS NOT NULL;

    UPDATE alert_lifecycle_history AS alh
    SET tenant_id = a.tenant_id
    FROM alerts AS a
    WHERE alh.alert_id = a.alert_id
      AND alh.tenant_id IS NULL
      AND a.tenant_id IS NOT NULL;

    -- 3i. incidents <- unanimous non-null constituent alerts.tenant_id
    UPDATE incidents AS inc
    SET tenant_id = sub.resolved_tenant
    FROM (
        SELECT
            i.id AS inc_row_id,
            MIN(a.tenant_id) AS resolved_tenant
        FROM incidents AS i
        JOIN alerts AS a ON (
            a.incident_id = i.incident_id
            OR EXISTS (
                SELECT 1
                FROM incident_alerts AS ia
                WHERE ia.incident_id = i.incident_id
                  AND ia.alert_id = a.alert_id
            )
        )
        GROUP BY i.id, i.grouping_key
        HAVING COUNT(*) > 0
           AND COUNT(DISTINCT a.tenant_id) = 1
           AND COUNT(*) FILTER (WHERE a.tenant_id IS NULL) = 0
    ) AS sub
    WHERE inc.id = sub.inc_row_id
      AND inc.tenant_id IS NULL;

    -- 3j. incident_alerts & incident_lifecycle_history <- parent incidents.tenant_id
    UPDATE incident_alerts AS ia
    SET tenant_id = i.tenant_id
    FROM incidents AS i
    WHERE ia.incident_id = i.incident_id
      AND ia.tenant_id IS NULL
      AND i.tenant_id IS NOT NULL;

    UPDATE incident_lifecycle_history AS ilh
    SET tenant_id = i.tenant_id
    FROM incidents AS i
    WHERE ilh.incident_id = i.incident_id
      AND ilh.tenant_id IS NULL
      AND i.tenant_id IS NOT NULL;
END $$;

-- ---------------------------------------------------------------------------
-- 4. Selective composite B-tree, partial, and tenant-scoped deduplication indexes
-- ---------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_raw_event_envelopes_tenant_raw_hash
    ON raw_event_envelopes (tenant_id, raw_hash);

CREATE INDEX IF NOT EXISTS idx_raw_event_envelopes_tenant_received_at_id
    ON raw_event_envelopes (tenant_id, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_normalized_events_tenant_created_at_id
    ON normalized_events (tenant_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_normalized_events_tenant_event_ts_id
    ON normalized_events (tenant_id, event_timestamp DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_normalized_events_tenant_source_ts
    ON normalized_events (tenant_id, source_type, event_timestamp);

CREATE INDEX IF NOT EXISTS idx_event_enrichments_tenant_created_at_id
    ON event_enrichments (tenant_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_detections_tenant_created_at_id
    ON detections (tenant_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_detections_tenant_rule_status
    ON detections (tenant_id, rule_id, status);

CREATE UNIQUE INDEX IF NOT EXISTS uq_detections_tenant_dedup_key
    ON detections ((COALESCE(tenant_id, '__unattributed__')), dedup_key);

CREATE INDEX IF NOT EXISTS idx_dlh_tenant_detection_changed_id
    ON detection_lifecycle_history (tenant_id, detection_id, changed_at, id);

CREATE INDEX IF NOT EXISTS idx_detection_results_tenant_created_at_id
    ON detection_results (tenant_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_detection_results_tenant_detector
    ON detection_results (tenant_id, detector_id, detector_type);

CREATE INDEX IF NOT EXISTS idx_alerts_tenant_status_sev_created
    ON alerts (tenant_id, status, severity, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_alerts_tenant_host_lower
    ON alerts (tenant_id, LOWER(host));

CREATE INDEX IF NOT EXISTS idx_alerts_tenant_last_seen_id
    ON alerts (tenant_id, last_seen DESC, id DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_tenant_dedup_hash
    ON alerts ((COALESCE(tenant_id, '__unattributed__')), dedup_hash);

CREATE INDEX IF NOT EXISTS idx_adl_tenant_alert_id
    ON alert_detection_links (tenant_id, alert_id);

CREATE INDEX IF NOT EXISTS idx_alh_tenant_alert_changed_id
    ON alert_lifecycle_history (tenant_id, alert_id, changed_at, id);

CREATE INDEX IF NOT EXISTS idx_incidents_tenant_status_sev_last
    ON incidents (tenant_id, status, severity, last_seen DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_tenant_active_cluster
    ON incidents (tenant_id, LOWER(primary_host), rule_family, last_seen)
    WHERE status IN ('new', 'investigating');

CREATE INDEX IF NOT EXISTS idx_incident_alerts_tenant_incident_id
    ON incident_alerts (tenant_id, incident_id);

CREATE INDEX IF NOT EXISTS idx_ilh_tenant_incident_changed_id
    ON incident_lifecycle_history (tenant_id, incident_id, changed_at, id);

-- ---------------------------------------------------------------------------
-- Rollback Reference (Reverse-Dependency Stage 1/2 Cleanup)
-- ---------------------------------------------------------------------------
-- DROP INDEX IF EXISTS idx_ilh_tenant_incident_changed_id, idx_incident_alerts_tenant_incident_id,
--     idx_incidents_tenant_active_cluster, idx_incidents_tenant_status_sev_last,
--     idx_alh_tenant_alert_changed_id, idx_adl_tenant_alert_id, uq_alerts_tenant_dedup_hash,
--     idx_alerts_tenant_last_seen_id, idx_alerts_tenant_host_lower, idx_alerts_tenant_status_sev_created,
--     idx_detection_results_tenant_detector, idx_detection_results_tenant_created_at_id,
--     idx_dlh_tenant_detection_changed_id, uq_detections_tenant_dedup_key,
--     idx_detections_tenant_rule_status, idx_detections_tenant_created_at_id,
--     idx_event_enrichments_tenant_created_at_id, idx_normalized_events_tenant_source_ts,
--     idx_normalized_events_tenant_event_ts_id, idx_normalized_events_tenant_created_at_id,
--     idx_raw_event_envelopes_tenant_received_at_id, idx_raw_event_envelopes_tenant_raw_hash;
-- ALTER TABLE incident_lifecycle_history DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE incident_alerts DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE incidents DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE alert_lifecycle_history DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE alert_detection_links DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE alerts DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE detection_results DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE detection_lifecycle_history DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE detections DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE event_enrichments DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE normalized_events DROP COLUMN IF EXISTS tenant_id;
-- ALTER TABLE raw_event_envelopes DROP COLUMN IF EXISTS tenant_id;
