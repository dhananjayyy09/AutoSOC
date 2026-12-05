-- AutoSOC Day 44 Migration 012: Week 7 Full-Text Search (GIN) Indexes
-- Creates parameterized-query-friendly 'simple' GIN tsvector indexes on
-- normalized_events (command_line, domain), alerts, and incidents.
-- User/Audit tables remain deferred pending Auth/RBAC ADR sign-off.

CREATE INDEX IF NOT EXISTS idx_normalized_events_command_line_fts
    ON normalized_events
    USING GIN (to_tsvector('simple', COALESCE(command_line, '')));

CREATE INDEX IF NOT EXISTS idx_normalized_events_domain_fts
    ON normalized_events
    USING GIN (to_tsvector('simple', COALESCE(domain, '')));

CREATE INDEX IF NOT EXISTS idx_alerts_search_fts
    ON alerts
    USING GIN (
        to_tsvector(
            'simple',
            COALESCE(rule_name, '')
            || ' '
            || COALESCE(title, '')
            || ' '
            || COALESCE(description, '')
            || ' '
            || COALESCE(notes, '')
        )
    );

CREATE INDEX IF NOT EXISTS idx_incidents_search_fts
    ON incidents
    USING GIN (
        to_tsvector(
            'simple',
            COALESCE(title, '')
            || ' '
            || COALESCE(description, '')
            || ' '
            || COALESCE(summary, '')
            || ' '
            || COALESCE(notes, '')
        )
    );
