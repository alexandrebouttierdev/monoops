-- Suricata (docs/SECURITY_MODULE.md, DATA_MODEL.md): a second type of source,
-- what a network event holds, and where the reading of a file stands. The
-- tables of 022 are copied with their rows: SQLite does not change a CHECK
-- constraint, and dropping security_sources while its events still refer to
-- it would delete them. The type is no longer listed here: the domain checks
-- it, and another tool will not need another copy.

-- secret is empty for a source that has none. position tells where to go on
-- reading a file: it is written with the events read, in one transaction.
-- last_received_at is when Suricata last sent or wrote something; sensor is
-- its last report on itself, a JSON object.
CREATE TABLE security_sources_v2 (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT 1,
    settings TEXT NOT NULL DEFAULT '{}',
    secret TEXT NOT NULL DEFAULT '',
    position TEXT NOT NULL DEFAULT '',
    last_success_at DATETIME,
    last_received_at DATETIME,
    failing_since DATETIME,
    last_error TEXT,
    last_error_status INTEGER,
    decisions_truncated BOOLEAN NOT NULL DEFAULT 0,
    sensor TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
INSERT INTO security_sources_v2 (id, name, type, enabled, settings, secret, last_success_at, failing_since, last_error,
        last_error_status, decisions_truncated, created_at, updated_at)
    SELECT id, name, type, enabled, settings, secret, last_success_at, failing_since, last_error,
        last_error_status, decisions_truncated, created_at, updated_at FROM security_sources;

-- kind is 'alert' for a detection; the other values are records of the
-- traffic (dns, http, tls, flow, anomaly), kept on request and counted apart.
-- address and port are the origin of the traffic, target_* its destination.
-- tool_severity is the number given by Suricata, before its translation.
CREATE TABLE security_events_v2 (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES security_sources_v2(id) ON DELETE CASCADE,
    event_key TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'alert',
    severity TEXT NOT NULL
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'none')),
    title TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    signature_id INTEGER,
    tool_severity INTEGER,
    scope TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '',
    port INTEGER,
    target_address TEXT NOT NULL DEFAULT '',
    target_port INTEGER,
    protocol TEXT NOT NULL DEFAULT '',
    app_protocol TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    as_name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT '',
    event_count INTEGER,
    occurred_at INTEGER NOT NULL,
    started_at INTEGER,
    received_at INTEGER NOT NULL,
    raw TEXT NOT NULL DEFAULT ''
);
INSERT INTO security_events_v2 (id, source_id, event_key, severity, title, message, scope, address, country, as_name, action,
        event_count, occurred_at, started_at, received_at, raw)
    SELECT id, source_id, event_key, severity, title, message, scope, address, country, as_name, action,
        event_count, occurred_at, started_at, received_at, raw FROM security_events;

CREATE TABLE security_event_counts_v2 (
    source_id TEXT NOT NULL REFERENCES security_sources_v2(id) ON DELETE CASCADE,
    bucket_start INTEGER NOT NULL,
    severity TEXT NOT NULL,
    event_count INTEGER NOT NULL CHECK (event_count > 0),
    PRIMARY KEY (source_id, bucket_start, severity)
) WITHOUT ROWID;
INSERT INTO security_event_counts_v2 (source_id, bucket_start, severity, event_count)
    SELECT source_id, bucket_start, severity, event_count FROM security_event_counts;

CREATE TABLE security_decisions_v2 (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES security_sources_v2(id) ON DELETE CASCADE,
    decision_key TEXT NOT NULL,
    type TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    value TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    scenario TEXT NOT NULL DEFAULT '',
    started_at INTEGER,
    expires_at INTEGER NOT NULL,
    ended_at INTEGER,
    end_reason TEXT CHECK (end_reason IN ('expired', 'lifted')),
    CHECK ((ended_at IS NULL) = (end_reason IS NULL))
);
INSERT INTO security_decisions_v2 (id, source_id, decision_key, type, scope, value, origin, scenario, started_at, expires_at, ended_at, end_reason)
    SELECT id, source_id, decision_key, type, scope, value, origin, scenario, started_at, expires_at, ended_at, end_reason
    FROM security_decisions;

-- The tables that refer to the sources leave first; renaming the new
-- sources renames them in the new tables too.
DROP TABLE security_events;
DROP TABLE security_event_counts;
DROP TABLE security_decisions;
DROP TABLE security_sources;
ALTER TABLE security_sources_v2 RENAME TO security_sources;
ALTER TABLE security_events_v2 RENAME TO security_events;
ALTER TABLE security_event_counts_v2 RENAME TO security_event_counts;
ALTER TABLE security_decisions_v2 RENAME TO security_decisions;

CREATE UNIQUE INDEX security_events_key_idx ON security_events (source_id, event_key);
CREATE INDEX security_events_time_idx ON security_events (occurred_at DESC, id DESC);
CREATE INDEX security_events_address_idx ON security_events (address, occurred_at DESC);
-- The records of the traffic have their own limit: they never push the
-- alerts out.
CREATE INDEX security_events_records_idx ON security_events (occurred_at DESC, id DESC) WHERE kind <> 'alert';
CREATE INDEX security_event_counts_time_idx ON security_event_counts (bucket_start);
CREATE UNIQUE INDEX security_decisions_active_idx ON security_decisions (source_id, decision_key) WHERE ended_at IS NULL;
CREATE INDEX security_decisions_term_idx ON security_decisions (expires_at, id) WHERE ended_at IS NULL;
CREATE INDEX security_decisions_ended_idx ON security_decisions (ended_at DESC, id DESC) WHERE ended_at IS NOT NULL;

-- What the inputs of Suricata received, per 5 minutes as in
-- security_event_counts: readable messages, unreadable ones, the ones that
-- came faster than they are written, and the ones of a sender not allowed.
CREATE TABLE security_intake_counts (
    source_id TEXT NOT NULL REFERENCES security_sources(id) ON DELETE CASCADE,
    bucket_start INTEGER NOT NULL,
    received INTEGER NOT NULL DEFAULT 0,
    unreadable INTEGER NOT NULL DEFAULT 0,
    dropped INTEGER NOT NULL DEFAULT 0,
    refused INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source_id, bucket_start)
) WITHOUT ROWID;
CREATE INDEX security_intake_counts_time_idx ON security_intake_counts (bucket_start);

-- Delivered disabled, like the other rule on the events: nothing is sent
-- before an administrator chooses it.
INSERT INTO alert_rules (id, name, type, severity, enabled, is_default, params, created_at, updated_at) VALUES
    ('6f1c2a10-7a4e-4c4b-9a51-000000000010', 'Alerte de sécurité critique', 'security_events', 'critical', 0, 1,
        '{"securitySeverity":"critical","minEvents":1,"windowMinutes":5}', '2026-12-28 00:00:00+00:00', '2026-12-28 00:00:00+00:00');
