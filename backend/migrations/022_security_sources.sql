-- Security module (docs/SECURITY_MODULE.md, DATA_MODEL.md): the configured
-- sources, what they reported and the alert rules that watch them. Nothing
-- here changes an installation without a source.

-- settings is the JSON object of the settings that are not secret; secret is
-- the password or the API key sealed by the secrets box with
-- "security-source:<id>" as associated data. failing_since is the first
-- failure since the last success, NULL while the source works.
CREATE TABLE security_sources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('crowdsec')),
    enabled BOOLEAN NOT NULL DEFAULT 1,
    settings TEXT NOT NULL DEFAULT '{}',
    secret TEXT NOT NULL,
    last_success_at DATETIME,
    failing_since DATETIME,
    last_error TEXT,
    last_error_status INTEGER,
    decisions_truncated BOOLEAN NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

-- Times are Unix milliseconds (UTC), as in metric_points. An empty text was
-- not given by the tool; severity 'none' means that the tool gives none.
-- event_key identifies the event in its source and drops a second reading.
CREATE TABLE security_events (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES security_sources(id) ON DELETE CASCADE,
    event_key TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info', 'none')),
    title TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    as_name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT '',
    event_count INTEGER,
    occurred_at INTEGER NOT NULL,
    started_at INTEGER,
    received_at INTEGER NOT NULL,
    raw TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX security_events_key_idx ON security_events (source_id, event_key);
CREATE INDEX security_events_time_idx ON security_events (occurred_at DESC, id DESC);
CREATE INDEX security_events_address_idx ON security_events (address, occurred_at DESC);

-- Events per 5 minutes (bucket_start in Unix seconds, a multiple of 300):
-- the curves stay right when the oldest events left for lack of room.
CREATE TABLE security_event_counts (
    source_id TEXT NOT NULL REFERENCES security_sources(id) ON DELETE CASCADE,
    bucket_start INTEGER NOT NULL,
    severity TEXT NOT NULL,
    event_count INTEGER NOT NULL CHECK (event_count > 0),
    PRIMARY KEY (source_id, bucket_start, severity)
) WITHOUT ROWID;
CREATE INDEX security_event_counts_time_idx ON security_event_counts (bucket_start);

-- Decisions of CrowdSec. ended_at is NULL while the source lists the
-- decision; end_reason tells whether it reached its term or left before.
CREATE TABLE security_decisions (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES security_sources(id) ON DELETE CASCADE,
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
CREATE UNIQUE INDEX security_decisions_active_idx ON security_decisions (source_id, decision_key) WHERE ended_at IS NULL;
CREATE INDEX security_decisions_term_idx ON security_decisions (expires_at, id) WHERE ended_at IS NULL;
CREATE INDEX security_decisions_ended_idx ON security_decisions (ended_at DESC, id DESC) WHERE ended_at IS NOT NULL;

-- Retention of the events chosen in the interface; NULL means 30 days.
ALTER TABLE app_settings ADD COLUMN security_retention_days INTEGER
    CHECK (security_retention_days IS NULL OR security_retention_days BETWEEN 1 AND 365);

-- Two more types of alert rules. SQLite does not change a CHECK constraint:
-- alert_rules is rebuilt with its rows (see 011).
CREATE TABLE alert_rules_v4 (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL
        CHECK (type IN ('host_metric', 'container_metric', 'container_state', 'unit_failed', 'collector', 'vulnerabilities', 'backup',
            'security_source', 'security_events')),
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    enabled BOOLEAN NOT NULL DEFAULT 1,
    is_default BOOLEAN NOT NULL DEFAULT 0,
    params TEXT NOT NULL DEFAULT '{}',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
INSERT INTO alert_rules_v4 (id, name, type, severity, enabled, is_default, params, created_at, updated_at)
    SELECT id, name, type, severity, enabled, is_default, params, created_at, updated_at FROM alert_rules;
DROP TABLE alert_rules;
ALTER TABLE alert_rules_v4 RENAME TO alert_rules;

-- Default rules. The first has no effect without a source. The second is
-- delivered disabled: a machine exposed to the Internet is attacked all day.
INSERT INTO alert_rules (id, name, type, severity, enabled, is_default, params, created_at, updated_at) VALUES
    ('6f1c2a10-7a4e-4c4b-9a51-000000000008', 'Source de sécurité injoignable', 'security_source', 'warning', 1, 1,
        '{"forSeconds":600}', '2026-12-27 00:00:00+00:00', '2026-12-27 00:00:00+00:00'),
    ('6f1c2a10-7a4e-4c4b-9a51-000000000009', 'Événements de sécurité nombreux', 'security_events', 'warning', 0, 1,
        '{"minEvents":20,"windowMinutes":15}', '2026-12-27 00:00:00+00:00', '2026-12-27 00:00:00+00:00');
