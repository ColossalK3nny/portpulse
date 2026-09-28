CREATE TABLE IF NOT EXISTS scan_events (
    id BIGSERIAL PRIMARY KEY,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_ip INET NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    protocol VARCHAR(10) NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    service VARCHAR(50),
    action VARCHAR(20),
    target TEXT,
    raw_data TEXT,
    source_kind VARCHAR(20) NOT NULL DEFAULT 'listener',
    interface VARCHAR(32),
    packet_flags TEXT[] NOT NULL DEFAULT '{}',
    risk_score SMALLINT NOT NULL DEFAULT 0,
    bot_category VARCHAR(50) NOT NULL DEFAULT 'unclassified',
    score_reasons TEXT[] NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS scan_events_observed_at_idx
    ON scan_events (observed_at DESC);
CREATE INDEX IF NOT EXISTS scan_events_destination_port_idx
    ON scan_events (destination_port);
CREATE INDEX IF NOT EXISTS scan_events_source_ip_idx
    ON scan_events (source_ip);
CREATE INDEX IF NOT EXISTS scan_events_source_kind_idx
    ON scan_events (source_kind);

CREATE TABLE IF NOT EXISTS ingestion_offsets (
    source_name TEXT PRIMARY KEY,
    file_identity TEXT NOT NULL,
    byte_offset BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
