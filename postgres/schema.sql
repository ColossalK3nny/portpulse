CREATE TABLE IF NOT EXISTS scan_events (
    id BIGSERIAL PRIMARY KEY,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_ip INET NOT NULL,
    source_port INTEGER NOT NULL,
    destination_port INTEGER NOT NULL,
    protocol VARCHAR(10) NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    service VARCHAR(50),
    action VARCHAR(20),
    target TEXT,
    raw_data TEXT
);

CREATE INDEX IF NOT EXISTS scan_events_observed_at_idx
    ON scan_events (observed_at DESC);

CREATE INDEX IF NOT EXISTS scan_events_destination_port_idx
    ON scan_events (destination_port);
