import os
import threading

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row

from detector import classify_behavior, merge_classification


load_dotenv()

_schema_lock = threading.Lock()
_schema_ready = False


SCHEMA_SQL = """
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
        raw_data TEXT
    );
    ALTER TABLE scan_events ADD COLUMN IF NOT EXISTS source_kind VARCHAR(20) NOT NULL DEFAULT 'listener';
    ALTER TABLE scan_events ADD COLUMN IF NOT EXISTS interface VARCHAR(32);
    ALTER TABLE scan_events ADD COLUMN IF NOT EXISTS packet_flags TEXT[] NOT NULL DEFAULT '{}';
    ALTER TABLE scan_events ADD COLUMN IF NOT EXISTS risk_score SMALLINT NOT NULL DEFAULT 0;
    ALTER TABLE scan_events ADD COLUMN IF NOT EXISTS bot_category VARCHAR(50) NOT NULL DEFAULT 'unclassified';
    ALTER TABLE scan_events ADD COLUMN IF NOT EXISTS score_reasons TEXT[] NOT NULL DEFAULT '{}';
    ALTER TABLE scan_events ALTER COLUMN source_port DROP NOT NULL;
    ALTER TABLE scan_events ALTER COLUMN destination_port DROP NOT NULL;

    CREATE INDEX IF NOT EXISTS scan_events_observed_at_idx ON scan_events (observed_at DESC);
    CREATE INDEX IF NOT EXISTS scan_events_destination_port_idx ON scan_events (destination_port);
    CREATE INDEX IF NOT EXISTS scan_events_source_ip_idx ON scan_events (source_ip);
    CREATE INDEX IF NOT EXISTS scan_events_source_kind_idx ON scan_events (source_kind);

    CREATE TABLE IF NOT EXISTS ingestion_offsets (
        source_name TEXT PRIMARY KEY,
        file_identity TEXT NOT NULL,
        byte_offset BIGINT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
"""


def database_config():
    """Build the connection settings and report missing variables clearly."""
    config = {
        "host": os.getenv("POSTGRES_HOST"),
        "port": os.getenv("POSTGRES_PORT", "5432"),
        "dbname": os.getenv("POSTGRES_DB"),
        "user": os.getenv("POSTGRES_USER"),
        "password": os.getenv("POSTGRES_PASSWORD"),
        "connect_timeout": int(os.getenv("POSTGRES_CONNECT_TIMEOUT", "5")),
    }
    required = {
        "host": "POSTGRES_HOST",
        "dbname": "POSTGRES_DB",
        "user": "POSTGRES_USER",
        "password": "POSTGRES_PASSWORD",
    }
    missing = [env_name for name, env_name in required.items() if not config[name]]

    if missing:
        names = ", ".join(missing)
        raise RuntimeError(f"Missing database settings: {names}")

    return config


def get_connection(*, row_factory=None):
    return psycopg.connect(
        **database_config(),
        row_factory=row_factory,
    )


def ensure_schema():
    """Apply small, repeatable migrations once in each process."""
    global _schema_ready
    if _schema_ready:
        return

    with _schema_lock:
        if _schema_ready:
            return
        with get_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(SCHEMA_SQL)
        _schema_ready = True


def insert_event(
    source_ip,
    source_port,
    destination_port,
    protocol,
    event_type,
    service=None,
    action=None,
    target=None,
    raw_data=None,
    source_kind="listener",
    interface=None,
    packet_flags=None,
    risk_score=0,
    bot_category="unclassified",
    score_reasons=None,
):
    ensure_schema()
    sql = """
        INSERT INTO scan_events (
            source_ip,
            source_port,
            destination_port,
            protocol,
            event_type,
            service,
            action,
            target,
            raw_data,
            source_kind,
            interface,
            packet_flags,
            risk_score,
            bot_category,
            score_reasons
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """
    values = (
        source_ip,
        source_port,
        destination_port,
        protocol,
        event_type,
        service,
        action,
        target,
        raw_data,
        source_kind,
        interface,
        packet_flags or [],
        risk_score,
        bot_category,
        score_reasons or [],
    )

    # Both context managers close their resource even when execute() fails.
    # The connection context also commits on success and rolls back on error.
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(sql, values)


def database_is_ready():
    ensure_schema()
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            return cursor.fetchone()[0] == 1


def _behavior_profiles(cursor, source_ips=None):
    """Summarize recent activity; this is the context behind bot scoring."""
    source_filter = ""
    parameters = []
    if source_ips is not None:
        if not source_ips:
            return {}
        source_filter = "AND source_ip = ANY(%s::inet[])"
        parameters.append(list(source_ips))

    cursor.execute(
        f"""
        SELECT
            source_ip::text AS source_ip,
            COUNT(*) AS event_count,
            COUNT(DISTINCT destination_port) AS distinct_ports,
            COUNT(*) FILTER (
                WHERE destination_port = 22 OR service = 'SSH'
            ) AS ssh_attempts,
            EXTRACT(EPOCH FROM (MAX(observed_at) - MIN(observed_at))) AS duration_seconds,
            MIN(observed_at) AS first_seen,
            MAX(observed_at) AS last_seen
        FROM scan_events
        WHERE observed_at >= NOW() - INTERVAL '5 minutes'
        {source_filter}
        GROUP BY source_ip
        """,
        parameters,
    )
    return {row["source_ip"]: row for row in cursor.fetchall()}


def _enrich_with_behavior(rows, profiles):
    """Add the current five-minute source behaviour to event-level scores."""
    for row in rows:
        profile = profiles.get(row["source_ip"])
        if not profile:
            row["activity"] = None
            continue

        behavior = classify_behavior(
            event_count=profile["event_count"],
            distinct_ports=profile["distinct_ports"],
            ssh_attempts=profile["ssh_attempts"],
            duration_seconds=profile["duration_seconds"],
        )
        score, category, reasons = merge_classification(
            row["risk_score"],
            row["bot_category"],
            row["score_reasons"],
            behavior,
        )
        row["risk_score"] = score
        row["bot_category"] = category
        row["score_reasons"] = reasons
        row["activity"] = profile

    return rows


def get_events_page(page=1, page_size=20, query=""):
    ensure_schema()
    offset = (page - 1) * page_size
    normalized_query = query.strip()
    where_sql = ""
    parameters = []

    if normalized_query:
        where_sql = """
            WHERE source_ip::text ILIKE %s
               OR COALESCE(source_port::text, '') ILIKE %s
               OR COALESCE(destination_port::text, '') ILIKE %s
               OR COALESCE(service, '') ILIKE %s
               OR event_type ILIKE %s
               OR COALESCE(action, '') ILIKE %s
               OR COALESCE(target, '') ILIKE %s
               OR source_kind ILIKE %s
               OR bot_category ILIKE %s
        """
        pattern = f"%{normalized_query}%"
        parameters.extend([pattern] * 9)

    sql = """
        SELECT
            id,
            observed_at,
            source_ip::text AS source_ip,
            source_port,
            destination_port,
            protocol,
            event_type,
            service,
            action,
            target,
            source_kind,
            interface,
            packet_flags,
            risk_score,
            bot_category,
            score_reasons
        FROM scan_events
        {where_sql}
        ORDER BY observed_at DESC
        LIMIT %s OFFSET %s
    """.format(where_sql=where_sql)
    count_sql = f"SELECT COUNT(*) AS total FROM scan_events {where_sql}"

    with get_connection(row_factory=dict_row) as connection:
        with connection.cursor() as cursor:
            cursor.execute(count_sql, parameters)
            total = cursor.fetchone()["total"]
            cursor.execute(sql, (*parameters, page_size, offset))
            rows = cursor.fetchall()
            profiles = _behavior_profiles(
                cursor,
                {row["source_ip"] for row in rows},
            )

    return _enrich_with_behavior(rows, profiles), total


def get_dashboard_stats():
    ensure_schema()
    summary_sql = """
        SELECT
            COUNT(*) AS total_events,
            COUNT(*) FILTER (
                WHERE observed_at >= NOW() - INTERVAL '24 hours'
            ) AS events_last_24h,
            COUNT(DISTINCT source_ip) AS unique_sources,
            MAX(observed_at) AS last_seen_at
        FROM scan_events
    """
    ports_sql = """
        SELECT destination_port AS port, COUNT(*) AS event_count
        FROM scan_events
        WHERE destination_port IS NOT NULL
        GROUP BY destination_port
        ORDER BY event_count DESC, destination_port
        LIMIT 8
    """
    timeline_sql = """
        WITH hours AS (
            SELECT generate_series(
                date_trunc('hour', NOW()) - INTERVAL '23 hours',
                date_trunc('hour', NOW()),
                INTERVAL '1 hour'
            ) AS bucket
        )
        SELECT hours.bucket, COUNT(scan_events.id) AS event_count
        FROM hours
        LEFT JOIN scan_events
          ON scan_events.observed_at >= hours.bucket
         AND scan_events.observed_at < hours.bucket + INTERVAL '1 hour'
        GROUP BY hours.bucket
        ORDER BY hours.bucket
    """
    sources_sql = """
        SELECT
            source_ip::text AS source_ip,
            COUNT(*) AS event_count,
            COUNT(DISTINCT destination_port) AS distinct_ports,
            COUNT(*) FILTER (WHERE source_kind = 'ufw') AS blocked_count,
            COUNT(*) FILTER (WHERE source_kind = 'listener') AS listener_count,
            MAX(risk_score) AS risk_score,
            (ARRAY_AGG(bot_category ORDER BY risk_score DESC, observed_at DESC))[1]
                AS bot_category,
            MAX(observed_at) AS last_seen
        FROM scan_events
        WHERE observed_at >= NOW() - INTERVAL '24 hours'
        GROUP BY source_ip
        ORDER BY event_count DESC, last_seen DESC
        LIMIT 8
    """
    event_types_sql = """
        SELECT event_type, COUNT(*) AS event_count
        FROM scan_events
        WHERE observed_at >= NOW() - INTERVAL '24 hours'
        GROUP BY event_type
        ORDER BY event_count DESC
        LIMIT 8
    """
    sensors_sql = """
        SELECT source_kind, COUNT(*) AS event_count
        FROM scan_events
        WHERE observed_at >= NOW() - INTERVAL '24 hours'
        GROUP BY source_kind
        ORDER BY event_count DESC
    """

    with get_connection(row_factory=dict_row) as connection:
        with connection.cursor() as cursor:
            cursor.execute(summary_sql)
            summary = cursor.fetchone()
            cursor.execute(ports_sql)
            top_ports = cursor.fetchall()
            cursor.execute(timeline_sql)
            timeline = cursor.fetchall()
            cursor.execute(sources_sql)
            top_sources = cursor.fetchall()
            profiles = _behavior_profiles(
                cursor,
                {row["source_ip"] for row in top_sources},
            )
            cursor.execute(event_types_sql)
            event_types = cursor.fetchall()
            cursor.execute(sensors_sql)
            sensors = cursor.fetchall()

    for source in top_sources:
        profile = profiles.get(source["source_ip"])
        if profile:
            behavior = classify_behavior(
                event_count=profile["event_count"],
                distinct_ports=profile["distinct_ports"],
                ssh_attempts=profile["ssh_attempts"],
                duration_seconds=profile["duration_seconds"],
            )
            score, category, reasons = merge_classification(
                source["risk_score"], source["bot_category"], [], behavior
            )
            source["risk_score"] = score
            source["bot_category"] = category
            source["score_reasons"] = reasons

    return {
        **summary,
        "top_ports": top_ports,
        "timeline": timeline,
        "top_sources": top_sources,
        "event_types": event_types,
        "sensors": sensors,
    }


def get_source_details(source_ip, page=1, page_size=20):
    ensure_schema()
    offset = (page - 1) * page_size
    summary_sql = """
        SELECT
            source_ip::text AS source_ip,
            COUNT(*) AS total_events,
            COUNT(DISTINCT destination_port) AS distinct_ports,
            COUNT(*) FILTER (WHERE source_kind = 'ufw') AS blocked_count,
            COUNT(*) FILTER (WHERE source_kind = 'listener') AS listener_count,
            MIN(observed_at) AS first_seen,
            MAX(observed_at) AS last_seen,
            MAX(risk_score) AS risk_score,
            (ARRAY_AGG(bot_category ORDER BY risk_score DESC, observed_at DESC))[1]
                AS bot_category
        FROM scan_events
        WHERE source_ip = %s::inet
        GROUP BY source_ip
    """
    events_sql = """
        SELECT id, observed_at, source_ip::text AS source_ip, source_port,
               destination_port, protocol, event_type, service, action, target,
               source_kind, interface, packet_flags, risk_score, bot_category,
               score_reasons
        FROM scan_events
        WHERE source_ip = %s::inet
        ORDER BY observed_at DESC
        LIMIT %s OFFSET %s
    """
    ports_sql = """
        SELECT destination_port AS port, COUNT(*) AS event_count
        FROM scan_events
        WHERE source_ip = %s::inet AND destination_port IS NOT NULL
        GROUP BY destination_port
        ORDER BY event_count DESC, destination_port
        LIMIT 12
    """

    with get_connection(row_factory=dict_row) as connection:
        with connection.cursor() as cursor:
            cursor.execute(summary_sql, (source_ip,))
            summary = cursor.fetchone()
            if not summary:
                return None
            cursor.execute(events_sql, (source_ip, page_size, offset))
            events = cursor.fetchall()
            cursor.execute(ports_sql, (source_ip,))
            ports = cursor.fetchall()
            profiles = _behavior_profiles(cursor, [source_ip])

    _enrich_with_behavior(events, profiles)
    profile = profiles.get(source_ip)
    if profile:
        behavior = classify_behavior(
            event_count=profile["event_count"],
            distinct_ports=profile["distinct_ports"],
            ssh_attempts=profile["ssh_attempts"],
            duration_seconds=profile["duration_seconds"],
        )
        score, category, reasons = merge_classification(
            summary["risk_score"], summary["bot_category"], [], behavior
        )
        summary["risk_score"] = score
        summary["bot_category"] = category
        summary["score_reasons"] = reasons
        summary["activity"] = profile

    total_pages = max(1, (summary["total_events"] + page_size - 1) // page_size)
    return {
        "summary": summary,
        "ports": ports,
        "events": events,
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total": summary["total_events"],
            "total_pages": total_pages,
        },
    }


def get_ingestion_offset(source_name):
    ensure_schema()
    sql = "SELECT file_identity, byte_offset FROM ingestion_offsets WHERE source_name = %s"
    with get_connection(row_factory=dict_row) as connection:
        with connection.cursor() as cursor:
            cursor.execute(sql, (source_name,))
            return cursor.fetchone()


def insert_firewall_events(events, *, source_name, file_identity, byte_offset):
    """Store a batch and its file position in one transaction."""
    ensure_schema()
    event_sql = """
        INSERT INTO scan_events (
            observed_at, source_ip, source_port, destination_port, protocol,
            event_type, service, action, target, raw_data, source_kind,
            interface, packet_flags, risk_score, bot_category, score_reasons
        ) VALUES (
            %(observed_at)s, %(source_ip)s, %(source_port)s, %(destination_port)s,
            %(protocol)s, %(event_type)s, %(service)s, %(action)s, %(target)s,
            %(raw_data)s, 'ufw', %(interface)s, %(packet_flags)s,
            %(risk_score)s, %(bot_category)s, %(score_reasons)s
        )
    """
    offset_sql = """
        INSERT INTO ingestion_offsets (source_name, file_identity, byte_offset)
        VALUES (%s, %s, %s)
        ON CONFLICT (source_name) DO UPDATE SET
            file_identity = EXCLUDED.file_identity,
            byte_offset = EXCLUDED.byte_offset,
            updated_at = NOW()
    """
    with get_connection() as connection:
        with connection.cursor() as cursor:
            if events:
                cursor.executemany(event_sql, events)
            cursor.execute(offset_sql, (source_name, file_identity, byte_offset))
