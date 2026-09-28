import os

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row


load_dotenv()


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
):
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
            raw_data
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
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
    )

    # Both context managers close their resource even when execute() fails.
    # The connection context also commits on success and rolls back on error.
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(sql, values)


def database_is_ready():
    with get_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            return cursor.fetchone()[0] == 1


def get_recent_events(limit=50):
    sql = """
        SELECT
            observed_at,
            source_ip::text AS source_ip,
            source_port,
            destination_port,
            protocol,
            event_type,
            service,
            action,
            target,
            LEFT(raw_data, 2048) AS raw_data
        FROM scan_events
        ORDER BY observed_at DESC
        LIMIT %s
    """

    with get_connection(row_factory=dict_row) as connection:
        with connection.cursor() as cursor:
            cursor.execute(sql, (limit,))
            return cursor.fetchall()


def get_dashboard_stats():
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
        GROUP BY destination_port
        ORDER BY event_count DESC, destination_port
        LIMIT 5
    """

    with get_connection(row_factory=dict_row) as connection:
        with connection.cursor() as cursor:
            cursor.execute(summary_sql)
            summary = cursor.fetchone()
            cursor.execute(ports_sql)
            top_ports = cursor.fetchall()

    return {**summary, "top_ports": top_ports}
