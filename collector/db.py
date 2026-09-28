import os
import psycopg
from dotenv import load_dotenv


load_dotenv()

DB_HOST = os.getenv("POSTGRES_HOST")
DB_PORT = os.getenv("POSTGRES_PORT")
DB_NAME = os.getenv("POSTGRES_DB")
DB_USER = os.getenv("POSTGRES_USER")
DB_PASSWORD = os.getenv("POSTGRES_PASSWORD")


def get_connection():
    return psycopg.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD,
    )


def insert_event(
    source_ip,
    source_port,
    destination_port,
    protocol,
    event_type,
):
    conn = get_connection()
    cursor = conn.cursor()

    sql = """
        INSERT INTO scan_events (
            source_ip,
            source_port,
            destination_port,
            protocol,
            event_type
        )
        VALUES (%s, %s, %s, %s, %s)
    """

    values = (
        source_ip,
        source_port,
        destination_port,
        protocol,
        event_type,
    )

    cursor.execute(sql, values)

    conn.commit()

    cursor.close()
    conn.close()