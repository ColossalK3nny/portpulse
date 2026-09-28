import logging
from ipaddress import ip_address

from flask import Flask, jsonify, request
from psycopg import Error as DatabaseError

from db import (
    database_is_ready,
    get_dashboard_stats,
    get_events_page,
    get_source_details,
)


LOGGER = logging.getLogger("portpulse.api")
app = Flask(__name__)


def serialize_dates(value):
    """Convert database datetimes into browser-friendly ISO strings."""
    if isinstance(value, list):
        return [serialize_dates(item) for item in value]
    if isinstance(value, dict):
        return {key: serialize_dates(item) for key, item in value.items()}
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


@app.get("/api/health")
def health():
    try:
        ready = database_is_ready()
    except (DatabaseError, RuntimeError, ValueError):
        LOGGER.exception("database health check failed")
        return jsonify({"status": "degraded", "database": "unavailable"}), 503

    return jsonify({"status": "ok", "database": "ready" if ready else "unknown"})


@app.get("/api/events")
def events():
    try:
        page = int(request.args.get("page", "1"))
        page_size = int(request.args.get("page_size", "20"))
    except ValueError:
        return jsonify({"error": "page and page_size must be integers"}), 400

    page = max(1, page)
    page_size = max(1, min(page_size, 100))
    query = request.args.get("q", "").strip()[:100]

    try:
        rows, total = get_events_page(page, page_size, query)
    except (DatabaseError, RuntimeError, ValueError):
        LOGGER.exception("event query failed")
        return jsonify({"error": "database temporarily unavailable"}), 503

    total_pages = max(1, (total + page_size - 1) // page_size)
    return jsonify({
        "events": serialize_dates(rows),
        "pagination": {
            "page": page,
            "page_size": page_size,
            "total": total,
            "total_pages": total_pages,
        },
    })


@app.get("/api/stats")
def stats():
    try:
        result = get_dashboard_stats()
    except (DatabaseError, RuntimeError, ValueError):
        LOGGER.exception("stats query failed")
        return jsonify({"error": "database temporarily unavailable"}), 503

    return jsonify(serialize_dates(result))


@app.get("/api/sources/<source_ip>")
def source_details(source_ip):
    try:
        normalized_ip = str(ip_address(source_ip))
        page = max(1, int(request.args.get("page", "1")))
        page_size = max(1, min(int(request.args.get("page_size", "20")), 100))
    except ValueError:
        return jsonify({"error": "invalid IP address or pagination"}), 400

    try:
        result = get_source_details(normalized_ip, page, page_size)
    except (DatabaseError, RuntimeError, ValueError):
        LOGGER.exception("source detail query failed")
        return jsonify({"error": "database temporarily unavailable"}), 503

    if result is None:
        return jsonify({"error": "source not found"}), 404
    return jsonify(serialize_dates(result))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
