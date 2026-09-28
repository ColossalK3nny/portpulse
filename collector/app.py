import logging

from flask import Flask, jsonify, request
from psycopg import Error as DatabaseError

from db import database_is_ready, get_dashboard_stats, get_recent_events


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
        limit = int(request.args.get("limit", "50"))
    except ValueError:
        return jsonify({"error": "limit must be an integer"}), 400

    limit = max(1, min(limit, 200))

    try:
        rows = get_recent_events(limit)
    except (DatabaseError, RuntimeError, ValueError):
        LOGGER.exception("event query failed")
        return jsonify({"error": "database temporarily unavailable"}), 503

    return jsonify({"events": serialize_dates(rows)})


@app.get("/api/stats")
def stats():
    try:
        result = get_dashboard_stats()
    except (DatabaseError, RuntimeError, ValueError):
        LOGGER.exception("stats query failed")
        return jsonify({"error": "database temporarily unavailable"}), 503

    return jsonify(serialize_dates(result))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
