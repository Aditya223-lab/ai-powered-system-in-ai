"""HTTP routes for the dashboard."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from monitor import network_monitor, process_monitor
from monitor.database import (
    alert_counts_by_severity,
    event_counts_by_source,
    recent_alerts,
    recent_events,
)


bp = Blueprint("dashboard", __name__)


@bp.get("/")
def index():
    counts = alert_counts_by_severity()
    by_source = event_counts_by_source()
    return render_template(
        "dashboard.html",
        alert_counts=counts,
        event_counts=by_source,
        recent_alerts=recent_alerts(limit=10),
        recent_events=recent_events(limit=20),
    )


@bp.get("/alerts")
def alerts_page():
    severity = request.args.get("severity") or None
    return render_template(
        "alerts.html",
        alerts=recent_alerts(limit=200, severity=severity),
        active_severity=severity,
    )


@bp.get("/events")
def events_page():
    source = request.args.get("source") or None
    return render_template(
        "events.html",
        events=recent_events(limit=200, source=source),
        active_source=source,
    )


@bp.get("/processes")
def processes_page():
    procs = process_monitor.snapshot()
    procs.sort(key=lambda p: (p.get("name") or "").lower())
    return render_template("processes.html", processes=procs)


@bp.get("/connections")
def connections_page():
    conns = network_monitor.snapshot()
    return render_template("connections.html", connections=conns)


# JSON endpoints — useful for scripting / a future SPA frontend.
@bp.get("/api/alerts")
def api_alerts():
    return jsonify(recent_alerts(limit=int(request.args.get("limit", 100))))


@bp.get("/api/events")
def api_events():
    return jsonify(recent_events(limit=int(request.args.get("limit", 100))))


@bp.get("/api/summary")
def api_summary():
    return jsonify({
        "alerts_by_severity": alert_counts_by_severity(),
        "events_by_source": event_counts_by_source(),
    })
