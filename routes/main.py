"""
routes/main.py — Dashboard + Core Routes Blueprint
"""
import os
from flask import Blueprint, render_template, current_app, jsonify, request
from flask_login import login_required, current_user

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
@main_bp.route("/dashboard")
@login_required
def dashboard():
    db = current_app.db
    stats = db.get_dashboard_stats()
    recent_scans = db.get_recent_scans(limit=8)
    recent_vulns = db.get_vulnerabilities(limit=10)
    pipeline_runs = db.get_pipeline_runs(limit=5)

    # Trend data for Chart.js
    trend = stats.get("trend_data", [])
    trend_labels = [t["day"] for t in trend]
    trend_critical = [t.get("critical", 0) for t in trend]
    trend_high     = [t.get("high", 0) for t in trend]
    trend_total    = [t.get("total", 0) for t in trend]

    # Source distribution
    source_dist = {s["source"]: s["count"] for s in stats.get("vuln_by_source", [])}

    return render_template(
        "dashboard.html",
        stats=stats,
        recent_scans=recent_scans,
        recent_vulns=recent_vulns,
        pipeline_runs=pipeline_runs,
        trend_labels=trend_labels,
        trend_critical=trend_critical,
        trend_high=trend_high,
        trend_total=trend_total,
        source_dist=source_dist,
    )


@main_bp.route("/api/stats/live")
@login_required
def live_stats():
    """Server-Sent Events for real-time dashboard updates."""
    def event_stream():
        import json, time
        while True:
            try:
                stats = current_app.db.get_dashboard_stats()
                data = json.dumps({
                    "total_vulns": stats.get("total_vulns", 0),
                    "critical":    stats.get("critical_vulns", 0),
                    "open_tickets": stats.get("open_tickets", 0),
                    "mttr":        stats.get("mttr_hours", 0),
                })
                yield f"data: {data}\n\n"
            except Exception:
                yield "data: {}\n\n"
            time.sleep(10)

    from flask import Response, stream_with_context
    return Response(
        stream_with_context(event_stream()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
