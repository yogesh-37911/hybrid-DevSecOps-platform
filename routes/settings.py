"""routes/settings.py — Settings blueprint."""
from flask import Blueprint, render_template, request, current_app, redirect, url_for, flash
from flask_login import login_required, current_user

settings_bp = Blueprint("settings_bp", __name__, url_prefix="/settings")

@settings_bp.route("/")
@login_required
def settings():
    db = current_app.db
    users = db.get_all_users() if current_user.is_admin() else []
    audit_logs = db.get_audit_logs(limit=50)
    config = {
        "RISK_THRESHOLD":   current_app.config.get("PIPELINE_RISK_THRESHOLD", 70),
        "CRITICAL_THRESH":  current_app.config.get("CRITICAL_COUNT_THRESHOLD", 0),
        "HIGH_THRESH":      current_app.config.get("HIGH_COUNT_THRESHOLD", 5),
        "SCAN_TIMEOUT":     current_app.config.get("SCAN_TIMEOUT", 300),
        "APP_NAME":         current_app.config.get("APP_NAME"),
        "VERSION":          current_app.config.get("VERSION"),
    }
    return render_template("settings.html", users=users, audit_logs=audit_logs, config=config)
