"""
============================================================
app.py — Main Flask Application
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
Enterprise DevSecOps Platform — Flask Backend
Implements RBAC, CSRF protection, rate limiting, audit logging.
============================================================
"""

import os
import sys
import json
import time
import logging
import bcrypt
from datetime import datetime
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    jsonify, session, flash, send_file, Response, stream_with_context
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from flask_wtf.csrf import CSRFProtect

# ── Local Imports ─────────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))
from config import config as config_registry
from database.db_manager import DatabaseManager
from pipeline_runner import PipelineRunner
from ai_risk_engine import AIRiskEngine
from ci_cd import PipelineEngine
from reports import ReportGenerator

# ── Logging Setup ─────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)

# ── Application Factory ───────────────────────────────────
def create_app(env: str = "development") -> Flask:
    app = Flask(__name__)

    # Load config
    cfg_class = config_registry.get(env, config_registry["default"])
    app.config.from_object(cfg_class)
    cfg_class.init_app(app)

    # File logging
    os.makedirs(app.config["LOG_DIR"], exist_ok=True)
    file_handler = logging.FileHandler(app.config["APP_LOG"])
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    ))
    app.logger.addHandler(file_handler)

    # ── Extensions ────────────────────────────────────────
    csrf = CSRFProtect(app)

    # ── Database ──────────────────────────────────────────
    schema_path = os.path.join(os.path.dirname(__file__), "schema.sql")
    db = DatabaseManager(app.config["DATABASE_PATH"], schema_path)
    app.db = db

    # ── Pipeline Runner ───────────────────────────────────
    runner = PipelineRunner(db, app.config)
    app.runner = runner
    app.ai = AIRiskEngine(app.config.get("MODEL_DIR"))
    app.pipeline_engine = PipelineEngine(app.config)
    app.report_gen = ReportGenerator(db)

    # ── Flask-Login ───────────────────────────────────────
    login_manager = LoginManager(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to access the SecOps platform."
    login_manager.login_message_category = "warning"

    class User(UserMixin):
        def __init__(self, data: dict):
            self.id = data["id"]
            self.username = data["username"]
            self.email = data["email"]
            self.role = data["role"]

        def is_admin(self):
            return self.role == "admin"

        def is_engineer(self):
            return self.role in ("admin", "engineer")

    @login_manager.user_loader
    def load_user(user_id):
        data = db.get_user_by_id(int(user_id))
        return User(data) if data else None

    app.User = User

    # ── Rate Limiting (manual, no Redis needed) ───────────
    _rate_buckets = {}

    def rate_limit(max_requests: int = 30, window: int = 60):
        """Simple in-memory rate limiter decorator."""
        def decorator(f):
            @wraps(f)
            def wrapper(*args, **kwargs):
                ip = request.remote_addr or "unknown"
                key = f"{ip}:{f.__name__}"
                now = time.time()
                bucket = _rate_buckets.get(key, {"count": 0, "reset": now + window})
                if now > bucket["reset"]:
                    bucket = {"count": 0, "reset": now + window}
                bucket["count"] += 1
                _rate_buckets[key] = bucket
                if bucket["count"] > max_requests:
                    return jsonify({"error": "Rate limit exceeded"}), 429
                return f(*args, **kwargs)
            return wrapper
        return decorator

    app.rate_limit = rate_limit

    # ── RBAC Decorator ────────────────────────────────────
    def admin_required(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated or not current_user.is_admin():
                flash("Admin access required.", "danger")
                return redirect(url_for("main.dashboard"))
            return f(*args, **kwargs)
        return wrapper

    def engineer_required(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated or not current_user.is_engineer():
                flash("Engineer access required.", "danger")
                return redirect(url_for("main.dashboard"))
            return f(*args, **kwargs)
        return wrapper

    app.admin_required = admin_required
    app.engineer_required = engineer_required

    # ── Audit Logging Helper ──────────────────────────────
    def audit_log(action: str, resource: str = None, resource_id: int = None, details: dict = None):
        try:
            uid = current_user.id if current_user.is_authenticated else 0
            uname = current_user.username if current_user.is_authenticated else "anonymous"
            db.log_audit(uid, uname, action, resource, resource_id, details,
                        request.remote_addr, request.headers.get("User-Agent", "")[:200])
        except Exception:
            pass

    app.audit_log = audit_log

    # ── Register Blueprints ───────────────────────────────
    from routes.auth import auth_bp
    from routes.main import main_bp
    from routes.api import api_bp
    from routes.repositories import repos_bp
    from routes.vulnerabilities import vulns_bp
    from routes.remediation import rem_bp
    from routes.cicd import cicd_bp
    from routes.sbom import sbom_bp
    from routes.analytics import analytics_bp
    from routes.settings import settings_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(repos_bp)
    app.register_blueprint(vulns_bp)
    app.register_blueprint(rem_bp)
    app.register_blueprint(cicd_bp)
    app.register_blueprint(sbom_bp)
    app.register_blueprint(analytics_bp)
    app.register_blueprint(settings_bp)

    # ── Context Processors ────────────────────────────────
    @app.context_processor
    def inject_globals():
        stats = {}
        if current_user.is_authenticated:
            try:
                stats = db.get_dashboard_stats()
            except Exception:
                pass
        return {
            "app_name": app.config["APP_NAME"],
            "version":  app.config["VERSION"],
            "stats":    stats,
            "now":      datetime.utcnow(),
        }

    # ── Jinja2 Filters ────────────────────────────────────
    import json as _json

    @app.template_filter("from_json")
    def from_json_filter(value):
        """Parse a JSON string in templates."""
        if not value:
            return {}
        try:
            return _json.loads(value)
        except Exception:
            return {}

    # ── Error Handlers ────────────────────────────────────
    @app.errorhandler(404)
    def not_found(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found", "code": 404}), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(403)
    def forbidden(e):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Forbidden", "code": 403}), 403
        return render_template("errors/404.html"), 403

    @app.errorhandler(500)
    def server_error(e):
        logger.error(f"500 error: {e}")
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error", "code": 500}), 500
        return render_template("errors/500.html"), 500

    @app.errorhandler(429)
    def rate_limited(e):
        return jsonify({"error": "Rate limit exceeded. Try again later."}), 429

    # ── Security Headers Middleware ───────────────────────
    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=()"
        if not app.debug:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    # ── Health Check ──────────────────────────────────────
    @app.route("/health")
    def health():
        return jsonify({
            "status": "healthy",
            "app": app.config["APP_NAME"],
            "version": app.config["VERSION"],
            "timestamp": datetime.utcnow().isoformat(),
        })

    logger.info(f"HybridSecOps Platform v{app.config['VERSION']} initialized [{env}]")
    return app


# ── Application Entry Point ───────────────────────────────
if __name__ == "__main__":
    env = os.environ.get("FLASK_ENV", "development")
    application = create_app(env)
    application.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=(env == "development"),
        use_reloader=False,  # Avoid double-loading ML model
        threaded=True,
    )
