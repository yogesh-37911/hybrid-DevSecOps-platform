"""
============================================================
config.py — Configuration Management
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
"""

import os
import secrets
from datetime import timedelta


class Config:
    """Base configuration class with security defaults."""

    # ── Application ──────────────────────────────────────────
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    APP_NAME = "HybridSecOps Platform"
    VERSION = "2.1.0"
    DEBUG = False
    TESTING = False

    # ── Database ──────────────────────────────────────────────
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    DATABASE_PATH = os.path.join(BASE_DIR, "database", "devsecops.db")
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{DATABASE_PATH}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # ── Session ───────────────────────────────────────────────
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    SESSION_COOKIE_SECURE = False  # True in production with HTTPS

    # ── CSRF ──────────────────────────────────────────────────
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # ── Rate Limiting ─────────────────────────────────────────
    RATELIMIT_DEFAULT = "200 per day;50 per hour"
    RATELIMIT_STORAGE_URL = "memory://"

    # ── File Upload ───────────────────────────────────────────
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024  # 100 MB
    ALLOWED_EXTENSIONS = {"zip", "tar", "gz", "py", "js", "java", "go", "rb", "php"}

    # ── Logging ───────────────────────────────────────────────
    LOG_LEVEL = "INFO"
    LOG_DIR = os.path.join(BASE_DIR, "logs")
    AUDIT_LOG = os.path.join(LOG_DIR, "audit.log")
    APP_LOG = os.path.join(LOG_DIR, "app.log")

    # ── AI/ML ─────────────────────────────────────────────────
    MODEL_DIR = os.path.join(BASE_DIR, "ai_risk_engine", "models")
    TRAINING_DATA_DIR = os.path.join(BASE_DIR, "ai_risk_engine", "training_data")
    MODEL_RETRAIN_THRESHOLD = 100       # retrain after N new labeled vulns

    # ── Security Scanning ─────────────────────────────────────
    SCAN_TIMEOUT = 300                  # seconds per tool
    MAX_CONCURRENT_SCANS = 3
    SAST_SEVERITY_THRESHOLD = "MEDIUM"  # minimum to report

    # ── CI/CD ─────────────────────────────────────────────────
    PIPELINE_RISK_THRESHOLD = 70        # block build above this score
    CRITICAL_COUNT_THRESHOLD = 0        # block if ANY critical vuln
    HIGH_COUNT_THRESHOLD = 5            # block if > N high vulns

    # ── Report Generation ─────────────────────────────────────
    REPORT_DIR = os.path.join(BASE_DIR, "reports", "generated")

    # ── Sample Repos ──────────────────────────────────────────
    SAMPLE_REPOS_DIR = os.path.join(BASE_DIR, "sample_repos")

    # ── Tool Paths ────────────────────────────────────────────
    BANDIT_PATH = "bandit"
    SEMGREP_PATH = "semgrep"
    TRIVY_PATH = "trivy"
    SAFETY_PATH = "safety"
    PIP_AUDIT_PATH = "pip-audit"

    # ── NVD / CVE ─────────────────────────────────────────────
    NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
    NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    # ── CVSS Score Bands ──────────────────────────────────────
    CVSS_CRITICAL = 9.0
    CVSS_HIGH = 7.0
    CVSS_MEDIUM = 4.0
    CVSS_LOW = 0.1

    # ── Severity Colors (for UI) ──────────────────────────────
    SEVERITY_COLORS = {
        "CRITICAL": "#ff2d55",
        "HIGH":     "#ff6b35",
        "MEDIUM":   "#ffd60a",
        "LOW":      "#30d158",
        "INFO":     "#64d2ff",
    }

    @staticmethod
    def init_app(app):
        """Initialize application-level directories."""
        os.makedirs(Config.LOG_DIR, exist_ok=True)
        os.makedirs(Config.MODEL_DIR, exist_ok=True)
        os.makedirs(Config.REPORT_DIR, exist_ok=True)
        os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
        os.makedirs(os.path.dirname(Config.DATABASE_PATH), exist_ok=True)


class DevelopmentConfig(Config):
    """Development-specific configuration."""
    DEBUG = True
    LOG_LEVEL = "DEBUG"
    SESSION_COOKIE_SECURE = False


class ProductionConfig(Config):
    """Production configuration with hardened security."""
    DEBUG = False
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    RATELIMIT_DEFAULT = "100 per day;20 per hour"


class TestingConfig(Config):
    """Testing configuration."""
    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


# Configuration registry
config = {
    "development": DevelopmentConfig,
    "production":  ProductionConfig,
    "testing":     TestingConfig,
    "default":     DevelopmentConfig,
}
