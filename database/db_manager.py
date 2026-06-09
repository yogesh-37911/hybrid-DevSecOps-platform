"""
============================================================
database/db_manager.py — Database Manager
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
Handles all SQLite database operations with connection pooling,
parameterized queries, and transactional safety.
"""

import os
import sqlite3
import json
import logging
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
import bcrypt
import secrets

logger = logging.getLogger(__name__)


class DatabaseManager:
    """Thread-safe SQLite database manager with full CRUD support."""

    def __init__(self, db_path: str, schema_path: str = None):
        self.db_path = db_path
        self.schema_path = schema_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._initialize_db()

    def _initialize_db(self):
        """Initialize database with schema if not exists."""
        try:
            with self.get_connection() as conn:
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("PRAGMA journal_mode = WAL")
                if self.schema_path and os.path.exists(self.schema_path):
                    with open(self.schema_path, "r") as f:
                        conn.executescript(f.read())
                    logger.info("Database initialized from schema.sql")
                else:
                    self._create_tables(conn)
        except Exception as e:
            logger.error(f"DB initialization error: {e}")
            raise

    @contextmanager
    def get_connection(self):
        """Context manager returning a dictionary-row SQLite connection."""
        conn = sqlite3.connect(
            self.db_path,
            timeout=30,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _create_tables(self, conn):
        """Inline table creation if schema file is missing."""
        schema = """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'engineer',
            is_active INTEGER NOT NULL DEFAULT 1,
            last_login TIMESTAMP,
            login_count INTEGER DEFAULT 0,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP,
            api_key TEXT UNIQUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS repositories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            repo_url TEXT,
            repo_type TEXT DEFAULT 'github',
            language TEXT,
            framework TEXT,
            is_critical INTEGER DEFAULT 0,
            risk_score REAL DEFAULT 0,
            owner_id INTEGER,
            team TEXT,
            last_scan_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repository_id INTEGER NOT NULL,
            scan_type TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            triggered_by TEXT DEFAULT 'manual',
            pipeline_run_id INTEGER,
            total_vulns INTEGER DEFAULT 0,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            low_count INTEGER DEFAULT 0,
            info_count INTEGER DEFAULT 0,
            risk_score REAL DEFAULT 0,
            duration_secs REAL,
            error_message TEXT,
            commit_hash TEXT,
            branch TEXT DEFAULT 'main',
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMP,
            FOREIGN KEY (repository_id) REFERENCES repositories(id)
        );
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            repository_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            vuln_type TEXT,
            source TEXT NOT NULL,
            severity TEXT NOT NULL,
            cvss_score REAL DEFAULT 0,
            cwe_id TEXT,
            cve_id TEXT,
            owasp_category TEXT,
            file_path TEXT,
            line_number INTEGER,
            code_snippet TEXT,
            endpoint TEXT,
            parameter TEXT,
            payload TEXT,
            tool_name TEXT,
            tool_confidence TEXT,
            is_false_positive INTEGER DEFAULT 0,
            is_duplicate INTEGER DEFAULT 0,
            duplicate_of INTEGER,
            correlation_id TEXT,
            ai_risk_score REAL DEFAULT 0,
            ai_exploit_prob REAL DEFAULT 0,
            ai_confidence REAL DEFAULT 0,
            exploitability TEXT DEFAULT 'UNKNOWN',
            is_runtime_confirmed INTEGER DEFAULT 0,
            remediation_effort TEXT DEFAULT 'MEDIUM',
            remediation_notes TEXT,
            status TEXT DEFAULT 'open',
            assigned_to INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            resolved_at TIMESTAMP,
            FOREIGN KEY (scan_id) REFERENCES scans(id),
            FOREIGN KEY (repository_id) REFERENCES repositories(id)
        );
        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            scanner TEXT NOT NULL,
            raw_output TEXT,
            parsed_count INTEGER DEFAULT 0,
            status TEXT DEFAULT 'pending',
            error_log TEXT,
            execution_time REAL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        );
        CREATE TABLE IF NOT EXISTS dependencies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repository_id INTEGER NOT NULL,
            scan_id INTEGER,
            package_name TEXT NOT NULL,
            version TEXT,
            latest_version TEXT,
            package_manager TEXT DEFAULT 'pip',
            is_direct INTEGER DEFAULT 1,
            is_vulnerable INTEGER DEFAULT 0,
            cve_count INTEGER DEFAULT 0,
            license TEXT,
            risk_level TEXT DEFAULT 'UNKNOWN',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (repository_id) REFERENCES repositories(id)
        );
        CREATE TABLE IF NOT EXISTS remediation_tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vulnerability_id INTEGER NOT NULL,
            ticket_ref TEXT UNIQUE,
            title TEXT NOT NULL,
            description TEXT,
            severity TEXT NOT NULL,
            priority INTEGER DEFAULT 3,
            status TEXT DEFAULT 'open',
            assigned_to INTEGER,
            fix_recommendation TEXT,
            fix_code_example TEXT,
            ref_links TEXT,
            estimated_hours REAL DEFAULT 2,
            due_date TIMESTAMP,
            resolution_notes TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            closed_at TIMESTAMP,
            FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id)
        );
        CREATE TABLE IF NOT EXISTS ci_pipeline_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repository_id INTEGER NOT NULL,
            pipeline_type TEXT NOT NULL,
            pipeline_name TEXT,
            run_number INTEGER,
            branch TEXT DEFAULT 'main',
            commit_hash TEXT,
            commit_msg TEXT,
            triggered_by TEXT,
            status TEXT DEFAULT 'pending',
            risk_score REAL DEFAULT 0,
            security_gate TEXT DEFAULT 'pending',
            gate_reason TEXT,
            scan_id INTEGER,
            vuln_summary TEXT,
            duration_secs REAL,
            started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            completed_at TIMESTAMP,
            FOREIGN KEY (repository_id) REFERENCES repositories(id)
        );
        CREATE TABLE IF NOT EXISTS security_metrics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repository_id INTEGER,
            metric_type TEXT NOT NULL,
            metric_value REAL NOT NULL,
            metric_detail TEXT,
            recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (repository_id) REFERENCES repositories(id)
        );
        CREATE TABLE IF NOT EXISTS sbom_components (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repository_id INTEGER NOT NULL,
            scan_id INTEGER,
            component_name TEXT NOT NULL,
            version TEXT,
            purl TEXT,
            type TEXT DEFAULT 'library',
            supplier TEXT,
            license TEXT,
            is_vulnerable INTEGER DEFAULT 0,
            cve_count INTEGER DEFAULT 0,
            cve_ids TEXT,
            cvss_max REAL DEFAULT 0,
            is_transitive INTEGER DEFAULT 0,
            parent_package TEXT,
            reachability TEXT DEFAULT 'UNKNOWN',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (repository_id) REFERENCES repositories(id)
        );
        CREATE TABLE IF NOT EXISTS runtime_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT DEFAULT 'MEDIUM',
            source_function TEXT,
            sink_function TEXT,
            taint_path TEXT,
            request_method TEXT,
            request_url TEXT,
            request_params TEXT,
            response_code INTEGER,
            is_exploitable INTEGER DEFAULT 0,
            code_location TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            resource TEXT,
            resource_id INTEGER,
            details TEXT,
            ip_address TEXT,
            user_agent TEXT,
            status TEXT DEFAULT 'success',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
        conn.executescript(schema)


    # ── User Operations ───────────────────────────────────────

    def get_user_by_username(self, username: str) -> Optional[Dict]:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ? AND is_active = 1", (username,)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> Optional[Dict]:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return dict(row) if row else None

    def create_user(self, username: str, email: str, password: str, role: str = "engineer") -> int:
        pwd_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        api_key = secrets.token_urlsafe(32)
        with self.get_connection() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, email, password_hash, role, api_key) VALUES (?,?,?,?,?)",
                (username, email, pwd_hash, role, api_key)
            )
            return cur.lastrowid

    def update_user_login(self, user_id: int):
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE users SET last_login=CURRENT_TIMESTAMP, login_count=login_count+1, failed_attempts=0 WHERE id=?",
                (user_id,)
            )

    def get_all_users(self) -> List[Dict]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT id,username,email,role,is_active,last_login,login_count,created_at FROM users"
            ).fetchall()
            return [dict(r) for r in rows]

    # ── Repository Operations ─────────────────────────────────

    def create_repository(self, data: Dict) -> int:
        with self.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO repositories (name, description, repo_url, repo_type, language, framework,
                   is_critical, owner_id, team)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (data["name"], data.get("description"), data.get("repo_url"),
                 data.get("repo_type", "github"), data.get("language"),
                 data.get("framework"), data.get("is_critical", 0),
                 data.get("owner_id"), data.get("team"))
            )
            return cur.lastrowid

    def get_all_repositories(self) -> List[Dict]:
        with self.get_connection() as conn:
            rows = conn.execute(
                """SELECT r.*, u.username as owner_name,
                   (SELECT COUNT(*) FROM scans s WHERE s.repository_id = r.id) as scan_count,
                   (SELECT COUNT(*) FROM vulnerabilities v WHERE v.repository_id=r.id AND v.severity='CRITICAL' AND v.is_duplicate=0 AND v.status='open') as critical_count,
                   (SELECT COUNT(*) FROM vulnerabilities v WHERE v.repository_id=r.id AND v.severity='HIGH'     AND v.is_duplicate=0 AND v.status='open') as high_count,
                   (SELECT COUNT(*) FROM vulnerabilities v WHERE v.repository_id=r.id AND v.severity='MEDIUM'   AND v.is_duplicate=0 AND v.status='open') as medium_count,
                   (SELECT COUNT(*) FROM vulnerabilities v WHERE v.repository_id=r.id AND v.severity='LOW'      AND v.is_duplicate=0 AND v.status='open') as low_count
                   FROM repositories r LEFT JOIN users u ON r.owner_id = u.id
                   ORDER BY r.risk_score DESC, r.created_at DESC"""
            ).fetchall()
            return [dict(r) for r in rows]

    def get_repository(self, repo_id: int) -> Optional[Dict]:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM repositories WHERE id=?", (repo_id,)).fetchone()
            return dict(row) if row else None

    def update_repository_risk(self, repo_id: int, risk_score: float):
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE repositories SET risk_score=?, last_scan_at=CURRENT_TIMESTAMP WHERE id=?",
                (risk_score, repo_id)
            )

    # ── Scan Operations ───────────────────────────────────────

    def create_scan(self, repo_id: int, scan_type: str, triggered_by: str = "manual",
                    branch: str = "main", commit_hash: str = None) -> int:
        with self.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO scans (repository_id, scan_type, status, triggered_by, branch, commit_hash)
                   VALUES (?,?,?,?,?,?)""",
                (repo_id, scan_type, "running", triggered_by, branch, commit_hash)
            )
            return cur.lastrowid

    def update_scan(self, scan_id: int, data: Dict):
        fields = ", ".join(f"{k}=?" for k in data.keys())
        values = list(data.values()) + [scan_id]
        with self.get_connection() as conn:
            conn.execute(f"UPDATE scans SET {fields} WHERE id=?", values)

    def get_scan(self, scan_id: int) -> Optional[Dict]:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            return dict(row) if row else None

    def get_recent_scans(self, limit: int = 20, repo_id: int = None) -> List[Dict]:
        with self.get_connection() as conn:
            if repo_id:
                rows = conn.execute(
                    "SELECT s.*, r.name as repo_name FROM scans s JOIN repositories r ON s.repository_id=r.id WHERE s.repository_id=? ORDER BY s.started_at DESC LIMIT ?",
                    (repo_id, limit)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT s.*, r.name as repo_name FROM scans s JOIN repositories r ON s.repository_id=r.id ORDER BY s.started_at DESC LIMIT ?",
                    (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    # ── Vulnerability Operations ──────────────────────────────

    def save_vulnerability(self, data: Dict) -> int:
        with self.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO vulnerabilities
                   (scan_id, repository_id, title, description, vuln_type, source, severity,
                    cvss_score, cwe_id, cve_id, owasp_category, file_path, line_number, code_snippet,
                    endpoint, parameter, payload, tool_name, tool_confidence, correlation_id,
                    ai_risk_score, ai_exploit_prob, ai_confidence, exploitability,
                    is_runtime_confirmed, remediation_effort, remediation_notes)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (data.get("scan_id"), data.get("repository_id"), data.get("title"),
                 data.get("description"), data.get("vuln_type"), data.get("source"),
                 data.get("severity"), data.get("cvss_score", 0), data.get("cwe_id"),
                 data.get("cve_id"), data.get("owasp_category"), data.get("file_path"),
                 data.get("line_number"), data.get("code_snippet"), data.get("endpoint"),
                 data.get("parameter"), data.get("payload"), data.get("tool_name"),
                 data.get("tool_confidence"), data.get("correlation_id"),
                 data.get("ai_risk_score", 0), data.get("ai_exploit_prob", 0),
                 data.get("ai_confidence", 0), data.get("exploitability", "UNKNOWN"),
                 data.get("is_runtime_confirmed", 0), data.get("remediation_effort", "MEDIUM"),
                 data.get("remediation_notes"))
            )
            return cur.lastrowid

    def get_vulnerabilities(self, scan_id: int = None, repo_id: int = None,
                            severity: str = None, status: str = None,
                            source: str = None, limit: int = 500) -> List[Dict]:
        conditions = ["is_duplicate = 0"]
        params = []
        if scan_id:
            conditions.append("scan_id = ?")
            params.append(scan_id)
        if repo_id:
            conditions.append("repository_id = ?")
            params.append(repo_id)
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if status:
            conditions.append("status = ?")
            params.append(status)
        if source:
            conditions.append("source = ?")
            params.append(source)
        where = " AND ".join(conditions)
        params.append(limit)
        with self.get_connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM vulnerabilities WHERE {where} ORDER BY ai_risk_score DESC LIMIT ?",
                params
            ).fetchall()
            return [dict(r) for r in rows]

    def update_vulnerability_ai_scores(self, vuln_id: int, risk_score: float,
                                        exploit_prob: float, confidence: float,
                                        exploitability: str):
        with self.get_connection() as conn:
            conn.execute(
                """UPDATE vulnerabilities
                   SET ai_risk_score=?, ai_exploit_prob=?, ai_confidence=?, exploitability=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE id=?""",
                (risk_score, exploit_prob, confidence, exploitability, vuln_id)
            )

    def mark_duplicate(self, vuln_id: int, duplicate_of: int, correlation_id: str):
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE vulnerabilities SET is_duplicate=1, duplicate_of=?, correlation_id=? WHERE id=?",
                (duplicate_of, correlation_id, vuln_id)
            )

    def get_vuln_stats(self, repo_id: int = None, scan_id: int = None) -> Dict:
        conditions = ["is_duplicate = 0", "is_false_positive = 0"]
        params = []
        if repo_id:
            conditions.append("repository_id = ?")
            params.append(repo_id)
        if scan_id:
            conditions.append("scan_id = ?")
            params.append(scan_id)
        where = " AND ".join(conditions)
        with self.get_connection() as conn:
            stats = conn.execute(
                f"""SELECT
                    COUNT(*) as total,
                    COALESCE(SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END), 0) as critical,
                    COALESCE(SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END), 0) as high,
                    COALESCE(SUM(CASE WHEN severity='MEDIUM' THEN 1 ELSE 0 END), 0) as medium,
                    COALESCE(SUM(CASE WHEN severity='LOW' THEN 1 ELSE 0 END), 0) as low,
                    COALESCE(SUM(CASE WHEN severity='INFO' THEN 1 ELSE 0 END), 0) as info,
                    COALESCE(SUM(CASE WHEN source='SAST' THEN 1 ELSE 0 END), 0) as sast_count,
                    COALESCE(SUM(CASE WHEN source='DAST' THEN 1 ELSE 0 END), 0) as dast_count,
                    COALESCE(SUM(CASE WHEN source='SCA' THEN 1 ELSE 0 END), 0) as sca_count,
                    COALESCE(SUM(CASE WHEN source='IAST' THEN 1 ELSE 0 END), 0) as iast_count,
                    COALESCE(SUM(CASE WHEN status='open' THEN 1 ELSE 0 END), 0) as open_count,
                    COALESCE(SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END), 0) as resolved_count,
                    COALESCE(AVG(ai_risk_score), 0.0) as avg_risk_score,
                    COALESCE(MAX(ai_risk_score), 0.0) as max_risk_score
                FROM vulnerabilities WHERE {where}""",
                params
            ).fetchone()
            return dict(stats) if stats else {}

    # ── Dashboard Stats ────────────────────────────────────────

    def get_dashboard_stats(self) -> Dict:
        with self.get_connection() as conn:
            total_repos = conn.execute("SELECT COUNT(*) FROM repositories").fetchone()[0]
            total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            total_vulns = conn.execute(
                "SELECT COUNT(*) FROM vulnerabilities WHERE is_duplicate=0 AND is_false_positive=0"
            ).fetchone()[0]
            critical_vulns = conn.execute(
                "SELECT COUNT(*) FROM vulnerabilities WHERE severity='CRITICAL' AND is_duplicate=0 AND status='open'"
            ).fetchone()[0]
            high_vulns = conn.execute(
                "SELECT COUNT(*) FROM vulnerabilities WHERE severity='HIGH' AND is_duplicate=0 AND status='open'"
            ).fetchone()[0]
            open_tickets = conn.execute(
                "SELECT COUNT(*) FROM remediation_tickets WHERE status='open'"
            ).fetchone()[0]
            in_progress_tickets = conn.execute(
                "SELECT COUNT(*) FROM remediation_tickets WHERE status='in_progress'"
            ).fetchone()[0]
            recent_pipeline = conn.execute(
                "SELECT COUNT(*) FROM ci_pipeline_runs WHERE started_at >= datetime('now', '-7 days')"
            ).fetchone()[0]
            avg_risk_row = conn.execute(
                "SELECT AVG(ai_risk_score) FROM vulnerabilities WHERE is_duplicate=0 AND is_false_positive=0 AND status='open'"
            ).fetchone()
            avg_risk_score = round((avg_risk_row[0] or 0) * 100, 1)

            # MTTR: average hours from created to resolved
            mttr_row = conn.execute(
                """SELECT AVG((julianday(resolved_at) - julianday(created_at)) * 24)
                   FROM vulnerabilities WHERE status='resolved' AND resolved_at IS NOT NULL"""
            ).fetchone()
            mttr = round(mttr_row[0] or 0, 1)

            vuln_by_source = conn.execute(
                """SELECT source, COUNT(*) as count FROM vulnerabilities
                   WHERE is_duplicate=0 AND is_false_positive=0 GROUP BY source"""
            ).fetchall()

            trend_data = conn.execute(
                """SELECT DATE(started_at) as day,
                   SUM(critical_count) as critical, SUM(high_count) as high,
                   SUM(medium_count) as medium, SUM(total_vulns) as total
                   FROM scans WHERE started_at >= datetime('now', '-30 days') AND status='completed'
                   GROUP BY DATE(started_at) ORDER BY day"""
            ).fetchall()

            # OWASP Top 10 counts
            owasp_counts = {}
            for i, code in enumerate(['A01','A02','A03','A04','A05','A06','A07','A08','A09','A10'], 1):
                row = conn.execute(
                    "SELECT COUNT(*) FROM vulnerabilities WHERE owasp_category LIKE ? AND is_duplicate=0",
                    (f"%{code}%",)
                ).fetchone()
                owasp_counts[f"owasp_{code.lower()}"] = row[0] if row else 0

            # Flatten source counts
            source_map = {r["source"]: r["count"] for r in vuln_by_source}

            return {
                "total_repos":         total_repos,
                "total_scans":         total_scans,
                "total_vulns":         total_vulns,
                "critical_vulns":      critical_vulns,
                "high_vulns":          high_vulns,
                "open_tickets":        open_tickets,
                "in_progress_tickets": in_progress_tickets,
                "pipeline_runs_week":  recent_pipeline,
                "avg_risk_score":      avg_risk_score,
                "mttr_hours":          mttr,
                "vuln_by_source":      [dict(r) for r in vuln_by_source],
                "trend_data":          [dict(r) for r in trend_data],
                "sast_count":          source_map.get("SAST", 0),
                "dast_count":          source_map.get("DAST", 0),
                "sca_count":           source_map.get("SCA", 0),
                "iast_count":          source_map.get("IAST", 0),
                **owasp_counts,
            }

    # ── Remediation Tickets ───────────────────────────────────

    def create_ticket(self, data: Dict) -> int:
        ticket_ref = f"SEC-{secrets.token_hex(3).upper()}"
        with self.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO remediation_tickets
                   (vulnerability_id, ticket_ref, title, description, severity, priority,
                    fix_recommendation, fix_code_example, ref_links, estimated_hours, due_date)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (data["vulnerability_id"], ticket_ref, data["title"], data.get("description"),
                 data["severity"], data.get("priority", 3), data.get("fix_recommendation"),
                 data.get("fix_code_example"), data.get("references"),
                 data.get("estimated_hours", 2), data.get("due_date"))
            )
            return cur.lastrowid

    def get_tickets(self, status: str = None, severity: str = None, limit: int = 100) -> List[Dict]:
        conditions = []
        params = []
        if status:
            conditions.append("rt.status = ?")
            params.append(status)
        if severity:
            conditions.append("rt.severity = ?")
            params.append(severity)
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.append(limit)
        with self.get_connection() as conn:
            rows = conn.execute(
                f"""SELECT rt.*, v.title as vuln_title, v.file_path, v.cwe_id
                    FROM remediation_tickets rt
                    JOIN vulnerabilities v ON rt.vulnerability_id = v.id
                    {where} ORDER BY rt.priority ASC, rt.created_at DESC LIMIT ?""",
                params
            ).fetchall()
            return [dict(r) for r in rows]

    # ── CI/CD Pipeline ────────────────────────────────────────

    def create_pipeline_run(self, data: Dict) -> int:
        with self.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO ci_pipeline_runs
                   (repository_id, pipeline_type, pipeline_name, branch, commit_hash,
                    commit_msg, triggered_by, run_number)
                   VALUES (?,?,?,?,?,?,?,
                   (SELECT COALESCE(MAX(run_number),0)+1 FROM ci_pipeline_runs WHERE repository_id=?))""",
                (data["repository_id"], data["pipeline_type"], data.get("pipeline_name"),
                 data.get("branch", "main"), data.get("commit_hash"), data.get("commit_msg"),
                 data.get("triggered_by"), data["repository_id"])
            )
            return cur.lastrowid

    def update_pipeline_run(self, run_id: int, data: Dict):
        fields = ", ".join(f"{k}=?" for k in data.keys())
        values = list(data.values()) + [run_id]
        with self.get_connection() as conn:
            conn.execute(f"UPDATE ci_pipeline_runs SET {fields} WHERE id=?", values)

    def get_pipeline_runs(self, repo_id: int = None, limit: int = 50) -> List[Dict]:
        with self.get_connection() as conn:
            if repo_id:
                rows = conn.execute(
                    "SELECT pr.*, r.name as repo_name FROM ci_pipeline_runs pr JOIN repositories r ON pr.repository_id=r.id WHERE pr.repository_id=? ORDER BY pr.started_at DESC LIMIT ?",
                    (repo_id, limit)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT pr.*, r.name as repo_name FROM ci_pipeline_runs pr JOIN repositories r ON pr.repository_id=r.id ORDER BY pr.started_at DESC LIMIT ?",
                    (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    # ── SBOM ──────────────────────────────────────────────────

    def save_sbom_component(self, data: Dict) -> int:
        with self.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO sbom_components
                   (repository_id, scan_id, component_name, version, purl, type, supplier,
                    license, is_vulnerable, cve_count, cve_ids, cvss_max, is_transitive, parent_package)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (data["repository_id"], data.get("scan_id"), data["component_name"],
                 data.get("version"), data.get("purl"), data.get("type", "library"),
                 data.get("supplier"), data.get("license"), data.get("is_vulnerable", 0),
                 data.get("cve_count", 0), data.get("cve_ids"), data.get("cvss_max", 0),
                 data.get("is_transitive", 0), data.get("parent_package"))
            )
            return cur.lastrowid

    def get_sbom_components(self, repo_id: int, scan_id: int = None) -> List[Dict]:
        with self.get_connection() as conn:
            if scan_id:
                rows = conn.execute(
                    "SELECT * FROM sbom_components WHERE repository_id=? AND scan_id=? ORDER BY is_vulnerable DESC, cvss_max DESC",
                    (repo_id, scan_id)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM sbom_components WHERE repository_id=? ORDER BY is_vulnerable DESC, cvss_max DESC",
                    (repo_id,)
                ).fetchall()
            return [dict(r) for r in rows]

    # ── Security Metrics ──────────────────────────────────────

    def record_metric(self, metric_type: str, value: float,
                      repo_id: int = None, detail: Dict = None):
        with self.get_connection() as conn:
            conn.execute(
                "INSERT INTO security_metrics (repository_id, metric_type, metric_value, metric_detail) VALUES (?,?,?,?)",
                (repo_id, metric_type, value, json.dumps(detail) if detail else None)
            )

    def get_metrics(self, metric_type: str, repo_id: int = None, days: int = 30) -> List[Dict]:
        with self.get_connection() as conn:
            if repo_id:
                rows = conn.execute(
                    "SELECT * FROM security_metrics WHERE metric_type=? AND repository_id=? AND recorded_at >= datetime('now', ?) ORDER BY recorded_at",
                    (metric_type, repo_id, f"-{days} days")
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM security_metrics WHERE metric_type=? AND recorded_at >= datetime('now', ?) ORDER BY recorded_at",
                    (metric_type, f"-{days} days")
                ).fetchall()
            return [dict(r) for r in rows]

    # ── Audit Logging ─────────────────────────────────────────

    def log_audit(self, user_id: int, username: str, action: str,
                  resource: str = None, resource_id: int = None,
                  details: Dict = None, ip: str = None, ua: str = None):
        with self.get_connection() as conn:
            conn.execute(
                """INSERT INTO audit_logs (user_id, username, action, resource, resource_id,
                   details, ip_address, user_agent) VALUES (?,?,?,?,?,?,?,?)""",
                (user_id, username, action, resource, resource_id,
                 json.dumps(details) if details else None, ip, ua)
            )

    def get_audit_logs(self, limit: int = 100) -> List[Dict]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ── Runtime Events ────────────────────────────────────────

    def save_runtime_event(self, data: Dict) -> int:
        with self.get_connection() as conn:
            cur = conn.execute(
                """INSERT INTO runtime_events
                   (scan_id, event_type, severity, source_function, sink_function,
                    taint_path, request_method, request_url, request_params,
                    response_code, is_exploitable, code_location)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (data["scan_id"], data["event_type"], data.get("severity", "MEDIUM"),
                 data.get("source_function"), data.get("sink_function"),
                 json.dumps(data.get("taint_path", [])), data.get("request_method"),
                 data.get("request_url"), data.get("request_params"),
                 data.get("response_code"), data.get("is_exploitable", 0),
                 data.get("code_location"))
            )
            return cur.lastrowid

    def get_runtime_events(self, scan_id: int) -> List[Dict]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM runtime_events WHERE scan_id=? ORDER BY timestamp DESC",
                (scan_id,)
            ).fetchall()
            return [dict(r) for r in rows]
