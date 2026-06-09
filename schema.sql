-- ============================================================
-- schema.sql — Database Schema
-- Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
-- SQLite Database Schema v2.1
-- ============================================================

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- ── Users & Authentication ────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'engineer',  -- admin | engineer | viewer
    is_active       INTEGER NOT NULL DEFAULT 1,
    last_login      TIMESTAMP,
    login_count     INTEGER DEFAULT 0,
    failed_attempts INTEGER DEFAULT 0,
    locked_until    TIMESTAMP,
    api_key         TEXT UNIQUE,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ── Repositories ──────────────────────────────────────────
CREATE TABLE IF NOT EXISTS repositories (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL,
    description     TEXT,
    repo_url        TEXT,
    repo_type       TEXT DEFAULT 'github',   -- github | gitlab | local
    language        TEXT,
    framework       TEXT,
    is_critical     INTEGER DEFAULT 0,        -- business-critical flag
    risk_score      REAL DEFAULT 0,
    owner_id        INTEGER,
    team            TEXT,
    last_scan_at    TIMESTAMP,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_id) REFERENCES users(id)
);

-- ── Scan Sessions ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id   INTEGER NOT NULL,
    scan_type       TEXT NOT NULL,    -- full | sast | dast | sca | iast | quick
    status          TEXT DEFAULT 'pending',  -- pending | running | completed | failed
    triggered_by    TEXT DEFAULT 'manual',   -- manual | ci_push | scheduled | api
    pipeline_run_id INTEGER,
    total_vulns     INTEGER DEFAULT 0,
    critical_count  INTEGER DEFAULT 0,
    high_count      INTEGER DEFAULT 0,
    medium_count    INTEGER DEFAULT 0,
    low_count       INTEGER DEFAULT 0,
    info_count      INTEGER DEFAULT 0,
    risk_score      REAL DEFAULT 0,
    duration_secs   REAL,
    error_message   TEXT,
    commit_hash     TEXT,
    branch          TEXT DEFAULT 'main',
    started_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at    TIMESTAMP,
    FOREIGN KEY (repository_id) REFERENCES repositories(id)
);

-- ── Vulnerabilities ───────────────────────────────────────
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id             INTEGER NOT NULL,
    repository_id       INTEGER NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT,
    vuln_type           TEXT,           -- sqli | xss | ssrf | idor | etc.
    source              TEXT NOT NULL,  -- SAST | DAST | SCA | IAST
    severity            TEXT NOT NULL,  -- CRITICAL | HIGH | MEDIUM | LOW | INFO
    cvss_score          REAL DEFAULT 0,
    cwe_id              TEXT,           -- CWE-89, CWE-79, etc.
    cve_id              TEXT,           -- CVE-2024-XXXX
    owasp_category      TEXT,           -- A1-A10
    file_path           TEXT,
    line_number         INTEGER,
    code_snippet        TEXT,
    endpoint            TEXT,           -- for DAST findings
    parameter           TEXT,
    payload             TEXT,
    tool_name           TEXT,
    tool_confidence     TEXT,
    is_false_positive   INTEGER DEFAULT 0,
    is_duplicate        INTEGER DEFAULT 0,
    duplicate_of        INTEGER,
    correlation_id      TEXT,           -- UUID linking cross-source same vuln
    ai_risk_score       REAL DEFAULT 0, -- ML-computed risk score
    ai_exploit_prob     REAL DEFAULT 0, -- AI exploit probability 0-1
    ai_confidence       REAL DEFAULT 0, -- model confidence
    exploitability      TEXT DEFAULT 'UNKNOWN',  -- CONFIRMED | LIKELY | POSSIBLE | UNLIKELY
    is_runtime_confirmed INTEGER DEFAULT 0,
    remediation_effort  TEXT DEFAULT 'MEDIUM',  -- LOW | MEDIUM | HIGH
    remediation_notes   TEXT,
    status              TEXT DEFAULT 'open',  -- open | in_progress | resolved | accepted
    assigned_to         INTEGER,
    created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at         TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (repository_id) REFERENCES repositories(id),
    FOREIGN KEY (assigned_to) REFERENCES users(id)
);

-- ── Scan Results (raw scanner output) ────────────────────
CREATE TABLE IF NOT EXISTS scan_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL,
    scanner         TEXT NOT NULL,  -- bandit | semgrep | zap | trivy | safety
    raw_output      TEXT,           -- JSON raw output from tool
    parsed_count    INTEGER DEFAULT 0,
    status          TEXT DEFAULT 'pending',
    error_log       TEXT,
    execution_time  REAL,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

-- ── Dependencies / Packages ──────────────────────────────
CREATE TABLE IF NOT EXISTS dependencies (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id   INTEGER NOT NULL,
    scan_id         INTEGER,
    package_name    TEXT NOT NULL,
    version         TEXT,
    latest_version  TEXT,
    package_manager TEXT DEFAULT 'pip',  -- pip | npm | maven | gradle
    is_direct       INTEGER DEFAULT 1,
    is_vulnerable   INTEGER DEFAULT 0,
    cve_count       INTEGER DEFAULT 0,
    license         TEXT,
    risk_level      TEXT DEFAULT 'UNKNOWN',
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (repository_id) REFERENCES repositories(id)
);

-- ── Remediation Tickets ───────────────────────────────────
CREATE TABLE IF NOT EXISTS remediation_tickets (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    vulnerability_id    INTEGER NOT NULL,
    ticket_ref          TEXT UNIQUE,  -- AUTO-XXXXX
    title               TEXT NOT NULL,
    description         TEXT,
    severity            TEXT NOT NULL,
    priority            INTEGER DEFAULT 3,  -- 1=critical, 2=high, 3=medium, 4=low
    status              TEXT DEFAULT 'open',  -- open | in_progress | review | closed
    assigned_to         INTEGER,
    fix_recommendation  TEXT,
    fix_code_example    TEXT,
    ref_links           TEXT,           -- JSON array of OWASP/CWE links
    estimated_hours     REAL DEFAULT 2,
    due_date            TIMESTAMP,
    resolution_notes    TEXT,
    created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    closed_at           TIMESTAMP,
    FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id),
    FOREIGN KEY (assigned_to) REFERENCES users(id)
);

-- ── CI/CD Pipeline Runs ───────────────────────────────────
CREATE TABLE IF NOT EXISTS ci_pipeline_runs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id   INTEGER NOT NULL,
    pipeline_type   TEXT NOT NULL,   -- github_actions | jenkins | gitlab_ci
    pipeline_name   TEXT,
    run_number      INTEGER,
    branch          TEXT DEFAULT 'main',
    commit_hash     TEXT,
    commit_msg      TEXT,
    triggered_by    TEXT,
    status          TEXT DEFAULT 'pending',  -- pending | running | passed | failed | blocked
    risk_score      REAL DEFAULT 0,
    security_gate   TEXT DEFAULT 'pending',  -- passed | failed | warning | pending
    gate_reason     TEXT,
    scan_id         INTEGER,
    vuln_summary    TEXT,           -- JSON summary
    duration_secs   REAL,
    started_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at    TIMESTAMP,
    FOREIGN KEY (repository_id) REFERENCES repositories(id),
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

-- ── Security Metrics (time-series) ───────────────────────
CREATE TABLE IF NOT EXISTS security_metrics (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id   INTEGER,
    metric_type     TEXT NOT NULL,   -- risk_score | vuln_count | mttr | etc.
    metric_value    REAL NOT NULL,
    metric_detail   TEXT,            -- JSON extra data
    recorded_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (repository_id) REFERENCES repositories(id)
);

-- ── SBOM Components ───────────────────────────────────────
CREATE TABLE IF NOT EXISTS sbom_components (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id   INTEGER NOT NULL,
    scan_id         INTEGER,
    component_name  TEXT NOT NULL,
    version         TEXT,
    purl            TEXT,           -- Package URL (pkg:pypi/flask@3.0.0)
    type            TEXT DEFAULT 'library',  -- library | framework | container | os
    supplier        TEXT,
    license         TEXT,
    is_vulnerable   INTEGER DEFAULT 0,
    cve_count       INTEGER DEFAULT 0,
    cve_ids         TEXT,           -- JSON array
    cvss_max        REAL DEFAULT 0,
    is_transitive   INTEGER DEFAULT 0,
    parent_package  TEXT,
    reachability    TEXT DEFAULT 'UNKNOWN',  -- REACHABLE | UNREACHABLE | UNKNOWN
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (repository_id) REFERENCES repositories(id)
);

-- ── Runtime Events (IAST) ─────────────────────────────────
CREATE TABLE IF NOT EXISTS runtime_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL,
    event_type      TEXT NOT NULL,   -- taint_flow | dangerous_call | exploit_attempt
    severity        TEXT DEFAULT 'MEDIUM',
    source_function TEXT,
    sink_function   TEXT,
    taint_path      TEXT,            -- JSON array of execution path
    request_method  TEXT,
    request_url     TEXT,
    request_params  TEXT,
    response_code   INTEGER,
    is_exploitable  INTEGER DEFAULT 0,
    code_location   TEXT,
    timestamp       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

-- ── Audit Log ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    username    TEXT,
    action      TEXT NOT NULL,
    resource    TEXT,
    resource_id INTEGER,
    details     TEXT,               -- JSON
    ip_address  TEXT,
    user_agent  TEXT,
    status      TEXT DEFAULT 'success',
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- ── Indexes for Performance ───────────────────────────────
CREATE INDEX IF NOT EXISTS idx_vulns_scan_id     ON vulnerabilities(scan_id);
CREATE INDEX IF NOT EXISTS idx_vulns_severity    ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vulns_status      ON vulnerabilities(status);
CREATE INDEX IF NOT EXISTS idx_vulns_source      ON vulnerabilities(source);
CREATE INDEX IF NOT EXISTS idx_vulns_corr        ON vulnerabilities(correlation_id);
CREATE INDEX IF NOT EXISTS idx_scans_repo        ON scans(repository_id);
CREATE INDEX IF NOT EXISTS idx_scans_status      ON scans(status);
CREATE INDEX IF NOT EXISTS idx_deps_repo         ON dependencies(repository_id);
CREATE INDEX IF NOT EXISTS idx_sbom_repo         ON sbom_components(repository_id);
CREATE INDEX IF NOT EXISTS idx_metrics_type      ON security_metrics(metric_type, recorded_at);
CREATE INDEX IF NOT EXISTS idx_pipeline_repo     ON ci_pipeline_runs(repository_id);
CREATE INDEX IF NOT EXISTS idx_runtime_scan      ON runtime_events(scan_id);


