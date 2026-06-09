# -*- coding: utf-8 -*-
"""
seed_db.py -- Database Seeder
Creates demo data for showcasing the platform.
Run once: python seed_db.py
"""
import os
import sys
import json
import random
import bcrypt
from datetime import datetime, timedelta

# Force UTF-8 output on Windows
if sys.platform == "win32":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(__file__))
from database.db_manager import DatabaseManager

DB_PATH     = os.path.join(os.path.dirname(__file__), "database", "devsecops.db")
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")


def seed():
    db = DatabaseManager(DB_PATH, SCHEMA_PATH)
    print("[*] Seeding HybridSecOps Platform database...\n")

    # -- Users -------------------------------------------------
    print("[+] Creating users...")
    for user in [
        ("admin",    "admin@devsecops.local",    "admin123",    "admin"),
        ("engineer", "eng@devsecops.local",       "engineer123", "engineer"),
        ("viewer",   "viewer@devsecops.local",    "viewer123",   "viewer"),
    ]:
        try:
            db.create_user(*user)
            print(f"    OK  {user[0]} ({user[3]})")
        except Exception as e:
            print(f"    --  {user[0]} already exists ({e})")

    # -- Repositories ------------------------------------------
    print("\n[+] Creating demo repositories...")
    repos = [
        {
            "name": "VulnFlask Demo App",
            "description": "Intentionally vulnerable Flask application for security testing",
            "repo_url": "https://github.com/demo/vulnflask",
            "repo_type": "github",
            "language": "Python",
            "framework": "Flask",
            "is_critical": 0,
            "team": "backend-team",
            "owner_id": 1,
        },
        {
            "name": "Payment Service API",
            "description": "Core payment processing microservice",
            "repo_url": "https://github.com/demo/payment-api",
            "repo_type": "github",
            "language": "Python",
            "framework": "FastAPI",
            "is_critical": 1,
            "team": "payments-team",
            "owner_id": 1,
        },
        {
            "name": "Auth Service",
            "description": "Authentication and authorization service",
            "repo_url": "https://github.com/demo/auth-service",
            "repo_type": "gitlab",
            "language": "Python",
            "framework": "Django",
            "is_critical": 1,
            "team": "security-team",
            "owner_id": 1,
        },
    ]

    repo_ids = []
    for repo_data in repos:
        repo_id = db.create_repository(repo_data)
        repo_ids.append(repo_id)
        print(f"    OK  {repo_data['name']} (ID:{repo_id})")

    # -- Scans -------------------------------------------------
    print("\n[+] Creating demo scans...")
    scan_configs = [
        (repo_ids[0], "full",  "completed", 78.5, 12, 8, 15, 20),
        (repo_ids[1], "sast",  "completed", 45.2,  2, 5,  8, 12),
        (repo_ids[2], "full",  "completed", 62.1,  5, 9, 11,  7),
    ]

    scan_ids = []
    for repo_id, stype, status, risk, crit, high, med, low in scan_configs:
        scan_id = db.create_scan(repo_id, stype, "seed")
        db.update_scan(scan_id, {
            "status":         status,
            "total_vulns":    crit + high + med + low,
            "critical_count": crit,
            "high_count":     high,
            "medium_count":   med,
            "low_count":      low,
            "risk_score":     risk,
            "duration_secs":  random.randint(45, 180),
            "completed_at":   (datetime.utcnow() - timedelta(hours=random.randint(1, 48))).isoformat(),
        })
        scan_ids.append(scan_id)
        print(f"    OK  Scan #{scan_id} for repo #{repo_id} ({status})")

    # Update repo risk scores
    for i, (repo_id, risk) in enumerate(zip(repo_ids, [78.5, 45.2, 62.1])):
        db.update_repository_risk(repo_id, risk)

    # -- Vulnerabilities ----------------------------------------
    print("\n[+] Creating demo vulnerabilities...")
    demo_vulns = [
        # CRITICAL
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "SQL Injection in login endpoint via username parameter",
            "description": "User-supplied username parameter is concatenated directly into SQL query without parameterization, allowing authentication bypass and data exfiltration.",
            "vuln_type": "sql_injection", "source": "SAST",
            "severity": "CRITICAL", "cvss_score": 9.8,
            "cwe_id": "CWE-89", "cve_id": None,
            "owasp_category": "A03:2021-Injection",
            "file_path": "app.py", "line_number": 22,
            "tool_name": "bandit", "tool_confidence": "HIGH",
            "exploitability": "CONFIRMED", "is_runtime_confirmed": 1,
            "ai_risk_score": 0.97, "ai_exploit_prob": 0.94, "ai_confidence": 0.91,
            "code_snippet": "query = f\"SELECT * FROM users WHERE username='{username}' AND password='{password}'\"",
            "remediation_notes": "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE username=? AND password=?', (username, password))",
            "remediation_effort": "LOW", "status": "open",
        },
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "Remote Command Injection via ping endpoint",
            "description": "The /ping endpoint passes user-supplied host parameter directly to shell=True subprocess call, enabling arbitrary command execution on the server.",
            "vuln_type": "command_injection", "source": "IAST",
            "severity": "CRITICAL", "cvss_score": 9.8,
            "cwe_id": "CWE-78", "cve_id": None,
            "owasp_category": "A03:2021-Injection",
            "file_path": "app.py", "line_number": 35,
            "tool_name": "iast_taint_analyzer", "tool_confidence": "HIGH",
            "exploitability": "CONFIRMED", "is_runtime_confirmed": 1,
            "ai_risk_score": 0.96, "ai_exploit_prob": 0.92, "ai_confidence": 0.89,
            "code_snippet": "result = subprocess.check_output(f'ping -c 1 {host}', shell=True)",
            "remediation_notes": "Use subprocess with argument list: subprocess.run(['ping', '-c', '1', sanitized_host], shell=False)",
            "remediation_effort": "LOW", "status": "open",
        },
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "Insecure Deserialization via pickle.loads() on user data",
            "description": "Application deserializes untrusted user-supplied data using pickle.loads(), enabling arbitrary code execution through crafted payloads.",
            "vuln_type": "insecure_deserialization", "source": "SAST",
            "severity": "CRITICAL", "cvss_score": 9.5,
            "cwe_id": "CWE-502", "cve_id": None,
            "owasp_category": "A08:2021-Software and Data Integrity Failures",
            "file_path": "app.py", "line_number": 50,
            "tool_name": "semgrep", "tool_confidence": "HIGH",
            "exploitability": "LIKELY",
            "ai_risk_score": 0.93, "ai_exploit_prob": 0.88, "ai_confidence": 0.86,
            "code_snippet": "obj = pickle.loads(data)  # data from request.get_data()",
            "remediation_notes": "Replace pickle with json.loads() for structured data. Never deserialize untrusted input.",
            "remediation_effort": "MEDIUM", "status": "open",
        },
        # HIGH
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "Reflected XSS in search endpoint -- user input in template",
            "description": "Search parameter directly rendered in HTML response without sanitization, enabling script injection attacks.",
            "vuln_type": "xss", "source": "DAST",
            "severity": "HIGH", "cvss_score": 7.5,
            "cwe_id": "CWE-79", "cve_id": None,
            "owasp_category": "A03:2021-Injection",
            "file_path": "app.py", "line_number": 28,
            "endpoint": "/search?q=<script>alert(1)</script>",
            "payload": "<script>alert(document.cookie)</script>",
            "tool_name": "dast_xss_scanner", "tool_confidence": "HIGH",
            "exploitability": "CONFIRMED", "is_runtime_confirmed": 1,
            "ai_risk_score": 0.82, "ai_exploit_prob": 0.79, "ai_confidence": 0.84,
            "code_snippet": 'template = f"<h1>Search results for: {query}</h1>"',
            "remediation_notes": "Use Jinja2 auto-escaping: {{ query | e }}. Never embed unsanitized user input in HTML.",
            "remediation_effort": "LOW", "status": "open",
        },
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "Hardcoded API credentials in source code",
            "description": "Production API keys, database passwords and AWS secrets are hardcoded in source code, posing severe credential exposure risk.",
            "vuln_type": "hardcoded_secret", "source": "SAST",
            "severity": "HIGH", "cvss_score": 8.1,
            "cwe_id": "CWE-798", "cve_id": None,
            "owasp_category": "A02:2021-Cryptographic Failures",
            "file_path": "app.py", "line_number": 65,
            "tool_name": "bandit", "tool_confidence": "HIGH",
            "exploitability": "LIKELY",
            "ai_risk_score": 0.79, "ai_exploit_prob": 0.68, "ai_confidence": 0.88,
            "code_snippet": "API_KEY = 'sk-prod-abc123xyz789-secret-key'\nDB_PASSWORD = 'admin123'",
            "remediation_notes": "Move all secrets to environment variables or HashiCorp Vault. Use python-decouple or python-dotenv.",
            "remediation_effort": "MEDIUM", "status": "open",
        },
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "SSRF -- Server-Side Request Forgery via /fetch endpoint",
            "description": "URL parameter passed directly to requests.get() without validation, enabling SSRF attacks to internal services.",
            "vuln_type": "ssrf", "source": "DAST",
            "severity": "HIGH", "cvss_score": 8.8,
            "cwe_id": "CWE-918", "cve_id": None,
            "owasp_category": "A10:2021-Server-Side Request Forgery",
            "file_path": "app.py", "line_number": 58,
            "endpoint": "/fetch?url=http://169.254.169.254/metadata",
            "tool_name": "dast_ssrf_scanner", "tool_confidence": "HIGH",
            "exploitability": "CONFIRMED", "is_runtime_confirmed": 1,
            "ai_risk_score": 0.87, "ai_exploit_prob": 0.81, "ai_confidence": 0.85,
            "remediation_notes": "Validate and whitelist URLs before making requests. Disable redirects. Block internal IP ranges.",
            "remediation_effort": "MEDIUM", "status": "open",
        },
        # SCA Vulns
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "flask==2.1.0: CVE-2023-30861 -- Unexpected response in JSON error handler",
            "description": "Package flask==2.1.0 is vulnerable to CVE-2023-30861. This vulnerability allows session cookie exposure under certain configurations.",
            "vuln_type": "vulnerable_dependency", "source": "SCA",
            "severity": "HIGH", "cvss_score": 7.5,
            "cwe_id": "CWE-116", "cve_id": "CVE-2023-30861",
            "owasp_category": "A06:2021-Vulnerable and Outdated Components",
            "file_path": "requirements.txt (flask==2.1.0)",
            "tool_name": "internal_cve_db", "tool_confidence": "HIGH",
            "exploitability": "LIKELY",
            "ai_risk_score": 0.74, "ai_exploit_prob": 0.65, "ai_confidence": 0.91,
            "remediation_notes": "Upgrade flask: pip install --upgrade flask>=2.3.2",
            "remediation_effort": "LOW", "status": "open",
        },
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "pyyaml==5.4.1: CVE-2017-18342 -- Arbitrary code execution via yaml.load()",
            "description": "Package pyyaml==5.4.1 is vulnerable to CVE-2017-18342. The yaml.load() function without Loader argument can execute arbitrary Python code.",
            "vuln_type": "vulnerable_dependency", "source": "SCA",
            "severity": "CRITICAL", "cvss_score": 9.8,
            "cwe_id": "CWE-502", "cve_id": "CVE-2017-18342",
            "owasp_category": "A06:2021-Vulnerable and Outdated Components",
            "file_path": "requirements.txt (pyyaml==5.4.1)",
            "tool_name": "internal_cve_db", "tool_confidence": "HIGH",
            "exploitability": "CONFIRMED",
            "ai_risk_score": 0.95, "ai_exploit_prob": 0.90, "ai_confidence": 0.92,
            "remediation_notes": "Upgrade pyyaml to >=6.0.1 and use yaml.safe_load() instead of yaml.load().",
            "remediation_effort": "LOW", "status": "open",
        },
        # MEDIUM
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "Weak MD5 password hashing -- should use bcrypt/argon2",
            "description": "Application uses MD5 for password hashing. MD5 is cryptographically broken and susceptible to preimage and collision attacks.",
            "vuln_type": "weak_cryptography", "source": "SAST",
            "severity": "MEDIUM", "cvss_score": 5.9,
            "cwe_id": "CWE-327", "cve_id": None,
            "owasp_category": "A02:2021-Cryptographic Failures",
            "file_path": "app.py", "line_number": 42,
            "tool_name": "bandit", "tool_confidence": "HIGH",
            "exploitability": "POSSIBLE",
            "ai_risk_score": 0.56, "ai_exploit_prob": 0.42, "ai_confidence": 0.87,
            "code_snippet": "return hashlib.md5(password.encode()).hexdigest()  # BAD!",
            "remediation_notes": "Use bcrypt: import bcrypt; bcrypt.hashpw(password.encode(), bcrypt.gensalt())",
            "remediation_effort": "LOW", "status": "open",
        },
        {
            "scan_id": scan_ids[0], "repository_id": repo_ids[0],
            "title": "Path Traversal in file read endpoint",
            "description": "User-controlled filename parameter is passed directly to open() without sanitization, allowing traversal outside the intended directory.",
            "vuln_type": "path_traversal", "source": "SAST",
            "severity": "HIGH", "cvss_score": 7.5,
            "cwe_id": "CWE-22", "cve_id": None,
            "owasp_category": "A01:2021-Broken Access Control",
            "file_path": "app.py", "line_number": 42,
            "tool_name": "semgrep", "tool_confidence": "HIGH",
            "exploitability": "LIKELY",
            "ai_risk_score": 0.77, "ai_exploit_prob": 0.70, "ai_confidence": 0.85,
            "code_snippet": "with open(filename, 'r') as f:  # filename from request.args",
            "remediation_notes": "Sanitize path: safe_path = os.path.realpath(os.path.join(UPLOAD_DIR, filename))",
            "remediation_effort": "LOW", "status": "open",
        },
        # Repo 2 vulns
        {
            "scan_id": scan_ids[1], "repository_id": repo_ids[1],
            "title": "JWT signature not verified -- token forgery possible",
            "description": "JWT tokens decoded without signature verification using algorithm=None, allowing forged tokens.",
            "vuln_type": "broken_auth", "source": "SAST",
            "severity": "CRITICAL", "cvss_score": 9.1,
            "cwe_id": "CWE-287", "cve_id": None,
            "owasp_category": "A07:2021-Identification and Authentication Failures",
            "file_path": "auth/jwt_handler.py", "line_number": 18,
            "tool_name": "bandit", "tool_confidence": "HIGH",
            "exploitability": "CONFIRMED",
            "ai_risk_score": 0.94, "ai_exploit_prob": 0.91, "ai_confidence": 0.90,
            "code_snippet": "payload = jwt.decode(token, options={'verify_signature': False})",
            "remediation_notes": "Always verify JWT signature: jwt.decode(token, SECRET_KEY, algorithms=['HS256'])",
            "remediation_effort": "LOW", "status": "open",
        },
        {
            "scan_id": scan_ids[1], "repository_id": repo_ids[1],
            "title": "Insufficient rate limiting on /api/payment endpoint",
            "description": "Payment API endpoint has no rate limiting, enabling brute-force and DoS attacks.",
            "vuln_type": "missing_rate_limit", "source": "DAST",
            "severity": "MEDIUM", "cvss_score": 5.3,
            "cwe_id": "CWE-307", "cve_id": None,
            "owasp_category": "A07:2021-Identification and Authentication Failures",
            "file_path": "routes/payment.py", "line_number": 42,
            "tool_name": "dast_scanner", "tool_confidence": "MEDIUM",
            "exploitability": "POSSIBLE",
            "ai_risk_score": 0.52, "ai_exploit_prob": 0.44, "ai_confidence": 0.78,
            "remediation_notes": "Implement rate limiting: flask-limiter with @limiter.limit('10 per minute')",
            "remediation_effort": "MEDIUM", "status": "open",
        },
    ]

    vuln_ids = []
    for v in demo_vulns:
        vid = db.save_vulnerability(v)
        vuln_ids.append(vid)

    print(f"    OK  Created {len(vuln_ids)} demonstration vulnerabilities")

    # -- Remediation Tickets -----------------------------------
    print("\n[+] Creating remediation tickets...")
    tickets = [
        {
            "vulnerability_id": vuln_ids[0],
            "title": "Fix: SQL Injection in login endpoint -- CRITICAL",
            "description": "SQL injection vulnerability allowing authentication bypass. Must be fixed immediately.",
            "severity": "CRITICAL", "priority": 1,
            "fix_recommendation": "Replace string concatenation with parameterized queries using cursor.execute() with placeholders.",
            "fix_code_example": "cursor.execute('SELECT * FROM users WHERE username=? AND password=?', (username, password))",
            "estimated_hours": 4,
            "due_date": (datetime.utcnow() + timedelta(days=1)).isoformat(),
        },
        {
            "vulnerability_id": vuln_ids[1],
            "title": "Fix: Remote Command Injection via ping endpoint -- CRITICAL",
            "description": "Command injection in /ping endpoint enabling RCE.",
            "severity": "CRITICAL", "priority": 1,
            "fix_recommendation": "Use subprocess.run with argument list and shell=False.",
            "fix_code_example": "subprocess.run(['ping', '-c', '1', host_validated], shell=False, check=True)",
            "estimated_hours": 4,
            "due_date": (datetime.utcnow() + timedelta(days=1)).isoformat(),
        },
        {
            "vulnerability_id": vuln_ids[3],
            "title": "Fix: Reflected XSS in /search endpoint -- HIGH",
            "description": "XSS vulnerability in search results page.",
            "severity": "HIGH", "priority": 2,
            "fix_recommendation": "Enable Jinja2 auto-escaping and use {{ query | e }} in templates.",
            "estimated_hours": 8,
            "due_date": (datetime.utcnow() + timedelta(days=3)).isoformat(),
        },
        {
            "vulnerability_id": vuln_ids[6],
            "title": "Fix: Upgrade Flask to >=2.3.2 (CVE-2023-30861)",
            "description": "Vulnerable Flask version in requirements.txt.",
            "severity": "HIGH", "priority": 2,
            "fix_recommendation": "Run: pip install --upgrade flask",
            "estimated_hours": 2,
            "due_date": (datetime.utcnow() + timedelta(days=3)).isoformat(),
        },
        {
            "vulnerability_id": vuln_ids[10] if len(vuln_ids) > 10 else vuln_ids[0],
            "title": "Fix: JWT signature verification bypass -- CRITICAL",
            "description": "JWT token forgery possible due to missing signature verification.",
            "severity": "CRITICAL", "priority": 1,
            "fix_recommendation": "Always pass SECRET_KEY and algorithms to jwt.decode().",
            "fix_code_example": "jwt.decode(token, SECRET_KEY, algorithms=['HS256'])",
            "estimated_hours": 3,
            "due_date": (datetime.utcnow() + timedelta(days=1)).isoformat(),
        },
    ]

    for ticket_data in tickets:
        try:
            db.create_ticket(ticket_data)
        except Exception as e:
            print(f"    !   Ticket error: {e}")
    print(f"    OK  Created {len(tickets)} remediation tickets")

    # -- Risk Metrics (historical) ----------------------------
    print("\n[+] Generating historical risk metrics...")
    for repo_id, base_risk in zip(repo_ids, [78.5, 45.2, 62.1]):
        for i in range(30):
            risk = base_risk + random.uniform(-8, 8)
            risk = max(0, min(100, risk))
            ts = (datetime.utcnow() - timedelta(days=30 - i)).isoformat()
            try:
                with db.get_connection() as conn:
                    conn.execute(
                        "INSERT INTO security_metrics (repository_id, metric_type, metric_value, recorded_at) VALUES (?,?,?,?)",
                        (repo_id, "risk_score", risk, ts)
                    )
            except Exception:
                pass
        print(f"    OK  30-day risk metrics for repo #{repo_id}")

    # -- Pipeline Runs ----------------------------------------
    print("\n[+] Creating demo pipeline runs...")
    for i, (repo_id, ptype, risk, status, gate) in enumerate([
        (repo_ids[0], "github_actions", 78.5, "failed",  "failed"),
        (repo_ids[1], "jenkins",        45.2, "passed",  "passed"),
        (repo_ids[2], "gitlab_ci",      62.1, "failed",  "failed"),
        (repo_ids[0], "github_actions", 72.0, "failed",  "failed"),
        (repo_ids[1], "github_actions", 40.0, "passed",  "passed"),
    ]):
        run_id = db.create_pipeline_run({
            "repository_id": repo_id,
            "pipeline_type": ptype,
            "pipeline_name": {"github_actions": "GitHub Actions", "jenkins": "Jenkins", "gitlab_ci": "GitLab CI"}.get(ptype, "Pipeline"),
            "branch": "main",
            "commit_msg": f"demo: commit {i + 1}",
            "triggered_by": "seed_script",
        })
        db.update_pipeline_run(run_id, {
            "status":        status,
            "security_gate": gate,
            "gate_reason":   "BLOCKED: Critical vulnerabilities detected" if status == "failed" else "PASSED: Security gate cleared",
            "risk_score":    risk,
            "duration_secs": random.randint(120, 300),
            "completed_at":  (datetime.utcnow() - timedelta(hours=i * 3)).isoformat(),
            "vuln_summary":  json.dumps({"critical": 3, "high": 5, "medium": 10, "low": 8}),
        })

    print("    OK  Created 5 demo pipeline runs")

    print("\n" + "=" * 55)
    print("[OK] Database seeded successfully!")
    print("=" * 55)
    print("\n    Platform : http://localhost:5000")
    print("    Admin    : admin / admin123")
    print("    Engineer : engineer / engineer123")
    print()


if __name__ == "__main__":
    seed()
