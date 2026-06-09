"""
============================================================
sast_engine/semgrep_scanner.py — Semgrep SAST Scanner
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
Integrates Semgrep with built-in and custom rules for
multi-language static analysis.
"""

import subprocess
import json
import os
import logging
import re
from typing import List, Dict, Tuple
from pathlib import Path

logger = logging.getLogger(__name__)


# ── Semgrep Rule ID → CWE/OWASP Mapping ──────────────────
SEMGREP_CWE_MAP = {
    "python.lang.security.audit.sqli":             ("CWE-89",  "SQL Injection", "A03:2021-Injection"),
    "python.lang.security.audit.xss":              ("CWE-79",  "Cross-Site Scripting", "A03:2021-Injection"),
    "python.flask.security.injection.sql-injection": ("CWE-89", "SQL Injection (Flask)", "A03:2021-Injection"),
    "python.requests.security.no-auth-over-http":   ("CWE-319", "Cleartext Transmission", "A02:2021-Cryptographic Failures"),
    "python.lang.security.audit.hardcoded-password": ("CWE-259", "Hardcoded Password", "A07:2021-Identification and Authentication Failures"),
    "python.lang.security.audit.hardcoded-token":   ("CWE-798", "Hardcoded Credentials", "A07:2021-Identification and Authentication Failures"),
    "python.django.security.injection.tainted-sql": ("CWE-89",  "Django SQL Injection", "A03:2021-Injection"),
    "python.lang.security.deserialization.avoid-pickle": ("CWE-502", "Insecure Deserialization", "A08:2021-Software and Data Integrity Failures"),
    "python.lang.security.audit.weak-ssl":          ("CWE-326", "Weak SSL/TLS", "A02:2021-Cryptographic Failures"),
    "python.lang.security.audit.ssrf":              ("CWE-918", "SSRF", "A10:2021-Server-Side Request Forgery"),
    "python.lang.security.audit.command-injection":  ("CWE-77",  "Command Injection", "A03:2021-Injection"),
    "generic.secrets.security.detected-private-key": ("CWE-312", "Cleartext Storage of Sensitive Info", "A02:2021-Cryptographic Failures"),
    "javascript.lang.security.audit.xss-using-dangerous-property": ("CWE-79", "XSS via DOM", "A03:2021-Injection"),
    "javascript.browser.security.eval-detected":    ("CWE-78",  "Code Injection via eval", "A03:2021-Injection"),
}

SEVERITY_SEMGREP = {
    "ERROR":   ("CRITICAL", 9.0),
    "WARNING": ("HIGH",     7.0),
    "INFO":    ("MEDIUM",   5.0),
}


class SemgrepScanner:
    """
    Semgrep-based multi-language SAST scanner.
    Falls back to regex-based pattern scanning if Semgrep unavailable.
    """

    # Built-in ruleset for offline use
    BUILTIN_RULES = [
        {
            "id": "hardcoded-secret-detection",
            "pattern": r'(password|secret|api_key|token|private_key|auth_token)\s*=\s*["\'][^"\']{4,}["\']',
            "severity": "HIGH",
            "cwe": "CWE-259",
            "title": "Hardcoded Secret Detected",
            "owasp": "A07:2021-Identification and Authentication Failures",
        },
        {
            "id": "sql-string-concatenation",
            "pattern": r'(execute|cursor\.execute|query)\s*\(\s*["\'].*?\+|f["\'].*?SELECT|f["\'].*?INSERT|f["\'].*?DELETE|f["\'].*?UPDATE',
            "severity": "HIGH",
            "cwe": "CWE-89",
            "title": "SQL Injection via String Concatenation",
            "owasp": "A03:2021-Injection",
        },
        {
            "id": "command-injection-os-system",
            "pattern": r'os\.system\(|os\.popen\(|subprocess\.call\(.*shell=True',
            "severity": "CRITICAL",
            "cwe": "CWE-78",
            "title": "Command Injection via os.system/subprocess",
            "owasp": "A03:2021-Injection",
        },
        {
            "id": "ssrf-requests-url-parameter",
            "pattern": r'requests\.(get|post|put|delete)\(.*request\.(args|form|json|data)',
            "severity": "HIGH",
            "cwe": "CWE-918",
            "title": "Potential Server-Side Request Forgery (SSRF)",
            "owasp": "A10:2021-Server-Side Request Forgery",
        },
        {
            "id": "weak-crypto-md5-sha1",
            "pattern": r'hashlib\.md5\(|hashlib\.sha1\(|MD5\(|SHA1\(',
            "severity": "MEDIUM",
            "cwe": "CWE-327",
            "title": "Weak Cryptographic Hash Function",
            "owasp": "A02:2021-Cryptographic Failures",
        },
        {
            "id": "debug-mode-enabled",
            "pattern": r'app\.run\(.*debug\s*=\s*True|DEBUG\s*=\s*True',
            "severity": "HIGH",
            "cwe": "CWE-94",
            "title": "Flask Debug Mode Enabled",
            "owasp": "A05:2021-Security Misconfiguration",
        },
        {
            "id": "insecure-deserialization-pickle",
            "pattern": r'pickle\.loads?\(|cPickle\.loads?\(|yaml\.load\(',
            "severity": "HIGH",
            "cwe": "CWE-502",
            "title": "Insecure Deserialization",
            "owasp": "A08:2021-Software and Data Integrity Failures",
        },
        {
            "id": "eval-exec-usage",
            "pattern": r'\beval\s*\(|\bexec\s*\(',
            "severity": "HIGH",
            "cwe": "CWE-94",
            "title": "Dangerous eval/exec Usage",
            "owasp": "A03:2021-Injection",
        },
        {
            "id": "xss-template-injection",
            "pattern": r'render_template_string\(|Markup\(|mark_safe\(',
            "severity": "MEDIUM",
            "cwe": "CWE-79",
            "title": "Cross-Site Scripting / Template Injection Risk",
            "owasp": "A03:2021-Injection",
        },
        {
            "id": "insecure-jwt-none",
            "pattern": r'jwt\.decode\(.*algorithms\s*=\s*\[.*(none|HS256).*(none|HS256).*\]',
            "severity": "HIGH",
            "cwe": "CWE-347",
            "title": "Insecure JWT Algorithm",
            "owasp": "A07:2021-Identification and Authentication Failures",
        },
        {
            "id": "path-traversal",
            "pattern": r'open\(.*request\.(args|form|files|json)|send_file\(.*request\.',
            "severity": "HIGH",
            "cwe": "CWE-22",
            "title": "Path Traversal via User Input",
            "owasp": "A01:2021-Broken Access Control",
        },
        {
            "id": "ldap-injection",
            "pattern": r'ldap\.search\(.*%s|ldap\.search\(.*format\(',
            "severity": "HIGH",
            "cwe": "CWE-90",
            "title": "LDAP Injection",
            "owasp": "A03:2021-Injection",
        },
    ]

    def __init__(self, timeout: int = 180, use_auto_rules: bool = True):
        self.timeout = timeout
        self.use_auto_rules = use_auto_rules
        self.tool_name = "semgrep"

    def scan(self, target_path: str, scan_id: int, repo_id: int) -> Tuple[List[Dict], str]:
        """
        Run Semgrep on target_path. Falls back to regex scanner.
        Returns (vulnerabilities, raw_output).
        """
        target = Path(target_path)
        if not target.exists():
            return [], "{}"

        # Try Semgrep
        semgrep_results, raw = self._run_semgrep(target_path, scan_id, repo_id)
        if semgrep_results is not None:
            return semgrep_results, raw

        # Fallback: regex-based scanner
        logger.info("Semgrep unavailable — using regex-based SAST scanner")
        return self._regex_scan(target_path, scan_id, repo_id), "{}"

    def _run_semgrep(self, target_path: str, scan_id: int,
                     repo_id: int) -> Tuple[Optional[List[Dict]], str]:
        """Execute Semgrep and parse output. Returns None if Semgrep unavailable."""
        ruleset = "auto" if self.use_auto_rules else "p/python"
        cmd = [
            "semgrep",
            "--config", ruleset,
            "--json",
            "--quiet",
            "--timeout", str(self.timeout),
            target_path
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout + 30
            )
            raw = result.stdout or "{}"
            data = json.loads(raw)
            return self._parse_semgrep(data, scan_id, repo_id, target_path), raw
        except FileNotFoundError:
            return None, "{}"
        except subprocess.TimeoutExpired:
            logger.warning("Semgrep timed out")
            return [], "{}"
        except json.JSONDecodeError:
            return [], "{}"
        except Exception as e:
            logger.error(f"Semgrep error: {e}")
            return None, "{}"

    def _parse_semgrep(self, data: Dict, scan_id: int, repo_id: int,
                       base_path: str) -> List[Dict]:
        """Parse Semgrep JSON output into normalized findings."""
        vulnerabilities = []
        results = data.get("results", [])

        for finding in results:
            check_id = finding.get("check_id", "")
            meta = finding.get("extra", {}).get("metadata", {})
            severity_str = finding.get("extra", {}).get("severity", "WARNING").upper()
            severity, cvss = SEVERITY_SEMGREP.get(severity_str, ("MEDIUM", 5.0))

            # Lookup CWE from our map
            cwe_id = "CWE-Unknown"
            owasp = "A05:2021-Security Misconfiguration"
            for key, (cwe, _, owasp_cat) in SEMGREP_CWE_MAP.items():
                if key in check_id:
                    cwe_id, owasp = cwe, owasp_cat
                    break
            if meta.get("cwe"):
                cwe_id = meta["cwe"][0] if isinstance(meta["cwe"], list) else meta["cwe"]
            if meta.get("owasp"):
                owasp = meta["owasp"][0] if isinstance(meta["owasp"], list) else meta["owasp"]

            file_path = finding.get("path", "")
            try:
                file_path = os.path.relpath(file_path, base_path)
            except ValueError:
                pass

            message = finding.get("extra", {}).get("message", "Security issue detected")
            lines = finding.get("extra", {}).get("lines", "")

            vuln = {
                "scan_id":          scan_id,
                "repository_id":    repo_id,
                "title":            self._truncate(message, 200),
                "description":      self._build_description(finding, cwe_id),
                "vuln_type":        self._classify_from_cwe(cwe_id),
                "source":           "SAST",
                "severity":         severity,
                "cvss_score":       cvss,
                "cwe_id":           cwe_id,
                "owasp_category":   owasp,
                "file_path":        file_path,
                "line_number":      finding.get("start", {}).get("line", 0),
                "code_snippet":     lines[:500] if lines else "",
                "tool_name":        "semgrep",
                "tool_confidence":  "HIGH",
                "remediation_notes": meta.get("fix", "Review Semgrep rule documentation."),
                "remediation_effort": "MEDIUM",
            }
            vulnerabilities.append(vuln)

        logger.info(f"Semgrep found {len(vulnerabilities)} issues")
        return vulnerabilities

    def _regex_scan(self, target_path: str, scan_id: int, repo_id: int) -> List[Dict]:
        """
        Regex-based SAST fallback for when Semgrep is unavailable.
        Scans Python, JS, HTML files against built-in rule patterns.
        """
        vulnerabilities = []
        extensions = {".py", ".js", ".ts", ".html", ".php", ".java", ".go", ".rb"}
        target = Path(target_path)

        for rule in self.BUILTIN_RULES:
            pattern = re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
            severity = rule["severity"]
            cvss_map = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}

            for code_file in target.rglob("*"):
                if code_file.suffix not in extensions or not code_file.is_file():
                    continue
                try:
                    content = code_file.read_text(encoding="utf-8", errors="ignore")
                    lines = content.splitlines()
                    for match in pattern.finditer(content):
                        # Calculate line number
                        line_no = content[:match.start()].count("\n") + 1
                        snippet = lines[max(0, line_no-2):line_no+1]
                        rel_path = str(code_file)
                        try:
                            rel_path = os.path.relpath(str(code_file), target_path)
                        except ValueError:
                            pass

                        vuln = {
                            "scan_id":          scan_id,
                            "repository_id":    repo_id,
                            "title":            rule["title"],
                            "description":      f"{rule['title']} detected in {rel_path}:{line_no}",
                            "vuln_type":        self._classify_from_cwe(rule["cwe"]),
                            "source":           "SAST",
                            "severity":         severity,
                            "cvss_score":       cvss_map.get(severity, 5.0),
                            "cwe_id":           rule["cwe"],
                            "owasp_category":   rule["owasp"],
                            "file_path":        rel_path,
                            "line_number":      line_no,
                            "code_snippet":     "\n".join(snippet)[:400],
                            "tool_name":        "semgrep_regex",
                            "tool_confidence":  "MEDIUM",
                            "remediation_notes": self._get_remediation(rule["cwe"]),
                            "remediation_effort": "MEDIUM",
                        }
                        vulnerabilities.append(vuln)
                        break  # One finding per file per rule to reduce noise
                except Exception:
                    continue

        logger.info(f"Regex SAST scanner found {len(vulnerabilities)} issues")
        return vulnerabilities

    # ── Helper Methods ────────────────────────────────────────

    def _build_description(self, finding: Dict, cwe_id: str) -> str:
        meta = finding.get("extra", {}).get("metadata", {})
        msg = finding.get("extra", {}).get("message", "")
        refs = meta.get("references", [])
        ref_str = "\n".join(refs[:3]) if refs else ""
        return f"{msg}\n\nCWE: {cwe_id}\nReferences: {ref_str}".strip()

    def _classify_from_cwe(self, cwe_id: str) -> str:
        cwe_type = {
            "CWE-89": "sql_injection", "CWE-79": "xss",
            "CWE-78": "command_injection", "CWE-918": "ssrf",
            "CWE-502": "deserialization", "CWE-259": "hardcoded_secret",
            "CWE-327": "weak_crypto", "CWE-326": "weak_ssl",
            "CWE-22": "path_traversal", "CWE-798": "hardcoded_creds",
        }
        return cwe_type.get(cwe_id, "security_issue")

    def _get_remediation(self, cwe_id: str) -> str:
        rems = {
            "CWE-89":  "Use parameterized queries (e.g., cursor.execute('SELECT * FROM t WHERE id=?', (id,)))",
            "CWE-79":  "Escape output using your template engine's auto-escaping. Enable Jinja2 autoescape.",
            "CWE-78":  "Avoid shell=True. Pass arguments as a list to subprocess.run().",
            "CWE-918": "Validate and whitelist allowed URLs/hosts before making outbound requests.",
            "CWE-502": "Replace pickle with JSON or another safe serialization format.",
            "CWE-259": "Move secrets to environment variables or a vault (e.g., HashiCorp Vault).",
            "CWE-327": "Use SHA-256 or stronger hashing. Never use MD5/SHA1 for security.",
            "CWE-326": "Enforce TLS 1.2+ with strong cipher suites.",
            "CWE-22":  "Sanitize and validate file paths. Use os.path.realpath and check prefix.",
        }
        return rems.get(cwe_id, "Follow OWASP secure coding guidelines.")

    @staticmethod
    def _truncate(text: str, max_len: int) -> str:
        return text if len(text) <= max_len else text[:max_len - 3] + "..."


# Allow Optional import
from typing import Optional
