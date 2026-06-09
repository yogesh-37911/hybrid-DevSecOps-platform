"""
============================================================
sast_engine/bandit_scanner.py — Bandit SAST Scanner
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
Integrates Python Bandit for static security analysis.
Detects: injection, hardcoded secrets, weak crypto, etc.
"""

import subprocess
import json
import os
import ast
import logging
import re
from typing import List, Dict, Optional, Tuple
from pathlib import Path

logger = logging.getLogger(__name__)


# ── CWE Mapping for Bandit Test IDs ───────────────────────
BANDIT_CWE_MAP = {
    "B101": ("CWE-617", "Assert used"),
    "B102": ("CWE-78",  "Exec used"),
    "B103": ("CWE-732", "Setting permissions"),
    "B104": ("CWE-605", "Hardcoded bind all interfaces"),
    "B105": ("CWE-259", "Hardcoded password string"),
    "B106": ("CWE-259", "Hardcoded password function arg"),
    "B107": ("CWE-259", "Hardcoded password default"),
    "B108": ("CWE-377", "Insecure temp file"),
    "B110": ("CWE-390", "Try-except-pass"),
    "B112": ("CWE-390", "Try-except-continue"),
    "B201": ("CWE-94",  "Flask debug true"),
    "B202": ("CWE-94",  "Tarfile extract"),
    "B301": ("CWE-502", "Pickle usage"),
    "B302": ("CWE-502", "Marshal usage"),
    "B303": ("CWE-327", "MD2/MD4/MD5 usage"),
    "B304": ("CWE-327", "Cipher insecure mode"),
    "B305": ("CWE-327", "Cipher ECB mode"),
    "B306": ("CWE-377", "Mktemp usage"),
    "B307": ("CWE-78",  "Eval usage"),
    "B308": ("CWE-79",  "Mark_safe usage"),
    "B310": ("CWE-601", "Urllib urlopen"),
    "B311": ("CWE-330", "Random usage for security"),
    "B312": ("CWE-601", "Telnetlib usage"),
    "B313": ("CWE-611", "XML vulnerabilities"),
    "B320": ("CWE-611", "XML lxml"),
    "B321": ("CWE-321", "FTP-related functions"),
    "B322": ("CWE-20",  "Input in Python2"),
    "B323": ("CWE-295", "Unverified SSL context"),
    "B324": ("CWE-327", "Hashlib insecure"),
    "B325": ("CWE-330", "Insecure PRNG"),
    "B401": ("CWE-327", "Import telnetlib"),
    "B402": ("CWE-321", "Import ftplib"),
    "B403": ("CWE-502", "Import pickle"),
    "B404": ("CWE-78",  "Import subprocess"),
    "B405": ("CWE-611", "Import xml.etree.ElementTree"),
    "B406": ("CWE-611", "Import xml.sax"),
    "B407": ("CWE-611", "Import xml.expat"),
    "B408": ("CWE-611", "Import xml.dom.minidom"),
    "B409": ("CWE-611", "Import xml.dom.pulldom"),
    "B410": ("CWE-611", "Import lxml"),
    "B411": ("CWE-611", "Import xmlrpc"),
    "B412": ("CWE-200", "Import httpoxy"),
    "B413": ("CWE-327", "Import pycrypto"),
    "B501": ("CWE-295", "Request with no verify"),
    "B502": ("CWE-326", "SSL/TLS with bad version"),
    "B503": ("CWE-326", "SSL/TLS with bad defaults"),
    "B504": ("CWE-326", "SSL/TLS no version"),
    "B505": ("CWE-326", "Weak cryptographic key"),
    "B506": ("CWE-20",  "YAML load"),
    "B507": ("CWE-295", "SSH no host key verification"),
    "B508": ("CWE-326", "Snmp insecure version"),
    "B509": ("CWE-326", "Snmp weak crypto"),
    "B601": ("CWE-78",  "Paramiko exec command"),
    "B602": ("CWE-78",  "Subprocess shell=True"),
    "B603": ("CWE-78",  "Subprocess without shell"),
    "B604": ("CWE-78",  "Function call with shell=True"),
    "B605": ("CWE-78",  "Start process with shell"),
    "B606": ("CWE-78",  "Start process without shell"),
    "B607": ("CWE-78",  "Start process with partial path"),
    "B608": ("CWE-89",  "SQL injection possible"),
    "B609": ("CWE-78",  "Wildcard injection"),
    "B610": ("CWE-89",  "Django extra used"),
    "B611": ("CWE-89",  "Django raw SQL"),
    "B701": ("CWE-94",  "Jinja2 autoescape false"),
    "B702": ("CWE-79",  "Mako templates autoescape"),
    "B703": ("CWE-116", "Django mark_safe"),
}

# ── OWASP Category Map ────────────────────────────────────
OWASP_MAP = {
    "CWE-89":  "A03:2021-Injection",
    "CWE-79":  "A03:2021-Injection",
    "CWE-78":  "A03:2021-Injection",
    "CWE-502": "A08:2021-Software and Data Integrity Failures",
    "CWE-327": "A02:2021-Cryptographic Failures",
    "CWE-326": "A02:2021-Cryptographic Failures",
    "CWE-295": "A07:2021-Identification and Authentication Failures",
    "CWE-259": "A07:2021-Identification and Authentication Failures",
    "CWE-94":  "A03:2021-Injection",
    "CWE-611": "A05:2021-Security Misconfiguration",
    "CWE-601": "A10:2021-Server-Side Request Forgery",
    "CWE-330": "A02:2021-Cryptographic Failures",
}

SEVERITY_CVSS = {
    "HIGH":   8.5,
    "MEDIUM": 5.5,
    "LOW":    2.5,
}


class BanditScanner:
    """
    Runs Bandit on a target directory and parses results
    into normalized vulnerability dictionaries.
    """

    def __init__(self, timeout: int = 120):
        self.timeout = timeout
        self.tool_name = "bandit"

    def scan(self, target_path: str, scan_id: int, repo_id: int) -> Tuple[List[Dict], str]:
        """
        Execute Bandit scan on target_path.
        Returns (vulnerabilities_list, raw_json_output).
        """
        target = Path(target_path)
        if not target.exists():
            logger.error(f"Target path not found: {target_path}")
            return [], "{}"

        cmd = [
            "bandit",
            "-r", str(target),
            "-f", "json",
            "-l",          # low severity and above
            "-i",          # low confidence and above
            "--quiet",
        ]

        logger.info(f"Running Bandit on: {target_path}")
        raw_output = "{}"
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                cwd=str(target.parent)
            )
            # Bandit exits with 1 if issues found — that's normal
            raw_output = result.stdout or result.stderr or "{}"
            if result.returncode not in (0, 1):
                logger.warning(f"Bandit exited with code {result.returncode}")
        except subprocess.TimeoutExpired:
            logger.error("Bandit scan timed out")
            raw_output = json.dumps({"error": "timeout", "results": []})
        except FileNotFoundError:
            logger.warning("Bandit not installed — using AST fallback scanner")
            return self._ast_fallback_scan(target_path, scan_id, repo_id), "{}"
        except Exception as e:
            logger.error(f"Bandit execution error: {e}")
            return [], "{}"

        try:
            data = json.loads(raw_output)
        except json.JSONDecodeError:
            logger.error("Failed to parse Bandit JSON output")
            return [], raw_output

        return self._parse_results(data, scan_id, repo_id, target_path), raw_output

    def _parse_results(self, data: Dict, scan_id: int, repo_id: int,
                       base_path: str) -> List[Dict]:
        """Convert Bandit JSON output to normalized vulnerability dicts."""
        vulnerabilities = []
        issues = data.get("results", [])

        for issue in issues:
            test_id = issue.get("test_id", "B000")
            cwe_info = BANDIT_CWE_MAP.get(test_id, ("CWE-Unknown", "Security Issue"))
            cwe_id, cwe_desc = cwe_info
            severity = issue.get("issue_severity", "MEDIUM").upper()
            owasp = OWASP_MAP.get(cwe_id, "A05:2021-Security Misconfiguration")

            # Relative file path
            file_path = issue.get("filename", "")
            try:
                file_path = os.path.relpath(file_path, base_path)
            except ValueError:
                pass

            code_snippet = issue.get("code", "").strip()
            vuln = {
                "scan_id":          scan_id,
                "repository_id":    repo_id,
                "title":            issue.get("issue_text", cwe_desc),
                "description":      self._build_description(issue, cwe_id),
                "vuln_type":        self._classify_vuln_type(test_id),
                "source":           "SAST",
                "severity":         severity,
                "cvss_score":       SEVERITY_CVSS.get(severity, 5.0),
                "cwe_id":           cwe_id,
                "owasp_category":   owasp,
                "file_path":        file_path,
                "line_number":      issue.get("line_number", 0),
                "code_snippet":     code_snippet[:500],
                "tool_name":        "bandit",
                "tool_confidence":  issue.get("issue_confidence", "MEDIUM"),
                "remediation_notes": self._get_remediation(test_id),
                "remediation_effort": self._get_effort(severity),
            }
            vulnerabilities.append(vuln)

        logger.info(f"Bandit found {len(vulnerabilities)} issues")
        return vulnerabilities

    def _ast_fallback_scan(self, target_path: str, scan_id: int, repo_id: int) -> List[Dict]:
        """
        Pure-Python AST-based fallback when Bandit is not installed.
        Detects common patterns: eval, exec, hardcoded secrets, SQL concatenation.
        """
        vulnerabilities = []
        target = Path(target_path)

        for py_file in target.rglob("*.py"):
            try:
                source = py_file.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(source)
                file_vulns = self._analyze_ast(tree, source, str(py_file), scan_id, repo_id, str(target))
                vulnerabilities.extend(file_vulns)
            except (SyntaxError, UnicodeDecodeError):
                continue
            except Exception as e:
                logger.debug(f"AST parse error for {py_file}: {e}")

        logger.info(f"AST fallback found {len(vulnerabilities)} issues")
        return vulnerabilities

    def _analyze_ast(self, tree: ast.AST, source: str, file_path: str,
                     scan_id: int, repo_id: int, base_path: str) -> List[Dict]:
        """Walk AST and detect dangerous patterns."""
        issues = []
        lines = source.splitlines()

        class PatternVisitor(ast.NodeVisitor):
            def __init__(self):
                self.found = []

            def visit_Call(self, node):
                # eval() / exec() detection
                if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                    self.found.append(("eval_exec", node.lineno, "eval/exec usage detected"))
                # subprocess with shell=True
                if isinstance(node.func, ast.Attribute) and node.func.attr in ("call", "run", "Popen"):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value:
                            self.found.append(("shell_injection", node.lineno, "subprocess shell=True"))
                # pickle.loads
                if isinstance(node.func, ast.Attribute) and node.func.attr in ("loads", "load"):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
                        self.found.append(("deserialization", node.lineno, "pickle.loads() usage"))
                self.generic_visit(node)

            def visit_Assign(self, node):
                # Hardcoded secret patterns in variable assignments
                secret_patterns = re.compile(
                    r"(password|secret|api_key|token|private_key|auth)", re.I
                )
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if secret_patterns.search(target.id):
                            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                                if len(node.value.value) > 3:
                                    self.found.append(("hardcoded_secret", node.lineno,
                                                       f"Hardcoded secret in variable: {target.id}"))
                self.generic_visit(node)

        visitor = PatternVisitor()
        visitor.visit(tree)

        issue_map = {
            "eval_exec": ("CWE-78", "Code Injection via eval/exec", "HIGH", 8.0, "B307",
                          "A03:2021-Injection"),
            "shell_injection": ("CWE-78", "Shell Injection via subprocess", "HIGH", 8.5, "B602",
                                "A03:2021-Injection"),
            "deserialization": ("CWE-502", "Insecure Deserialization (pickle)", "HIGH", 8.0, "B301",
                                "A08:2021-Software and Data Integrity Failures"),
            "hardcoded_secret": ("CWE-259", "Hardcoded Secret Detected", "MEDIUM", 6.5, "B105",
                                 "A07:2021-Identification and Authentication Failures"),
        }

        rel_path = file_path
        try:
            rel_path = os.path.relpath(file_path, base_path)
        except ValueError:
            pass

        for issue_type, lineno, msg in visitor.found:
            cwe_id, title, severity, cvss, bid, owasp = issue_map.get(
                issue_type, ("CWE-Unknown", msg, "MEDIUM", 5.0, "B000", "A05:2021")
            )
            line_content = lines[lineno - 1].strip() if lineno <= len(lines) else ""
            issues.append({
                "scan_id":          scan_id,
                "repository_id":    repo_id,
                "title":            title,
                "description":      f"{msg} at line {lineno}",
                "vuln_type":        issue_type,
                "source":           "SAST",
                "severity":         severity,
                "cvss_score":       cvss,
                "cwe_id":           cwe_id,
                "owasp_category":   owasp,
                "file_path":        rel_path,
                "line_number":      lineno,
                "code_snippet":     line_content[:300],
                "tool_name":        "ast_analyzer",
                "tool_confidence":  "MEDIUM",
                "remediation_notes": self._get_remediation(bid),
                "remediation_effort": "MEDIUM",
            })

        return issues

    def _build_description(self, issue: Dict, cwe_id: str) -> str:
        """Build detailed description for a Bandit issue."""
        text = issue.get("issue_text", "")
        confidence = issue.get("issue_confidence", "")
        more_info = issue.get("more_info", "")
        return (
            f"{text}\n\n"
            f"Detection Confidence: {confidence}\n"
            f"CWE Reference: {cwe_id}\n"
            f"More Info: {more_info}"
        ).strip()

    def _classify_vuln_type(self, test_id: str) -> str:
        """Map Bandit test ID to vulnerability type."""
        type_map = {
            "B1": "assert_usage",
            "B2": "injection",
            "B3": "cryptography",
            "B4": "blacklist_import",
            "B5": "tls_ssl",
            "B6": "injection",
            "B7": "xss",
        }
        prefix = test_id[:2]
        return type_map.get(prefix, "security_issue")

    def _get_remediation(self, test_id: str) -> str:
        """Return remediation advice for a Bandit test ID."""
        remediation_map = {
            "B105": "Never hardcode passwords. Use environment variables or a secrets manager.",
            "B106": "Avoid passing passwords as function arguments. Use secure credential stores.",
            "B107": "Use environment variables for default sensitive values.",
            "B201": "Never enable Flask debug mode in production. Set DEBUG=False.",
            "B301": "Avoid using pickle for deserialization. Use JSON or other safe formats.",
            "B303": "Replace MD5/SHA1 with SHA-256 or stronger for security purposes.",
            "B307": "Never use eval() on untrusted input. Refactor to use safer alternatives.",
            "B501": "Always verify SSL certificates in HTTP requests. Set verify=True.",
            "B602": "Avoid shell=True in subprocess. Use list arguments instead.",
            "B608": "Use parameterized queries instead of string concatenation for SQL.",
            "B701": "Enable Jinja2 autoescape=True to prevent XSS.",
        }
        return remediation_map.get(test_id, "Review the code and follow security best practices.")

    def _get_effort(self, severity: str) -> str:
        """Estimate remediation effort based on severity."""
        return {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}.get(severity, "MEDIUM")
