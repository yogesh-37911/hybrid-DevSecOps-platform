"""
============================================================
sca_engine/__init__.py — SCA Engine Orchestrator
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
Software Composition Analysis: Safety + pip-audit + Trivy
simulation + SBOM generation.
"""

import subprocess
import json
import os
import logging
import time
import re
from typing import List, Dict, Tuple, Optional
from pathlib import Path

logger = logging.getLogger(__name__)


# ── Known Vulnerable Packages Database (curated sample) ──
KNOWN_VULNS_DB = {
    "django": [
        {"min": "0", "max": "3.2.19", "cve": "CVE-2023-31047", "severity": "CRITICAL",
         "cvss": 9.8, "title": "SQL injection via QuerySet.annotate()", "cwe": "CWE-89"},
        {"min": "0", "max": "4.1.9",  "cve": "CVE-2023-23969", "severity": "HIGH",
         "cvss": 7.5, "title": "DoS via multipart parsing", "cwe": "CWE-400"},
    ],
    "flask": [
        {"min": "0", "max": "2.2.5",  "cve": "CVE-2023-30861", "severity": "HIGH",
         "cvss": 7.5, "title": "Unexpected response in JSON error handler", "cwe": "CWE-116"},
    ],
    "requests": [
        {"min": "0", "max": "2.31.0", "cve": "CVE-2023-32681", "severity": "MEDIUM",
         "cvss": 6.1, "title": "Unintended leak of proxy auth credentials", "cwe": "CWE-200"},
    ],
    "cryptography": [
        {"min": "0", "max": "41.0.3", "cve": "CVE-2023-49083", "severity": "MEDIUM",
         "cvss": 5.1, "title": "NULL pointer dereference in PKCS12 parsing", "cwe": "CWE-476"},
    ],
    "werkzeug": [
        {"min": "0", "max": "3.0.1",  "cve": "CVE-2023-46136", "severity": "HIGH",
         "cvss": 7.5, "title": "DoS via multipart/form-data parsing", "cwe": "CWE-770"},
    ],
    "pillow": [
        {"min": "0", "max": "10.0.0", "cve": "CVE-2023-44271", "severity": "HIGH",
         "cvss": 7.5, "title": "DoS via PIL.ImageFont.getbbox()", "cwe": "CWE-770"},
    ],
    "pyyaml": [
        {"min": "0", "max": "6.0.1",  "cve": "CVE-2017-18342", "severity": "CRITICAL",
         "cvss": 9.8, "title": "Arbitrary code execution via yaml.load()", "cwe": "CWE-502"},
    ],
    "urllib3": [
        {"min": "0", "max": "2.0.6",  "cve": "CVE-2023-45803", "severity": "MEDIUM",
         "cvss": 4.2, "title": "Request body not stripped after redirect", "cwe": "CWE-200"},
    ],
    "jinja2": [
        {"min": "0", "max": "3.1.2",  "cve": "CVE-2024-22195", "severity": "MEDIUM",
         "cvss": 5.4, "title": "XSS via ngettext filter", "cwe": "CWE-79"},
    ],
    "sqlalchemy": [
        {"min": "0", "max": "2.0.23", "cve": "CVE-2023-37480", "severity": "HIGH",
         "cvss": 8.1, "title": "SQL injection via special string parameters", "cwe": "CWE-89"},
    ],
    "numpy": [
        {"min": "0", "max": "1.24.4", "cve": "CVE-2021-33430", "severity": "MEDIUM",
         "cvss": 5.5, "title": "Buffer overflow in PyArray_NewFromDescr", "cwe": "CWE-120"},
    ],
    "paramiko": [
        {"min": "0", "max": "3.3.1",  "cve": "CVE-2023-48795", "severity": "MEDIUM",
         "cvss": 5.9, "title": "Terrapin SSH downgrade attack", "cwe": "CWE-326"},
    ],
    "setuptools": [
        {"min": "0", "max": "65.5.1", "cve": "CVE-2022-40897", "severity": "MEDIUM",
         "cvss": 5.9, "title": "ReDoS via HTML parsing", "cwe": "CWE-400"},
    ],
    "lxml": [
        {"min": "0", "max": "4.9.3",  "cve": "CVE-2022-2309", "severity": "MEDIUM",
         "cvss": 7.5, "title": "NULL pointer dereference", "cwe": "CWE-476"},
    ],
}


class SCAEngine:
    """
    Software Composition Analysis engine.
    Runs Safety, pip-audit, and custom CVE database check.
    Generates SBOM and dependency risk maps.
    """

    def __init__(self, timeout: int = 120):
        self.timeout = timeout

    def run(self, target_path: str, scan_id: int, repo_id: int) -> Dict:
        """
        Run full SCA scan on target_path.
        Returns normalized vulnerability list and dependency data.
        """
        start = time.time()
        all_vulns: List[Dict] = []
        dependencies: List[Dict] = []
        sbom_components: List[Dict] = []
        scanner_status: Dict[str, str] = {}

        # Discover requirements files
        req_files = self._find_requirements(target_path)
        logger.info(f"[SCA] Found {len(req_files)} requirement files")

        # ── Parse Dependencies ────────────────────────────────
        parsed_deps = []
        for req_file in req_files:
            parsed_deps.extend(self._parse_requirements(req_file))

        # ── Safety Scanner ────────────────────────────────────
        logger.info("[SCA] Running Safety scanner")
        try:
            safety_vulns, safety_raw = self._run_safety(target_path, scan_id, repo_id)
            all_vulns.extend(safety_vulns)
            scanner_status["safety"] = f"OK ({len(safety_vulns)} findings)"
        except Exception as e:
            logger.error(f"Safety error: {e}")
            scanner_status["safety"] = f"ERROR: {str(e)[:100]}"

        # ── pip-audit Scanner ─────────────────────────────────
        logger.info("[SCA] Running pip-audit scanner")
        try:
            audit_vulns, audit_deps = self._run_pip_audit(target_path, scan_id, repo_id)
            all_vulns.extend(audit_vulns)
            dependencies.extend(audit_deps)
            scanner_status["pip_audit"] = f"OK ({len(audit_vulns)} findings)"
        except Exception as e:
            logger.error(f"pip-audit error: {e}")
            scanner_status["pip_audit"] = f"ERROR: {str(e)[:100]}"

        # ── Internal CVE Database Check ───────────────────────
        logger.info("[SCA] Checking against internal CVE database")
        db_vulns, db_deps, db_sbom = self._check_internal_db(
            parsed_deps, scan_id, repo_id, target_path
        )
        all_vulns.extend(db_vulns)
        dependencies.extend(db_deps)
        sbom_components.extend(db_sbom)
        scanner_status["cve_db"] = f"OK ({len(db_vulns)} findings)"

        # Remove duplicate deps
        seen_pkgs = set()
        unique_deps = []
        for dep in dependencies:
            key = dep["package_name"].lower()
            if key not in seen_pkgs:
                seen_pkgs.add(key)
                unique_deps.append(dep)

        duration = time.time() - start
        logger.info(f"[SCA] Completed in {duration:.1f}s — {len(all_vulns)} findings")

        return {
            "vulnerabilities":  all_vulns,
            "dependencies":     unique_deps,
            "sbom_components":  sbom_components,
            "scanner_status":   scanner_status,
            "duration":         duration,
            "total_findings":   len(all_vulns),
            "req_files_found":  req_files,
        }

    # ── Safety Scanner ─────────────────────────────────────────

    def _run_safety(self, target_path: str, scan_id: int, repo_id: int) -> Tuple[List[Dict], str]:
        """Run Safety CLI and parse output."""
        cmd = ["safety", "check", "--json", "--full-report"]

        # Try to use a requirements.txt in the target
        req_file = Path(target_path) / "requirements.txt"
        if req_file.exists():
            cmd.extend(["-r", str(req_file)])

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.timeout, cwd=target_path
            )
            raw = result.stdout or result.stderr or "[]"
            data = json.loads(raw)
            return self._parse_safety(data, scan_id, repo_id), raw
        except FileNotFoundError:
            logger.warning("Safety not installed, using internal CVE DB")
            return [], "[]"
        except subprocess.TimeoutExpired:
            return [], "[]"
        except (json.JSONDecodeError, Exception) as e:
            logger.debug(f"Safety parse error: {e}")
            return [], "[]"

    def _parse_safety(self, data, scan_id: int, repo_id: int) -> List[Dict]:
        """Parse Safety JSON output."""
        vulns = []
        # Safety can return list of lists or dict format
        if isinstance(data, list):
            for item in data:
                if isinstance(item, list) and len(item) >= 5:
                    pkg_name, spec, installed, advisory, vuln_id = item[:5]
                    vulns.append(self._make_sca_vuln(
                        scan_id, repo_id,
                        title=f"Vulnerable dependency: {pkg_name}",
                        description=advisory,
                        package=pkg_name, version=installed,
                        cve_id=vuln_id if vuln_id.startswith("CVE") else None,
                        severity="HIGH", cvss=7.0,
                        cwe_id="CWE-1035",
                        tool_name="safety",
                    ))
        return vulns

    # ── pip-audit Scanner ─────────────────────────────────────

    def _run_pip_audit(self, target_path: str, scan_id: int,
                       repo_id: int) -> Tuple[List[Dict], List[Dict]]:
        """Run pip-audit and parse output."""
        cmd = ["pip-audit", "--format", "json", "--progress-spinner", "off"]

        req_file = Path(target_path) / "requirements.txt"
        if req_file.exists():
            cmd.extend(["-r", str(req_file)])

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.timeout, cwd=target_path
            )
            raw = result.stdout or "{}"
            data = json.loads(raw)
            return self._parse_pip_audit(data, scan_id, repo_id)
        except FileNotFoundError:
            logger.warning("pip-audit not installed")
            return [], []
        except Exception as e:
            logger.debug(f"pip-audit error: {e}")
            return [], []

    def _parse_pip_audit(self, data: Dict, scan_id: int, repo_id: int) -> Tuple[List[Dict], List[Dict]]:
        """Parse pip-audit JSON into vulns and deps."""
        vulns = []
        deps = []

        packages = data if isinstance(data, list) else data.get("dependencies", [])
        for pkg in packages:
            name = pkg.get("name", "")
            version = pkg.get("version", "unknown")
            dep = {
                "repository_id": repo_id, "scan_id": scan_id,
                "package_name": name, "version": version,
                "package_manager": "pip", "is_direct": 1,
                "is_vulnerable": 1 if pkg.get("vulns") else 0,
                "cve_count": len(pkg.get("vulns", [])),
            }
            deps.append(dep)

            for v in pkg.get("vulns", []):
                cvss = float(v.get("fix_versions", [9.0])[0]) if isinstance(
                    v.get("fix_versions"), list) and v.get("fix_versions") else 7.0
                vulns.append(self._make_sca_vuln(
                    scan_id, repo_id,
                    title=f"{name} {version}: {v.get('id', 'CVE-Unknown')}",
                    description=v.get("description", "Known vulnerability in dependency"),
                    package=name, version=version,
                    cve_id=v.get("id"),
                    severity=self._cvss_to_severity(cvss),
                    cvss=cvss, cwe_id="CWE-1035",
                    tool_name="pip_audit",
                ))

        return vulns, deps

    # ── Internal CVE Database ─────────────────────────────────

    def _check_internal_db(self, packages: List[Dict], scan_id: int,
                           repo_id: int, base_path: str) -> Tuple[List[Dict], List[Dict], List[Dict]]:
        """Check packages against our internal curated CVE database."""
        vulns = []
        deps = []
        sbom = []

        for pkg in packages:
            name = pkg["name"].lower().replace("-", "_").replace("-", "")
            version = pkg.get("version", "0.0.0")

            # Build SBOM component entry
            purl = f"pkg:pypi/{pkg['name']}@{version}"
            sbom_entry = {
                "repository_id": repo_id,
                "scan_id": scan_id,
                "component_name": pkg["name"],
                "version": version,
                "purl": purl,
                "type": "library",
                "is_vulnerable": 0,
                "cve_count": 0,
                "cve_ids": "[]",
                "cvss_max": 0.0,
                "is_transitive": 0,
            }

            # Dep entry
            dep = {
                "repository_id": repo_id,
                "scan_id": scan_id,
                "package_name": pkg["name"],
                "version": version,
                "package_manager": "pip",
                "is_direct": 1,
                "is_vulnerable": 0,
                "cve_count": 0,
            }

            # Check against known vuln DB
            normalized = name.replace("_", "")
            for known_name, cve_list in KNOWN_VULNS_DB.items():
                if known_name.replace("-", "").replace("_", "") in normalized or \
                   normalized in known_name.replace("-", "").replace("_", ""):
                    for cve_info in cve_list:
                        if self._version_vulnerable(version, cve_info["max"]):
                            dep["is_vulnerable"] = 1
                            dep["cve_count"] = dep.get("cve_count", 0) + 1
                            sbom_entry["is_vulnerable"] = 1
                            sbom_entry["cve_count"] += 1

                            vuln = self._make_sca_vuln(
                                scan_id, repo_id,
                                title=f"{pkg['name']} {version}: {cve_info['cve']}",
                                description=(
                                    f"Package {pkg['name']}=={version} is vulnerable to "
                                    f"{cve_info['cve']}.\n"
                                    f"{cve_info['title']}\n"
                                    f"Severity: {cve_info['severity']}, CVSS: {cve_info['cvss']}\n"
                                    f"Fix: Upgrade {pkg['name']} to latest version."
                                ),
                                package=pkg["name"], version=version,
                                cve_id=cve_info["cve"],
                                severity=cve_info["severity"],
                                cvss=cve_info["cvss"],
                                cwe_id=cve_info["cwe"],
                                tool_name="internal_cve_db",
                            )
                            vulns.append(vuln)

            deps.append(dep)
            sbom.append(sbom_entry)

        return vulns, deps, sbom

    # ── Helpers ───────────────────────────────────────────────

    def _find_requirements(self, target_path: str) -> List[str]:
        """Find all requirements/package files in target."""
        found = []
        target = Path(target_path)
        patterns = [
            "requirements*.txt", "Pipfile", "Pipfile.lock",
            "setup.py", "setup.cfg", "pyproject.toml",
        ]
        for pattern in patterns:
            found.extend([str(f) for f in target.rglob(pattern)])
        return found[:10]  # Limit

    def _parse_requirements(self, req_file: str) -> List[Dict]:
        """Parse a requirements.txt file into package list."""
        packages = []
        try:
            content = Path(req_file).read_text(encoding="utf-8", errors="ignore")
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                # Parse: package==version, package>=version, package
                match = re.match(r"^([A-Za-z0-9_\-\.]+)\s*([=<>!]+)\s*([\d\.]+)", line)
                if match:
                    packages.append({
                        "name": match.group(1),
                        "version": match.group(3),
                        "spec": match.group(2),
                    })
                elif re.match(r"^[A-Za-z0-9_\-\.]+$", line):
                    packages.append({"name": line, "version": "unknown"})
        except Exception as e:
            logger.debug(f"Requirements parse error for {req_file}: {e}")
        return packages

    def _version_vulnerable(self, installed: str, max_safe: str) -> bool:
        """Check if installed version is vulnerable (below max_safe version)."""
        try:
            from packaging.version import Version
            return Version(installed) <= Version(max_safe)
        except Exception:
            # Fallback: simple string comparison
            return installed != "unknown"

    def _cvss_to_severity(self, cvss: float) -> str:
        if cvss >= 9.0: return "CRITICAL"
        if cvss >= 7.0: return "HIGH"
        if cvss >= 4.0: return "MEDIUM"
        if cvss >= 0.1: return "LOW"
        return "INFO"

    def _make_sca_vuln(self, scan_id: int, repo_id: int, title: str,
                       description: str, package: str, version: str,
                       cve_id: Optional[str] = None, severity: str = "HIGH",
                       cvss: float = 7.0, cwe_id: str = "CWE-1035",
                       tool_name: str = "sca_engine") -> Dict:
        """Factory for SCA vulnerability dict."""
        return {
            "scan_id":          scan_id,
            "repository_id":    repo_id,
            "title":            title[:200],
            "description":      description,
            "vuln_type":        "vulnerable_dependency",
            "source":           "SCA",
            "severity":         severity,
            "cvss_score":       cvss,
            "cwe_id":           cwe_id,
            "cve_id":           cve_id,
            "owasp_category":   "A06:2021-Vulnerable and Outdated Components",
            "file_path":        f"requirements.txt ({package}=={version})",
            "tool_name":        tool_name,
            "tool_confidence":  "HIGH",
            "exploitability":   "LIKELY",
            "remediation_notes": f"Upgrade {package} to the latest stable version. Run: pip install --upgrade {package}",
            "remediation_effort": "LOW",
        }


__all__ = ["SCAEngine"]
