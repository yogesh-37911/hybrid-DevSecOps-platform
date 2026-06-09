"""
============================================================
sast_engine/__init__.py — SAST Engine Orchestrator
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
Orchestrates Bandit + Semgrep + AST scanners and merges results.
"""

import logging
import time
from typing import List, Dict, Tuple

from .bandit_scanner import BanditScanner
from .semgrep_scanner import SemgrepScanner

logger = logging.getLogger(__name__)


class SASTEngine:
    """
    Unified SAST orchestrator that runs all configured scanners
    and aggregates normalized vulnerability findings.
    """

    def __init__(self, config=None):
        self.bandit = BanditScanner(timeout=120)
        self.semgrep = SemgrepScanner(timeout=180)
        self.config = config or {}

    def run(self, target_path: str, scan_id: int, repo_id: int) -> Dict:
        """
        Execute full SAST scan pipeline.
        Returns dict with vulnerabilities, raw outputs, timing.
        """
        start = time.time()
        all_vulns: List[Dict] = []
        raw_outputs: Dict[str, str] = {}
        scanner_status: Dict[str, str] = {}

        # ── Bandit Scanner ────────────────────────────────────
        logger.info(f"[SAST] Starting Bandit scan on {target_path}")
        try:
            t0 = time.time()
            bandit_vulns, bandit_raw = self.bandit.scan(target_path, scan_id, repo_id)
            raw_outputs["bandit"] = bandit_raw
            all_vulns.extend(bandit_vulns)
            scanner_status["bandit"] = f"OK ({len(bandit_vulns)} findings, {time.time()-t0:.1f}s)"
        except Exception as e:
            logger.error(f"Bandit error: {e}")
            scanner_status["bandit"] = f"ERROR: {str(e)[:100]}"

        # ── Semgrep Scanner ───────────────────────────────────
        logger.info(f"[SAST] Starting Semgrep scan on {target_path}")
        try:
            t0 = time.time()
            semgrep_vulns, semgrep_raw = self.semgrep.scan(target_path, scan_id, repo_id)
            raw_outputs["semgrep"] = semgrep_raw
            all_vulns.extend(semgrep_vulns)
            scanner_status["semgrep"] = f"OK ({len(semgrep_vulns)} findings, {time.time()-t0:.1f}s)"
        except Exception as e:
            logger.error(f"Semgrep error: {e}")
            scanner_status["semgrep"] = f"ERROR: {str(e)[:100]}"

        total_time = time.time() - start
        logger.info(f"[SAST] Completed in {total_time:.1f}s — {len(all_vulns)} total findings")

        return {
            "vulnerabilities":  all_vulns,
            "raw_outputs":      raw_outputs,
            "scanner_status":   scanner_status,
            "duration":         total_time,
            "total_findings":   len(all_vulns),
        }


__all__ = ["SASTEngine", "BanditScanner", "SemgrepScanner"]
