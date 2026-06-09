"""
============================================================
pipeline_runner.py — Core Scan Orchestrator
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
Orchestrates full scan pipeline: SAST→DAST→SCA→IAST→AI scoring
→ deduplication → ticket generation → CI/CD integration.
"""

import os
import sys
import time
import json
import logging
import threading
from typing import Dict, Optional
from datetime import datetime

# Add project root to path
sys.path.insert(0, os.path.dirname(__file__))

from database.db_manager import DatabaseManager
from sast_engine import SASTEngine
from dast_engine import DASTEngine
from sca_engine import SCAEngine
from iast_engine import IASTEngine
from ai_risk_engine import AIRiskEngine
from ci_cd import PipelineEngine

logger = logging.getLogger(__name__)


class PipelineRunner:
    """
    Unified security scan pipeline orchestrator.
    Coordinates all four analysis engines and post-processing.
    """

    def __init__(self, db: DatabaseManager, config=None):
        self.db = db
        self.config = config
        self.sast  = SASTEngine(config)
        self.dast  = DASTEngine(config=config)
        self.sca   = SCAEngine()
        self.iast  = IASTEngine()
        self.ai    = AIRiskEngine(
            model_dir=getattr(config, "MODEL_DIR", None) if config else None
        )
        self.pipeline = PipelineEngine(config)

    def run_full_scan(self, scan_id: int, repo_id: int,
                      target_path: str, target_url: str = None,
                      scan_type: str = "full",
                      simulation_mode: bool = True) -> Dict:
        """
        Execute the complete hybrid scan pipeline.
        
        Args:
            scan_id:         DB scan ID
            repo_id:         DB repository ID
            target_path:     Path to code directory
            target_url:      Target URL for DAST (optional)
            scan_type:       full | sast | dast | sca | iast | quick
            simulation_mode: Use simulated DAST results (for demo)
        
        Returns:
            Complete scan result dict.
        """
        start_time = time.time()
        logger.info(f"[PIPELINE] Starting {scan_type} scan — ID:{scan_id} Repo:{repo_id}")

        all_vulns = []
        sast_vulns, dast_vulns, sca_vulns, iast_vulns = [], [], [], []
        dependencies, sbom_components, runtime_events = [], [], []
        scanner_results = {}

        # ── 1. SAST Engine ────────────────────────────────────
        if scan_type in ("full", "sast", "quick"):
            self._update_scan_status(scan_id, "running", "SAST scanning...")
            try:
                sast_result = self.sast.run(target_path, scan_id, repo_id)
                sast_vulns = sast_result.get("vulnerabilities", [])
                scanner_results["sast"] = {
                    "status": "completed",
                    "count": len(sast_vulns),
                    "duration": sast_result.get("duration", 0),
                    "scanners": sast_result.get("scanner_status", {}),
                }
                logger.info(f"[PIPELINE] SAST: {len(sast_vulns)} findings")
            except Exception as e:
                logger.error(f"[PIPELINE] SAST failed: {e}")
                scanner_results["sast"] = {"status": "error", "error": str(e)}

        # ── 2. SCA Engine ─────────────────────────────────────
        if scan_type in ("full", "sca", "quick"):
            self._update_scan_status(scan_id, "running", "SCA scanning...")
            try:
                sca_result = self.sca.run(target_path, scan_id, repo_id)
                sca_vulns = sca_result.get("vulnerabilities", [])
                dependencies = sca_result.get("dependencies", [])
                sbom_components = sca_result.get("sbom_components", [])
                scanner_results["sca"] = {
                    "status": "completed",
                    "count": len(sca_vulns),
                    "duration": sca_result.get("duration", 0),
                    "deps_found": len(dependencies),
                }
                logger.info(f"[PIPELINE] SCA: {len(sca_vulns)} findings, {len(dependencies)} deps")
            except Exception as e:
                logger.error(f"[PIPELINE] SCA failed: {e}")
                scanner_results["sca"] = {"status": "error", "error": str(e)}

        # ── 3. DAST Engine ────────────────────────────────────
        if scan_type in ("full", "dast"):
            self._update_scan_status(scan_id, "running", "DAST scanning...")
            try:
                dast_url = target_url or "http://localhost:5000"
                if simulation_mode or not target_url:
                    dast_result = self.dast.run_simulated(
                        dast_url, scan_id, repo_id, "medium"
                    )
                else:
                    dast_result = self.dast.run(dast_url, scan_id, repo_id)
                dast_vulns = dast_result.get("vulnerabilities", [])
                scanner_results["dast"] = {
                    "status": "completed",
                    "count": len(dast_vulns),
                    "duration": dast_result.get("duration", 0),
                    "simulated": dast_result.get("simulated", False),
                }
                logger.info(f"[PIPELINE] DAST: {len(dast_vulns)} findings")
            except Exception as e:
                logger.error(f"[PIPELINE] DAST failed: {e}")
                scanner_results["dast"] = {"status": "error", "error": str(e)}

        # ── 4. IAST Engine ────────────────────────────────────
        if scan_type in ("full",) and (sast_vulns or dast_vulns):
            self._update_scan_status(scan_id, "running", "IAST analysis...")
            try:
                iast_result = self.iast.analyze(
                    sast_vulns, dast_vulns, scan_id, repo_id, target_path
                )
                iast_vulns = iast_result.get("vulnerabilities", [])
                runtime_events = iast_result.get("runtime_events", [])
                scanner_results["iast"] = {
                    "status": "completed",
                    "count": len(iast_vulns),
                    "confirmed_count": iast_result.get("confirmed_count", 0),
                    "duration": iast_result.get("duration", 0),
                }
                logger.info(f"[PIPELINE] IAST: {len(iast_vulns)} findings, "
                           f"{iast_result.get('confirmed_count', 0)} confirmed")
            except Exception as e:
                logger.error(f"[PIPELINE] IAST failed: {e}")
                scanner_results["iast"] = {"status": "error", "error": str(e)}

        # ── 5. AI Correlation + Deduplication ─────────────────
        self._update_scan_status(scan_id, "running", "AI risk scoring...")
        try:
            # Merge all findings
            all_vulns_raw = sast_vulns + dast_vulns + sca_vulns + iast_vulns

            # Correlate + deduplicate
            correlated = self.ai.correlate(sast_vulns, dast_vulns, sca_vulns, iast_vulns)

            # Score each vulnerability with ML model
            scored = self.ai.prioritize(correlated)
            all_vulns = scored

            scanner_results["ai"] = {
                "status": "completed",
                "total_before_dedup": len(all_vulns_raw),
                "total_after_dedup": len([v for v in scored if not v.get("is_duplicate")]),
                "duplicates_removed": len([v for v in scored if v.get("is_duplicate")]),
            }
            logger.info(f"[PIPELINE] AI scoring: {len(scored)} total, "
                       f"{scanner_results['ai']['duplicates_removed']} duplicates")
        except Exception as e:
            logger.error(f"[PIPELINE] AI scoring failed: {e}")
            all_vulns = sast_vulns + dast_vulns + sca_vulns + iast_vulns
            scanner_results["ai"] = {"status": "error", "error": str(e)}

        # ── 6. Persist to Database ────────────────────────────
        saved_ids = []
        for vuln in all_vulns:
            try:
                vid = self.db.save_vulnerability(vuln)
                vuln["id"] = vid
                saved_ids.append(vid)
            except Exception as e:
                logger.debug(f"Vuln save error: {e}")

        # Save dependencies
        for dep in dependencies:
            try:
                self.db.save_vulnerability  # deps have own method
                from database.db_manager import DatabaseManager
                self.db.save_dependency(dep) if hasattr(self.db, 'save_dependency') else None
            except Exception:
                pass

        # Save SBOM components
        for comp in sbom_components:
            try:
                self.db.save_sbom_component(comp)
            except Exception:
                pass

        # Save runtime events
        for event in runtime_events:
            try:
                self.db.save_runtime_event(event)
            except Exception:
                pass

        # ── 7. Compute Vulnerability Statistics ───────────────
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        source_counts = {"sast": 0, "dast": 0, "sca": 0, "iast": 0}
        risk_scores = []

        for v in all_vulns:
            if not v.get("is_duplicate") and not v.get("is_false_positive"):
                sev = v.get("severity", "LOW").lower()
                if sev in severity_counts:
                    severity_counts[sev] += 1
                src = v.get("source", "SAST").lower()
                if src in source_counts:
                    source_counts[src] += 1
                if v.get("ai_risk_score"):
                    risk_scores.append(v["ai_risk_score"])

        total_unique = sum(severity_counts.values())
        avg_risk = sum(risk_scores) / len(risk_scores) if risk_scores else 0
        # Normalize to 0-100 scale
        pipeline_risk_score = round(avg_risk * 100, 1)

        # ── 8. Generate Remediation Tickets ───────────────────
        ticket_count = 0
        high_priority = [v for v in all_vulns
                        if not v.get("is_duplicate") and
                        v.get("severity") in ("CRITICAL", "HIGH") and
                        v.get("id")]
        for vuln in high_priority[:20]:  # Auto-create tickets for top 20
            try:
                ticket_data = self.ai.generate_ticket_data(vuln)
                if ticket_data.get("vulnerability_id"):
                    self.db.create_ticket(ticket_data)
                    ticket_count += 1
            except Exception as e:
                logger.debug(f"Ticket creation error: {e}")

        # ── 9. Update Scan Record ─────────────────────────────
        duration = time.time() - start_time
        scan_update = {
            "status":         "completed",
            "total_vulns":    total_unique,
            "critical_count": severity_counts["critical"],
            "high_count":     severity_counts["high"],
            "medium_count":   severity_counts["medium"],
            "low_count":      severity_counts["low"],
            "info_count":     severity_counts["info"],
            "risk_score":     pipeline_risk_score,
            "duration_secs":  round(duration, 1),
            "completed_at":   datetime.utcnow().isoformat(),
        }
        self.db.update_scan(scan_id, scan_update)

        # Record metrics
        self.db.record_metric("risk_score", pipeline_risk_score, repo_id, {
            "scan_id": scan_id, "total": total_unique
        })
        self.db.record_metric("vuln_count", total_unique, repo_id)

        # Update repo risk score
        self.db.update_repository_risk(repo_id, pipeline_risk_score)

        logger.info(
            f"[PIPELINE] Completed in {duration:.1f}s — "
            f"{total_unique} unique vulns | "
            f"Critical:{severity_counts['critical']} High:{severity_counts['high']} | "
            f"Risk:{pipeline_risk_score:.1f} | "
            f"Tickets:{ticket_count}"
        )

        return {
            "scan_id":           scan_id,
            "repo_id":           repo_id,
            "status":            "completed",
            "total_vulns":       total_unique,
            "severity_counts":   severity_counts,
            "source_counts":     source_counts,
            "risk_score":        pipeline_risk_score,
            "duration":          round(duration, 1),
            "scanner_results":   scanner_results,
            "tickets_created":   ticket_count,
            "vulnerabilities":   all_vulns[:50],  # Return top 50 for response
        }

    def _update_scan_status(self, scan_id: int, status: str, message: str = ""):
        """Update scan status in DB (called during pipeline stages)."""
        try:
            self.db.update_scan(scan_id, {"status": status})
        except Exception:
            pass

    def run_in_background(self, scan_id: int, repo_id: int,
                          target_path: str, **kwargs):
        """Launch pipeline in a background thread."""
        thread = threading.Thread(
            target=self._background_wrapper,
            args=(scan_id, repo_id, target_path),
            kwargs=kwargs,
            daemon=True,
        )
        thread.start()
        logger.info(f"[PIPELINE] Background scan started (scan_id={scan_id})")
        return thread

    def _background_wrapper(self, scan_id: int, repo_id: int,
                            target_path: str, **kwargs):
        """Background thread wrapper with error handling."""
        try:
            self.run_full_scan(scan_id, repo_id, target_path, **kwargs)
        except Exception as e:
            logger.error(f"[PIPELINE] Background scan failed: {e}")
            try:
                self.db.update_scan(scan_id, {
                    "status": "failed",
                    "error_message": str(e)[:500],
                    "completed_at": datetime.utcnow().isoformat(),
                })
            except Exception:
                pass
