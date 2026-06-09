"""
reports/__init__.py — Report Generation Engine
Generates PDF, CSV, JSON, and SARIF security reports.
"""
import os
import csv
import json
import io
import logging
from datetime import datetime
from typing import Dict, Optional

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generate security reports in multiple formats."""

    def __init__(self, db):
        self.db = db
        self.report_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports", "generated")
        os.makedirs(self.report_dir, exist_ok=True)

    def generate(self, repo_id: int = None, fmt: str = "json", scan_id: int = None) -> Dict:
        """Generate report in requested format."""
        vulns = self.db.get_vulnerabilities(repo_id=repo_id, scan_id=scan_id, limit=1000)
        stats = self.db.get_vuln_stats(repo_id=repo_id, scan_id=scan_id)
        repo  = self.db.get_repository(repo_id) if repo_id else {}

        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        rname = (repo.get("name", "all") or "all").replace(" ", "_")

        if fmt == "csv":
            return self._generate_csv(vulns, stats, rname, ts)
        elif fmt == "pdf":
            return self._generate_pdf(vulns, stats, repo, rname, ts)
        else:
            return self._generate_json(vulns, stats, repo, rname, ts)

    def _generate_json(self, vulns, stats, repo, name, ts) -> Dict:
        filename = f"security_report_{name}_{ts}.json"
        filepath = os.path.join(self.report_dir, filename)
        report = {
            "report_metadata": {
                "title": "Security Vulnerability Report",
                "generated_at": datetime.utcnow().isoformat(),
                "platform": "HybridSecOps Platform v2.1",
                "repository": repo.get("name", "All Repositories"),
            },
            "executive_summary": stats,
            "vulnerabilities": vulns,
            "total_count": len(vulns),
        }
        with open(filepath, "w") as f:
            json.dump(report, f, indent=2, default=str)
        return {"filename": filename, "filepath": filepath, "format": "json"}

    def _generate_csv(self, vulns, stats, name, ts) -> Dict:
        filename = f"security_report_{name}_{ts}.csv"
        filepath = os.path.join(self.report_dir, filename)
        fieldnames = ["id", "title", "severity", "source", "cwe_id", "cve_id",
                      "owasp_category", "file_path", "line_number", "ai_risk_score",
                      "ai_exploit_prob", "exploitability", "status", "created_at"]
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(vulns)
        return {"filename": filename, "filepath": filepath, "format": "csv"}

    def _generate_pdf(self, vulns, stats, repo, name, ts) -> Dict:
        """Generate PDF report using ReportLab."""
        filename = f"security_report_{name}_{ts}.pdf"
        filepath = os.path.join(self.report_dir, filename)

        try:
            from reportlab.lib.pagesizes import letter, A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.colors import HexColor, white, black
            from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                           Table, TableStyle, HRFlowable)
            from reportlab.lib.units import inch
            from reportlab.lib import colors

            doc = SimpleDocTemplate(filepath, pagesize=A4,
                                    rightMargin=0.75*inch, leftMargin=0.75*inch,
                                    topMargin=inch, bottomMargin=0.75*inch)
            styles = getSampleStyleSheet()
            story  = []

            # Title
            title_style = ParagraphStyle("Title", parent=styles["Title"],
                                         textColor=HexColor("#0d6efd"), fontSize=20)
            story.append(Paragraph("🛡️ Security Vulnerability Report", title_style))
            story.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"]))
            story.append(Paragraph(f"Repository: {repo.get('name', 'All')}", styles["Normal"]))
            story.append(Spacer(1, 0.25*inch))

            # Executive Summary table
            sev_data = [
                ["Severity", "Count"],
                ["CRITICAL", str(stats.get("critical", 0))],
                ["HIGH",     str(stats.get("high",     0))],
                ["MEDIUM",   str(stats.get("medium",   0))],
                ["LOW",      str(stats.get("low",      0))],
                ["TOTAL",    str(stats.get("total",    0))],
            ]
            t = Table(sev_data, colWidths=[3*inch, 1.5*inch])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,0), HexColor("#1a1a2e")),
                ("TEXTCOLOR",  (0,0), (-1,0), white),
                ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
                ("GRID",       (0,0), (-1,-1), 0.5, colors.grey),
                ("BACKGROUND", (0,1), (-1,1), HexColor("#ffe0e0")),  # Critical
                ("BACKGROUND", (0,2), (-1,2), HexColor("#ffeedd")),  # High
                ("FONTNAME",   (0,-1), (-1,-1), "Helvetica-Bold"),
            ]))
            story.append(t)
            story.append(Spacer(1, 0.25*inch))

            # Vulnerability list (top 30)
            story.append(Paragraph("Top Vulnerabilities", styles["Heading2"]))
            for v in vulns[:30]:
                sev_colors = {"CRITICAL": "#ff2d55", "HIGH": "#ff6b35",
                              "MEDIUM": "#ffd60a", "LOW": "#30d158"}
                color = sev_colors.get(v.get("severity", "MEDIUM"), "#666")
                story.append(Paragraph(
                    f'<font color="{color}"><b>[{v.get("severity")}]</b></font> '
                    f'{v.get("title", "Unknown")} — {v.get("cwe_id", "")}',
                    styles["Normal"]
                ))
                story.append(Paragraph(
                    f'File: {v.get("file_path", "N/A")} | Source: {v.get("source")} | '
                    f'Risk: {v.get("ai_risk_score", 0):.2%}',
                    styles["Italic"]
                ))
                story.append(HRFlowable(width="100%", thickness=0.5, color=HexColor("#cccccc")))
                story.append(Spacer(1, 0.05*inch))

            doc.build(story)
            return {"filename": filename, "filepath": filepath, "format": "pdf"}

        except ImportError:
            logger.warning("ReportLab not installed — falling back to JSON")
            return self._generate_json(vulns, stats, {}, name, ts)
        except Exception as e:
            logger.error(f"PDF generation failed: {e}")
            return self._generate_json(vulns, stats, {}, name, ts)
