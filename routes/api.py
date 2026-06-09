"""
routes/api.py — REST API Blueprint
Provides JSON endpoints for all platform operations.
"""
import os
import json
from flask import Blueprint, jsonify, request, current_app
from flask_login import login_required, current_user

api_bp = Blueprint("api", __name__, url_prefix="/api")


# ── Dashboard Stats ───────────────────────────────────────
@api_bp.route("/dashboard/stats")
@login_required
def dashboard_stats():
    stats = current_app.db.get_dashboard_stats()
    return jsonify(stats)


# ── Scan Trigger ──────────────────────────────────────────
@api_bp.route("/scan/trigger", methods=["POST"])
@login_required
def trigger_scan():
    data = request.get_json() or {}
    repo_id     = data.get("repo_id")
    scan_type   = data.get("scan_type", "full")
    target_url  = data.get("target_url")
    branch      = data.get("branch", "main")
    sim_mode    = data.get("simulation_mode", True)

    if not repo_id:
        return jsonify({"error": "repo_id required"}), 400

    repo = current_app.db.get_repository(repo_id)
    if not repo:
        return jsonify({"error": "Repository not found"}), 404

    scan_id = current_app.db.create_scan(
        repo_id, scan_type, "api", branch
    )

    # Get target path (sample repo or default)
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sample_path = os.path.join(base_dir, "sample_repos", "vulnerable_flask_app")
    target_path = repo.get("local_path") or sample_path

    current_app.runner.run_in_background(
        scan_id, repo_id, target_path,
        target_url=target_url,
        scan_type=scan_type,
        simulation_mode=sim_mode,
    )

    current_app.audit_log("trigger_scan", "scan", scan_id,
                          {"repo_id": repo_id, "scan_type": scan_type})

    return jsonify({
        "scan_id": scan_id,
        "status":  "running",
        "message": f"{scan_type.upper()} scan started",
    })


@api_bp.route("/scan/<int:scan_id>/status")
@login_required
def scan_status(scan_id):
    scan = current_app.db.get_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    stats = current_app.db.get_vuln_stats(scan_id=scan_id)
    return jsonify({**scan, "stats": stats})


# ── Vulnerabilities ───────────────────────────────────────
@api_bp.route("/vulnerabilities")
@login_required
def list_vulnerabilities():
    repo_id  = request.args.get("repo_id", type=int)
    scan_id  = request.args.get("scan_id", type=int)
    severity = request.args.get("severity")
    source   = request.args.get("source")
    status   = request.args.get("status", "open")
    limit    = request.args.get("limit", 100, type=int)
    vulns = current_app.db.get_vulnerabilities(
        scan_id=scan_id, repo_id=repo_id,
        severity=severity, status=status, source=source, limit=limit
    )
    return jsonify({"vulnerabilities": vulns, "count": len(vulns)})


@api_bp.route("/vulnerabilities/<int:vuln_id>/update", methods=["POST"])
@login_required
def update_vulnerability(vuln_id):
    data = request.get_json() or {}
    allowed = {"status", "assigned_to", "is_false_positive", "remediation_notes"}
    update = {k: v for k, v in data.items() if k in allowed}
    if not update:
        return jsonify({"error": "No valid fields to update"}), 400
    with current_app.db.get_connection() as conn:
        fields = ", ".join(f"{k}=?" for k in update)
        conn.execute(
            f"UPDATE vulnerabilities SET {fields}, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            list(update.values()) + [vuln_id]
        )
    current_app.audit_log("update_vuln", "vulnerability", vuln_id, update)
    return jsonify({"success": True, "vuln_id": vuln_id})


# ── Repositories ──────────────────────────────────────────
@api_bp.route("/repositories", methods=["GET"])
@login_required
def list_repos():
    repos = current_app.db.get_all_repositories()
    return jsonify({"repositories": repos})


@api_bp.route("/repositories", methods=["POST"])
@login_required
def create_repo():
    data = request.get_json() or {}
    if not data.get("name"):
        return jsonify({"error": "name required"}), 400
    data["owner_id"] = current_user.id
    repo_id = current_app.db.create_repository(data)
    current_app.audit_log("create_repo", "repository", repo_id, {"name": data["name"]})
    return jsonify({"repo_id": repo_id, "success": True}), 201


# ── Pipeline ──────────────────────────────────────────────
@api_bp.route("/pipeline/score", methods=["POST"])
@login_required
def pipeline_score():
    """API endpoint for CI/CD systems to get current risk score."""
    data = request.get_json() or {}
    repo_name = data.get("repo", "")
    repos = current_app.db.get_all_repositories()
    repo = next((r for r in repos if r["name"] == repo_name), None)
    if not repo:
        return jsonify({"risk_score": 0, "gate": "passed", "repo": repo_name})

    metrics = current_app.db.get_metrics("risk_score", repo["id"], days=7)
    risk_score = metrics[-1]["metric_value"] if metrics else repo.get("risk_score", 0)

    gate = current_app.pipeline_engine.evaluate_security_gate(
        current_app.db.get_vuln_stats(repo_id=repo["id"]),
        risk_score
    )
    return jsonify({
        "risk_score": risk_score,
        "gate":       gate["status"],
        "reason":     gate["reason"],
        "repo":       repo_name,
    })


@api_bp.route("/pipeline/webhook", methods=["POST"])
def pipeline_webhook():
    """Receive CI/CD pipeline status webhooks."""
    data = request.get_json() or {}
    # Log the webhook
    current_app.db.log_audit(0, "ci_system", "webhook_received", "pipeline", None, data, request.remote_addr)
    return jsonify({"received": True})


# ── Tickets ───────────────────────────────────────────────
@api_bp.route("/tickets")
@login_required
def list_tickets():
    status   = request.args.get("status")
    severity = request.args.get("severity")
    limit    = request.args.get("limit", 50, type=int)
    tickets  = current_app.db.get_tickets(status=status, severity=severity, limit=limit)
    return jsonify({"tickets": tickets, "count": len(tickets)})


@api_bp.route("/tickets/<int:ticket_id>/update", methods=["POST"])
@login_required
def update_ticket(ticket_id):
    data = request.get_json() or {}
    allowed = {"status", "assigned_to", "resolution_notes"}
    update = {k: v for k, v in data.items() if k in allowed}
    if "status" in update and update["status"] == "closed":
        update["closed_at"] = "CURRENT_TIMESTAMP"
    with current_app.db.get_connection() as conn:
        fields = ", ".join(f"{k}=?" for k in update if k != "closed_at")
        values = [v for k, v in update.items() if k != "closed_at"]
        if "closed_at" in update:
            fields += ", closed_at=CURRENT_TIMESTAMP"
        if fields:
            conn.execute(
                f"UPDATE remediation_tickets SET {fields}, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                values + [ticket_id]
            )
    return jsonify({"success": True})


# ── Metrics ───────────────────────────────────────────────
@api_bp.route("/metrics/<metric_type>")
@login_required
def get_metrics(metric_type):
    repo_id = request.args.get("repo_id", type=int)
    days    = request.args.get("days", 30, type=int)
    metrics = current_app.db.get_metrics(metric_type, repo_id=repo_id, days=days)
    return jsonify({"metrics": metrics, "metric_type": metric_type})


# ── Reports ───────────────────────────────────────────────
@api_bp.route("/reports/generate", methods=["POST"])
@login_required
def generate_report():
    data    = request.get_json() or {}
    repo_id = data.get("repo_id")
    fmt     = data.get("format", "json")  # json | csv | pdf
    scan_id = data.get("scan_id")

    try:
        result = current_app.report_gen.generate(repo_id, fmt, scan_id)
        return jsonify({"success": True, "file": result.get("filename"), "format": fmt})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── SBOM ─────────────────────────────────────────────────
@api_bp.route("/sbom/<int:repo_id>")
@login_required
def get_sbom(repo_id):
    scan_id = request.args.get("scan_id", type=int)
    components = current_app.db.get_sbom_components(repo_id, scan_id)
    return jsonify({"components": components, "count": len(components)})


# ── CI/CD Pipeline Runs ───────────────────────────────────
@api_bp.route("/pipeline/runs")
@login_required
def pipeline_runs():
    repo_id = request.args.get("repo_id", type=int)
    limit   = request.args.get("limit", 20, type=int)
    runs    = current_app.db.get_pipeline_runs(repo_id=repo_id, limit=limit)
    return jsonify({"runs": runs})


# ── SARIF Export ──────────────────────────────────────────
@api_bp.route("/export/sarif/<int:scan_id>")
@login_required
def export_sarif(scan_id):
    vulns = current_app.db.get_vulnerabilities(scan_id=scan_id)
    sarif = {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "HybridSecOps Platform",
                    "version": "2.1.0",
                    "rules": []
                }
            },
            "results": [
                {
                    "ruleId": v.get("cwe_id", "UNKNOWN"),
                    "level": {"CRITICAL": "error", "HIGH": "error",
                              "MEDIUM": "warning", "LOW": "note"}.get(v.get("severity"), "warning"),
                    "message": {"text": v.get("title", "")},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": v.get("file_path", "")},
                            "region": {"startLine": v.get("line_number", 1)}
                        }
                    }]
                }
                for v in vulns
            ]
        }]
    }
    return jsonify(sarif)
