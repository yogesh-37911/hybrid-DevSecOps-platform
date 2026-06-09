"""routes/vulnerabilities.py — Vulnerability explorer blueprint."""
from flask import Blueprint, render_template, request, current_app, jsonify, redirect, url_for, flash
from flask_login import login_required, current_user

vulns_bp = Blueprint("vulns", __name__, url_prefix="/vulnerabilities")

@vulns_bp.route("/")
@login_required
def vulnerabilities():
    severity = request.args.get("severity")
    source   = request.args.get("source")
    status   = request.args.get("status", "open")
    repo_id  = request.args.get("repo_id", type=int)
    limit    = request.args.get("limit", 200, type=int)

    vulns = current_app.db.get_vulnerabilities(
        repo_id=repo_id, severity=severity, status=status, source=source, limit=limit
    )
    stats = current_app.db.get_vuln_stats(repo_id=repo_id)
    repos = current_app.db.get_all_repositories()
    return render_template("vulnerabilities.html",
                          vulnerabilities=vulns, stats=stats,
                          repos=repos, current_filters={
                              "severity": severity, "source": source,
                              "status": status, "repo_id": repo_id
                          })

@vulns_bp.route("/<int:vuln_id>")
@login_required
def detail(vuln_id):
    with current_app.db.get_connection() as conn:
        row = conn.execute("SELECT v.*, r.name as repo_name FROM vulnerabilities v JOIN repositories r ON v.repository_id=r.id WHERE v.id=?", (vuln_id,)).fetchone()
    if not row:
        flash("Vulnerability not found.", "danger")
        return redirect(url_for("vulns.vulnerabilities"))
    vuln = dict(row)
    tickets = current_app.db.get_tickets()
    ticket = next((t for t in tickets if t["vulnerability_id"] == vuln_id), None)
    return render_template("vuln_detail.html", vuln=vuln, ticket=ticket)

@vulns_bp.route("/<int:vuln_id>/status", methods=["POST"])
@login_required
def update_status(vuln_id):
    new_status = request.form.get("status", "open")
    with current_app.db.get_connection() as conn:
        if new_status == "resolved":
            conn.execute("UPDATE vulnerabilities SET status=?, resolved_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?", (new_status, vuln_id))
        else:
            conn.execute("UPDATE vulnerabilities SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (new_status, vuln_id))
    flash(f"Vulnerability status updated to '{new_status}'.", "success")
    return redirect(url_for("vulns.detail", vuln_id=vuln_id))

@vulns_bp.route("/scan/<int:scan_id>")
@login_required
def scan_results(scan_id):
    scan = current_app.db.get_scan(scan_id)
    if not scan:
        flash("Scan not found.", "danger")
        return redirect(url_for("repos.repositories"))
    vulns = current_app.db.get_vulnerabilities(scan_id=scan_id, limit=500)
    stats = current_app.db.get_vuln_stats(scan_id=scan_id)
    repo  = current_app.db.get_repository(scan["repository_id"])
    return render_template("scan_results.html", scan=scan, vulnerabilities=vulns, stats=stats, repo=repo)
