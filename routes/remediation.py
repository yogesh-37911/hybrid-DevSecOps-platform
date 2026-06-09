"""routes/remediation.py — Remediation center blueprint."""
from flask import Blueprint, render_template, request, current_app, redirect, url_for, flash
from flask_login import login_required, current_user

rem_bp = Blueprint("remediation", __name__, url_prefix="/remediation")

@rem_bp.route("/")
@login_required
def remediation():
    status   = request.args.get("status")
    severity = request.args.get("severity")
    tickets  = current_app.db.get_tickets(status=status, severity=severity, limit=200)
    stats = {
        "total":       len(tickets),
        "open":        sum(1 for t in tickets if t["status"] == "open"),
        "in_progress": sum(1 for t in tickets if t["status"] == "in_progress"),
        "closed":      sum(1 for t in tickets if t["status"] == "closed"),
        "critical":    sum(1 for t in tickets if t["severity"] == "CRITICAL"),
        "high":        sum(1 for t in tickets if t["severity"] == "HIGH"),
    }
    return render_template("remediation.html", tickets=tickets, stats=stats,
                          current_filters={"status": status, "severity": severity})

@rem_bp.route("/<int:ticket_id>")
@login_required
def detail(ticket_id):
    with current_app.db.get_connection() as conn:
        row = conn.execute(
            """SELECT rt.*, v.title as vuln_title, v.file_path, v.line_number,
               v.code_snippet, v.cwe_id, v.cve_id, v.owasp_category,
               v.ai_risk_score, v.ai_exploit_prob, v.source as vuln_source
               FROM remediation_tickets rt
               JOIN vulnerabilities v ON rt.vulnerability_id = v.id
               WHERE rt.id=?""", (ticket_id,)
        ).fetchone()
    if not row:
        flash("Ticket not found.", "danger")
        return redirect(url_for("remediation.remediation"))
    return render_template("ticket_detail.html", ticket=dict(row))

@rem_bp.route("/<int:ticket_id>/update", methods=["POST"])
@login_required
def update(ticket_id):
    new_status = request.form.get("status", "open")
    notes      = request.form.get("resolution_notes", "")
    with current_app.db.get_connection() as conn:
        if new_status == "closed":
            conn.execute(
                "UPDATE remediation_tickets SET status=?, resolution_notes=?, closed_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (new_status, notes, ticket_id)
            )
        else:
            conn.execute(
                "UPDATE remediation_tickets SET status=?, resolution_notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (new_status, notes, ticket_id)
            )
    current_app.audit_log("update_ticket", "ticket", ticket_id, {"status": new_status})
    flash(f"Ticket updated to '{new_status}'.", "success")
    return redirect(url_for("remediation.detail", ticket_id=ticket_id))
