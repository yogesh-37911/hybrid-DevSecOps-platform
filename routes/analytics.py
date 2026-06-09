"""routes/analytics.py — Analytics and trends blueprint."""
from flask import Blueprint, render_template, request, current_app, jsonify
from flask_login import login_required

analytics_bp = Blueprint("analytics", __name__, url_prefix="/analytics")

@analytics_bp.route("/")
@login_required
def analytics():
    repo_id = request.args.get("repo_id", type=int)
    repos   = current_app.db.get_all_repositories()
    db      = current_app.db

    # Risk trend (30 days)
    risk_metrics  = db.get_metrics("risk_score", repo_id=repo_id, days=30)
    vuln_metrics  = db.get_metrics("vuln_count",  repo_id=repo_id, days=30)

    # All vuln stats
    stats = db.get_dashboard_stats()
    vuln_stats = db.get_vuln_stats(repo_id=repo_id)

    # Top vulnerable repos
    top_repos = []
    for r in repos[:10]:
        rs = db.get_vuln_stats(repo_id=r["id"])
        top_repos.append({
            "name":     r["name"],
            "critical": rs.get("critical") or 0,
            "high":     rs.get("high") or 0,
            "risk":     r.get("risk_score") or 0,
        })
    top_repos.sort(key=lambda x: (x["critical"], x["high"]), reverse=True)

    # Trend series for Chart.js
    risk_labels  = [m["recorded_at"][:10] for m in risk_metrics]
    risk_values  = [m["metric_value"] for m in risk_metrics]
    vuln_labels  = [m["recorded_at"][:10] for m in vuln_metrics]
    vuln_values  = [m["metric_value"] for m in vuln_metrics]

    return render_template("analytics.html",
                          repos=repos, stats=stats, vuln_stats=vuln_stats,
                          top_repos=top_repos,
                          risk_labels=risk_labels, risk_values=risk_values,
                          vuln_labels=vuln_labels, vuln_values=vuln_values,
                          repo_id=repo_id)
