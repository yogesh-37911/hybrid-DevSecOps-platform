"""routes/cicd.py — CI/CD monitoring blueprint."""
from flask import Blueprint, render_template, request, current_app, redirect, url_for, flash, jsonify
from flask_login import login_required, current_user

cicd_bp = Blueprint("cicd", __name__, url_prefix="/cicd")

@cicd_bp.route("/")
@login_required
def cicd_monitor():
    runs  = current_app.db.get_pipeline_runs(limit=50)
    repos = current_app.db.get_all_repositories()
    stats = {
        "total":   len(runs),
        "passed":  sum(1 for r in runs if r.get("status") == "passed"),
        "failed":  sum(1 for r in runs if r.get("status") == "failed"),
        "running": sum(1 for r in runs if r.get("status") == "running"),
    }
    pass_rate = (stats["passed"] / stats["total"] * 100) if stats["total"] else 0
    return render_template("cicd_monitor.html", pipeline_runs=runs, repos=repos,
                          stats=stats, pass_rate=round(pass_rate, 1))

@cicd_bp.route("/simulate", methods=["POST"])
@login_required
def simulate_pipeline():
    repo_id       = request.form.get("repo_id", type=int)
    pipeline_type = request.form.get("pipeline_type", "github_actions")
    branch        = request.form.get("branch", "main")
    commit_msg    = request.form.get("commit_msg", "feat: new feature implementation")

    repo = current_app.db.get_repository(repo_id)
    if not repo:
        flash("Repository not found.", "danger")
        return redirect(url_for("cicd.cicd_monitor"))

    # Create pipeline run record
    run_id = current_app.db.create_pipeline_run({
        "repository_id": repo_id,
        "pipeline_type": pipeline_type,
        "pipeline_name": {"github_actions": "GitHub Actions", "jenkins": "Jenkins", "gitlab_ci": "GitLab CI"}.get(pipeline_type, "Pipeline"),
        "branch":        branch,
        "commit_msg":    commit_msg,
        "triggered_by":  current_user.username,
    })

    # Get latest scan for this repo
    scans = current_app.db.get_recent_scans(limit=1, repo_id=repo_id)
    scan  = scans[0] if scans else {}
    stats = current_app.db.get_vuln_stats(repo_id=repo_id)

    scan_result = {
        "scan_id":   scan.get("id", 0),
        "risk_score": repo.get("risk_score", 35.0),
        "stats": {
            "critical":   stats.get("critical", 0),
            "high":       stats.get("high", 0),
            "medium":     stats.get("medium", 0),
            "total":      stats.get("total", 0),
            "sast_count": stats.get("sast_count", 0),
            "dast_count": stats.get("dast_count", 0),
            "sca_count":  stats.get("sca_count", 0),
            "iast_count": stats.get("iast_count", 0),
        }
    }

    # Simulate pipeline execution
    result = current_app.pipeline_engine.simulate_run(
        pipeline_type, repo, scan_result, run_id
    )

    # Update DB record
    current_app.db.update_pipeline_run(run_id, {
        "status":       result["status"],
        "security_gate": result["security_gate"],
        "gate_reason":  result["gate_reason"],
        "risk_score":   result["risk_score"],
        "scan_id":      scan.get("id"),
        "vuln_summary": result.get("vuln_summary", "{}"),
        "duration_secs": result["total_duration"],
        "completed_at": result["completed_at"],
    })

    current_app.audit_log("simulate_pipeline", "pipeline_run", run_id,
                          {"type": pipeline_type, "repo": repo["name"]})
    flash(f"Pipeline simulation completed. Status: {result['status'].upper()}", 
          "success" if result["status"] == "passed" else "danger")
    return redirect(url_for("cicd.run_detail", run_id=run_id))

@cicd_bp.route("/run/<int:run_id>")
@login_required
def run_detail(run_id):
    with current_app.db.get_connection() as conn:
        row = conn.execute(
            "SELECT pr.*, r.name as repo_name FROM ci_pipeline_runs pr JOIN repositories r ON pr.repository_id=r.id WHERE pr.id=?",
            (run_id,)
        ).fetchone()
    if not row:
        flash("Pipeline run not found.", "danger")
        return redirect(url_for("cicd.cicd_monitor"))
    run = dict(row)
    return render_template("cicd_detail.html", run=run)

@cicd_bp.route("/generate-yaml", methods=["POST"])
@login_required
def generate_yaml():
    repo_id       = request.form.get("repo_id", type=int)
    pipeline_type = request.form.get("pipeline_type", "github_actions")
    repo = current_app.db.get_repository(repo_id)
    repo_name = repo["name"] if repo else "myapp"

    if pipeline_type == "github_actions":
        yaml_content = current_app.pipeline_engine.generate_github_actions_yaml(repo_name)
        filename = ".github/workflows/security.yml"
    elif pipeline_type == "jenkins":
        yaml_content = current_app.pipeline_engine.generate_jenkins_pipeline(repo_name)
        filename = "Jenkinsfile"
    else:
        yaml_content = current_app.pipeline_engine.generate_gitlab_ci_yaml(repo_name)
        filename = ".gitlab-ci.yml"

    return jsonify({"content": yaml_content, "filename": filename})
