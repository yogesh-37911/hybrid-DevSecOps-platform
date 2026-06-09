"""routes/repositories.py — Repository management blueprint."""
import os
from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app, jsonify
from flask_login import login_required, current_user

repos_bp = Blueprint("repos", __name__, url_prefix="/repositories")

@repos_bp.route("/")
@login_required
def repositories():
    repos = current_app.db.get_all_repositories()
    return render_template("repositories.html", repositories=repos)

@repos_bp.route("/create", methods=["POST"])
@login_required
def create():
    data = {
        "name":        request.form.get("name", "").strip(),
        "description": request.form.get("description", "").strip(),
        "repo_url":    request.form.get("repo_url", "").strip(),
        "repo_type":   request.form.get("repo_type", "github"),
        "language":    request.form.get("language", "Python"),
        "framework":   request.form.get("framework", ""),
        "is_critical": 1 if request.form.get("is_critical") else 0,
        "team":        request.form.get("team", ""),
        "owner_id":    current_user.id,
    }
    if not data["name"]:
        flash("Repository name is required.", "danger")
        return redirect(url_for("repos.repositories"))
    repo_id = current_app.db.create_repository(data)
    current_app.audit_log("create_repo", "repository", repo_id, {"name": data["name"]})
    flash(f"Repository '{data['name']}' added successfully.", "success")
    return redirect(url_for("repos.repositories"))

@repos_bp.route("/<int:repo_id>")
@login_required
def detail(repo_id):
    repo = current_app.db.get_repository(repo_id)
    if not repo:
        flash("Repository not found.", "danger")
        return redirect(url_for("repos.repositories"))
    scans = current_app.db.get_recent_scans(limit=10, repo_id=repo_id)
    stats = current_app.db.get_vuln_stats(repo_id=repo_id)
    return render_template("repo_detail.html", repo=repo, scans=scans, stats=stats)

@repos_bp.route("/<int:repo_id>/scan", methods=["POST"])
@login_required
def trigger_scan(repo_id):
    repo = current_app.db.get_repository(repo_id)
    if not repo:
        flash("Repository not found.", "danger")
        return redirect(url_for("repos.repositories"))

    scan_type = request.form.get("scan_type", "full")
    target_url = request.form.get("target_url", "")
    scan_id = current_app.db.create_scan(repo_id, scan_type, "manual")

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sample_path = os.path.join(base_dir, "sample_repos", "vulnerable_flask_app")

    current_app.runner.run_in_background(
        scan_id, repo_id, sample_path,
        target_url=target_url or None,
        scan_type=scan_type,
        simulation_mode=True,
    )
    flash(f"🔍 {scan_type.upper()} scan started (ID: {scan_id}). Results will appear shortly.", "success")
    return redirect(url_for("repos.detail", repo_id=repo_id))
