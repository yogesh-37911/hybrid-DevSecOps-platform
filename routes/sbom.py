"""routes/sbom.py — SBOM explorer blueprint."""
from flask import Blueprint, render_template, request, current_app, jsonify
from flask_login import login_required

sbom_bp = Blueprint("sbom", __name__, url_prefix="/sbom")

@sbom_bp.route("/")
@login_required
def sbom_explorer():
    repo_id = request.args.get("repo_id", type=int)
    repos   = current_app.db.get_all_repositories()
    components = []
    selected_repo = None
    stats = {}
    if repo_id:
        components = current_app.db.get_sbom_components(repo_id)
        selected_repo = current_app.db.get_repository(repo_id)
        stats = {
            "total":      len(components),
            "vulnerable": sum(1 for c in components if c.get("is_vulnerable")),
            "direct":     sum(1 for c in components if not c.get("is_transitive")),
            "transitive": sum(1 for c in components if c.get("is_transitive")),
            "total_cves": sum(c.get("cve_count", 0) for c in components),
        }
    return render_template("sbom_explorer.html",
                          repos=repos, components=components,
                          selected_repo=selected_repo, stats=stats,
                          repo_id=repo_id)

@sbom_bp.route("/export/<int:repo_id>")
@login_required
def export_sbom(repo_id):
    components = current_app.db.get_sbom_components(repo_id)
    repo = current_app.db.get_repository(repo_id)
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": __import__("datetime").datetime.utcnow().isoformat(),
            "component": {"name": repo["name"] if repo else "Unknown", "type": "application"},
        },
        "components": [
            {
                "type":    c.get("type", "library"),
                "name":    c["component_name"],
                "version": c.get("version", "unknown"),
                "purl":    c.get("purl", ""),
                "licenses": [{"license": {"id": c.get("license", "Unknown")}}],
                "vulnerabilities": c.get("cve_count", 0),
            }
            for c in components
        ]
    }
    return jsonify(sbom)
