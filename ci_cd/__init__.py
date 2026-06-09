"""
============================================================
ci_cd/__init__.py — CI/CD Pipeline Simulation Engine
Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines
============================================================
Simulates GitHub Actions, Jenkins, and GitLab CI pipelines
with security gates, risk thresholds, and build blocking.
"""

import logging
import time
import json
import hashlib
import random
from typing import Dict, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)


class PipelineEngine:
    """
    CI/CD Security Pipeline Engine.
    Simulates GitHub Actions, Jenkins, and GitLab CI pipelines
    with integrated security gates.
    """

    # ── Pipeline Stage Templates ───────────────────────────────
    GITHUB_ACTIONS_STAGES = [
        {"name": "checkout",          "duration": 2,  "icon": "📥"},
        {"name": "setup-python",      "duration": 8,  "icon": "🐍"},
        {"name": "install-deps",      "duration": 15, "icon": "📦"},
        {"name": "sast-scan",         "duration": 45, "icon": "🔍"},
        {"name": "sca-scan",          "duration": 30, "icon": "🔗"},
        {"name": "dast-scan",         "duration": 60, "icon": "🌐"},
        {"name": "iast-analysis",     "duration": 20, "icon": "⚡"},
        {"name": "ai-risk-scoring",   "duration": 10, "icon": "🤖"},
        {"name": "security-gate",     "duration": 5,  "icon": "🚦"},
        {"name": "build",             "duration": 25, "icon": "🏗️"},
        {"name": "test",              "duration": 30, "icon": "✅"},
        {"name": "security-report",   "duration": 8,  "icon": "📊"},
        {"name": "deploy",            "duration": 20, "icon": "🚀"},
    ]

    JENKINS_STAGES = [
        {"name": "SCM Checkout",        "duration": 3,  "icon": "📥"},
        {"name": "Environment Setup",   "duration": 10, "icon": "⚙️"},
        {"name": "Code Quality",        "duration": 15, "icon": "📐"},
        {"name": "SAST Analysis",       "duration": 50, "icon": "🔍"},
        {"name": "Dependency Audit",    "duration": 25, "icon": "🔗"},
        {"name": "Dynamic Testing",     "duration": 55, "icon": "🌐"},
        {"name": "Risk Assessment",     "duration": 12, "icon": "🤖"},
        {"name": "Security Gate",       "duration": 5,  "icon": "🚦"},
        {"name": "Unit Tests",          "duration": 35, "icon": "✅"},
        {"name": "Integration Tests",   "duration": 45, "icon": "🔄"},
        {"name": "Artifact Build",      "duration": 20, "icon": "🏗️"},
        {"name": "Deploy to Staging",   "duration": 30, "icon": "🚀"},
    ]

    GITLAB_CI_STAGES = [
        {"name": "pre-scan:checkout",   "duration": 2,  "icon": "📥"},
        {"name": "pre-scan:prepare",    "duration": 5,  "icon": "⚙️"},
        {"name": "security:sast",       "duration": 45, "icon": "🔍"},
        {"name": "security:sca",        "duration": 28, "icon": "🔗"},
        {"name": "security:dast",       "duration": 55, "icon": "🌐"},
        {"name": "security:iast",       "duration": 18, "icon": "⚡"},
        {"name": "security:ai-triage",  "duration": 8,  "icon": "🤖"},
        {"name": "gate:security-check", "duration": 4,  "icon": "🚦"},
        {"name": "build:compile",       "duration": 20, "icon": "🏗️"},
        {"name": "test:unit",           "duration": 25, "icon": "✅"},
        {"name": "test:e2e",            "duration": 40, "icon": "🔄"},
        {"name": "deploy:staging",      "duration": 25, "icon": "🚀"},
    ]

    PIPELINE_STAGES = {
        "github_actions": GITHUB_ACTIONS_STAGES,
        "jenkins":        JENKINS_STAGES,
        "gitlab_ci":      GITLAB_CI_STAGES,
    }

    def __init__(self, config=None):
        self.config = config or {}
        self.risk_threshold = config.get("PIPELINE_RISK_THRESHOLD", 70) if config else 70
        self.critical_threshold = config.get("CRITICAL_COUNT_THRESHOLD", 0) if config else 0
        self.high_threshold = config.get("HIGH_COUNT_THRESHOLD", 5) if config else 5

    def simulate_run(self, pipeline_type: str, repo: Dict,
                     scan_result: Dict, run_id: int) -> Dict:
        """
        Simulate a full CI/CD pipeline run with security integration.
        Returns complete pipeline run result with stage log.
        """
        pipeline_type = pipeline_type.lower().replace("-", "_").replace(" ", "_")
        stages_template = self.PIPELINE_STAGES.get(pipeline_type, self.GITHUB_ACTIONS_STAGES)

        start_time = time.time()
        vuln_stats = scan_result.get("stats", {})
        risk_score = scan_result.get("risk_score", 0)
        scan_id = scan_result.get("scan_id", 0)

        # Compute security gate decision
        gate_result = self.evaluate_security_gate(vuln_stats, risk_score)

        # Build stage log
        stage_log = []
        total_duration = 0
        pipeline_failed = False

        for i, stage in enumerate(stages_template):
            stage_name = stage["name"]
            base_duration = stage["duration"]

            # Determine stage outcome
            is_security_stage = any(kw in stage_name.lower() for kw in
                                    ["sast", "sca", "dast", "iast", "security", "gate", "risk"])
            is_gate_stage = "gate" in stage_name.lower() or "security-gate" in stage_name.lower()

            if is_gate_stage and not gate_result["passed"]:
                status = "FAILED"
                pipeline_failed = True
                log_output = self._build_gate_failure_log(gate_result, vuln_stats)
            elif pipeline_failed and stage["name"] not in ["security-report", "Security Report"]:
                # Skip subsequent stages after gate failure
                status = "SKIPPED"
                log_output = "⏭️ Stage skipped due to security gate failure"
            elif is_security_stage:
                status = "SUCCESS"
                log_output = self._build_security_stage_log(stage_name, vuln_stats, scan_id)
            else:
                status = "SUCCESS"
                log_output = self._build_general_stage_log(stage_name, repo)

            jitter = random.uniform(0.8, 1.2)
            duration = round(base_duration * jitter, 1)
            total_duration += duration if status != "SKIPPED" else 0

            stage_log.append({
                "step":      i + 1,
                "name":      stage_name,
                "icon":      stage.get("icon", "▶"),
                "status":    status,
                "duration":  duration,
                "log":       log_output,
                "started_at": (start_time + total_duration - duration),
            })

        overall_status = "failed" if pipeline_failed else "passed"

        return {
            "run_id":           run_id,
            "pipeline_type":    pipeline_type,
            "status":           overall_status,
            "security_gate":    gate_result["status"],
            "gate_reason":      gate_result["reason"],
            "risk_score":       risk_score,
            "stage_log":        stage_log,
            "total_duration":   total_duration,
            "vuln_summary":     json.dumps(vuln_stats),
            "completed_at":     datetime.utcnow().isoformat(),
        }

    def evaluate_security_gate(self, vuln_stats: Dict, risk_score: float) -> Dict:
        """
        Evaluate security gate: should this build pass or be blocked?
        Implements the CI/CD gating logic from the research paper.
        """
        critical = vuln_stats.get("critical", 0)
        high     = vuln_stats.get("high", 0)
        total    = vuln_stats.get("total", 0)

        # Gate rules (in priority order)
        if critical > self.critical_threshold:
            return {
                "passed": False,
                "status": "failed",
                "reason": f"🚫 BLOCKED: {critical} CRITICAL vulnerability(ies) detected. "
                          f"Zero-tolerance policy enforced. Fix all critical issues before deploying.",
            }

        if risk_score >= self.risk_threshold:
            return {
                "passed": False,
                "status": "failed",
                "reason": f"🚫 BLOCKED: AI Risk Score {risk_score:.1f} exceeds threshold {self.risk_threshold}. "
                          f"Security posture too risky for production deployment.",
            }

        if high > self.high_threshold:
            return {
                "passed": False,
                "status": "failed",
                "reason": f"🚫 BLOCKED: {high} HIGH severity vulnerabilities (threshold: {self.high_threshold}). "
                          f"Reduce high-severity findings before release.",
            }

        if total > 50:
            return {
                "passed": True,
                "status": "warning",
                "reason": f"⚠️ WARNING: {total} total vulnerabilities found. Build allowed with mandatory "
                          f"remediation plan. Review and prioritize before next sprint.",
            }

        return {
            "passed": True,
            "status": "passed",
            "reason": f"✅ PASSED: Security gate cleared. Risk Score: {risk_score:.1f}, "
                      f"Critical: {critical}, High: {high}. Safe to deploy.",
        }

    def generate_github_actions_yaml(self, repo_name: str, branch: str = "main") -> str:
        """Generate a GitHub Actions workflow YAML with security scanning."""
        return f"""name: Hybrid SecOps Security Pipeline

on:
  push:
    branches: [ {branch}, develop ]
  pull_request:
    branches: [ {branch} ]
  schedule:
    - cron: '0 2 * * 1'  # Weekly on Mondays at 2 AM

env:
  PYTHON_VERSION: '3.11'
  SECURITY_PLATFORM_URL: ${{{{ secrets.DEVSECOPS_PLATFORM_URL }}}}
  PLATFORM_API_KEY: ${{{{ secrets.DEVSECOPS_API_KEY }}}}
  RISK_THRESHOLD: '70'

jobs:
  # ── Stage 1: SAST Analysis ────────────────────────────────
  sast-analysis:
    name: 'SAST: Static Application Security Testing'
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: ${{{{ env.PYTHON_VERSION }}}}
          cache: pip

      - name: Install security tools
        run: |
          pip install bandit semgrep safety pip-audit
          pip install -r requirements.txt

      - name: Run Bandit (Python SAST)
        run: |
          bandit -r . -f json -o bandit-report.json || true
          echo "Bandit scan completed"

      - name: Run Semgrep
        run: |
          semgrep --config auto --json --output semgrep-report.json . || true
          echo "Semgrep scan completed"

      - name: Upload SAST reports
        uses: actions/upload-artifact@v3
        with:
          name: sast-reports
          path: |
            bandit-report.json
            semgrep-report.json

  # ── Stage 2: SCA Analysis ─────────────────────────────────
  sca-analysis:
    name: 'SCA: Software Composition Analysis'
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: ${{{{ env.PYTHON_VERSION }}}}

      - name: Run Safety (CVE check)
        run: safety check --json -r requirements.txt > safety-report.json || true

      - name: Run pip-audit
        run: pip-audit --format json -r requirements.txt > pip-audit-report.json || true

      - name: Generate SBOM
        run: |
          pip install cyclonedx-bom
          cyclonedx-py -r requirements.txt --format json > sbom.json || true

      - name: Upload SCA reports
        uses: actions/upload-artifact@v3
        with:
          name: sca-reports
          path: |
            safety-report.json
            pip-audit-report.json
            sbom.json

  # ── Stage 3: AI Risk Scoring & Security Gate ─────────────
  security-gate:
    name: 'AI Risk Scoring & Security Gate'
    needs: [sast-analysis, sca-analysis]
    runs-on: ubuntu-latest
    steps:
      - name: Download all scan reports
        uses: actions/download-artifact@v3

      - name: Submit to SecOps Platform
        id: risk-score
        run: |
          RISK_SCORE=$(curl -s -X POST \\
            -H "Authorization: Bearer ${{{{ env.PLATFORM_API_KEY }}}}" \\
            -H "Content-Type: application/json" \\
            -d "{{\\\"repo\\\": \\\"{repo_name}\\\", \\\"branch\\\": \\\"${{{{ github.ref_name }}}}\\\"}}" \\
            ${{{{ env.SECURITY_PLATFORM_URL }}}}/api/pipeline/score | jq '.risk_score')
          echo "RISK_SCORE=$RISK_SCORE" >> $GITHUB_OUTPUT

      - name: Enforce Security Gate
        run: |
          RISK_SCORE=${{{{ steps.risk-score.outputs.RISK_SCORE }}}}
          if [ "${{{{ env.RISK_THRESHOLD }}}}" -le "$RISK_SCORE" ]; then
            echo "::error::Security gate FAILED. Risk score $RISK_SCORE >= threshold ${{{{ env.RISK_THRESHOLD }}}}"
            exit 1
          fi
          echo "Security gate PASSED. Risk score: $RISK_SCORE"

  # ── Stage 4: DAST (Post-Deploy Staging) ──────────────────
  dast-analysis:
    name: 'DAST: Dynamic Application Security Testing'
    needs: security-gate
    runs-on: ubuntu-latest
    if: github.ref == 'refs/heads/{branch}'
    steps:
      - name: Run OWASP ZAP Baseline
        uses: zaproxy/action-baseline@v0.10.0
        with:
          target: ${{{{ secrets.STAGING_URL }}}}
          rules_file_name: '.zap/rules.tsv'
          cmd_options: '-I'

      - name: Upload DAST results
        uses: actions/upload-artifact@v3
        with:
          name: dast-reports
          path: report_html.html

  # ── Stage 5: Build & Deploy ───────────────────────────────
  build-deploy:
    name: 'Build & Deploy (Security Approved)'
    needs: [security-gate, dast-analysis]
    runs-on: ubuntu-latest
    if: github.ref == 'refs/heads/{branch}'
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Build Docker image
        run: docker build -t {repo_name.lower().replace(' ', '-')}:${{{{ github.sha }}}} .

      - name: Generate Security Report
        run: |
          curl -X POST \\
            -H "Authorization: Bearer ${{{{ env.PLATFORM_API_KEY }}}}" \\
            ${{{{ env.SECURITY_PLATFORM_URL }}}}/api/reports/generate

      - name: Deploy to production
        run: echo "Deploying {repo_name} to production..."
"""

    def generate_jenkins_pipeline(self, repo_name: str) -> str:
        """Generate a Jenkins declarative pipeline with security stages."""
        return f"""pipeline {{
    agent any

    environment {{
        PYTHON_VERSION = '3.11'
        SECURITY_PLATFORM = credentials('devsecops-platform-url')
        PLATFORM_API_KEY   = credentials('devsecops-api-key')
        RISK_THRESHOLD     = '70'
    }}

    options {{
        timeout(time: 60, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }}

    stages {{
        stage('Checkout') {{
            steps {{
                checkout scm
                echo "Building {repo_name} from branch: ${{env.BRANCH_NAME}}"
            }}
        }}

        stage('Environment Setup') {{
            steps {{
                sh '''
                    python3 -m pip install --upgrade pip
                    pip install bandit safety pip-audit semgrep
                    pip install -r requirements.txt
                '''
            }}
        }}

        stage('SAST: Static Analysis') {{
            parallel {{
                stage('Bandit Scan') {{
                    steps {{
                        sh 'bandit -r . -f json -o bandit-report.json || true'
                        archiveArtifacts 'bandit-report.json'
                    }}
                }}
                stage('Semgrep Scan') {{
                    steps {{
                        sh 'semgrep --config auto --json --output semgrep-report.json . || true'
                        archiveArtifacts 'semgrep-report.json'
                    }}
                }}
            }}
        }}

        stage('SCA: Dependency Analysis') {{
            parallel {{
                stage('Safety Check') {{
                    steps {{
                        sh 'safety check --json -r requirements.txt > safety-report.json || true'
                    }}
                }}
                stage('pip-audit') {{
                    steps {{
                        sh 'pip-audit --format json > pip-audit-report.json || true'
                    }}
                }}
            }}
        }}

        stage('AI Risk Scoring') {{
            steps {{
                script {{
                    def response = httpRequest(
                        url: "${{SECURITY_PLATFORM}}/api/pipeline/score",
                        httpMode: 'POST',
                        customHeaders: [[name: 'Authorization', value: "Bearer ${{PLATFORM_API_KEY}}"]],
                        requestBody: '{{ "repo": "{repo_name}", "branch": "${{env.BRANCH_NAME}}" }}'
                    )
                    def data = readJSON text: response.content
                    env.RISK_SCORE = data.risk_score.toString()
                    echo "AI Risk Score: ${{env.RISK_SCORE}}"
                }}
            }}
        }}

        stage('Security Gate') {{
            steps {{
                script {{
                    def riskScore = env.RISK_SCORE as Integer
                    if (riskScore >= env.RISK_THRESHOLD as Integer) {{
                        error("🚫 SECURITY GATE FAILED: Risk score ${{riskScore}} exceeds threshold ${{env.RISK_THRESHOLD}}")
                    }}
                    echo "✅ Security gate passed. Risk score: ${{riskScore}}"
                }}
            }}
        }}

        stage('DAST: Dynamic Testing') {{
            when {{ branch 'main' }}
            steps {{
                sh 'docker run -t owasp/zap2docker-stable zap-baseline.py -t ${{STAGING_URL}} -r zap-report.html || true'
                publishHTML(target: [reportDir: '.', reportFiles: 'zap-report.html', reportName: 'ZAP Report'])
            }}
        }}

        stage('Build') {{
            steps {{
                sh 'docker build -t {repo_name.lower().replace(" ", "-")}:${{BUILD_NUMBER}} .'
                echo 'Docker image built successfully'
            }}
        }}

        stage('Deploy') {{
            when {{ branch 'main' }}
            steps {{
                echo 'Deploying to production environment...'
                sh 'echo "Deployment completed for {repo_name}"'
            }}
        }}
    }}

    post {{
        always {{
            script {{
                def status = currentBuild.result ?: 'SUCCESS'
                sh(script: "curl -X POST -H 'Authorization: Bearer ${{PLATFORM_API_KEY}}' " +
                    "-d '{{\"build\": \"${{BUILD_NUMBER}}\", \"status\": \"${{status}}\", \"repo\": \"{repo_name}\"}}' " +
                    "${{SECURITY_PLATFORM}}/api/pipeline/webhook")
            }}
        }}
        failure {{
            echo '🔴 Pipeline failed - sending security alert'
        }}
        success {{
            echo '🟢 Pipeline succeeded - deployment approved'
        }}
    }}
}}
"""

    def generate_gitlab_ci_yaml(self, repo_name: str) -> str:
        """Generate GitLab CI/CD configuration with security stages."""
        return f"""# GitLab CI/CD — {repo_name} Security Pipeline
stages:
  - pre-scan
  - security
  - gate
  - build
  - test
  - deploy

variables:
  PYTHON_VERSION: "3.11"
  RISK_THRESHOLD: "70"
  PIP_CACHE_DIR: "$CI_PROJECT_DIR/.cache/pip"
  SECURITY_PLATFORM: $DEVSECOPS_PLATFORM_URL
  PLATFORM_API_KEY: $DEVSECOPS_API_KEY

cache:
  paths:
    - .cache/pip/

# ── Pre-scan ──────────────────────────────────────────────
setup:
  stage: pre-scan
  image: python:3.11-slim
  script:
    - pip install bandit semgrep safety pip-audit
    - pip install -r requirements.txt
  artifacts:
    paths:
      - .venv/

# ── Security: SAST ────────────────────────────────────────
sast-bandit:
  stage: security
  image: python:3.11-slim
  script:
    - pip install bandit
    - bandit -r . -f json -o bandit-report.json || true
    - echo "Bandit SAST completed"
  artifacts:
    reports:
      sast: bandit-report.json
    paths: [bandit-report.json]
    expire_in: 1 week

sast-semgrep:
  stage: security
  image: returntocorp/semgrep
  script:
    - semgrep --config auto --json --output semgrep-report.json .
  artifacts:
    paths: [semgrep-report.json]
    expire_in: 1 week

# ── Security: SCA ─────────────────────────────────────────
sca-safety:
  stage: security
  image: python:3.11-slim
  script:
    - pip install safety
    - safety check --json -r requirements.txt > safety-report.json || true
  artifacts:
    reports:
      dependency_scanning: safety-report.json

sca-pip-audit:
  stage: security
  image: python:3.11-slim
  script:
    - pip install pip-audit
    - pip-audit --format json > pip-audit-report.json || true
  artifacts:
    paths: [pip-audit-report.json]

# ── Security: DAST ────────────────────────────────────────
dast-zap:
  stage: security
  image: owasp/zap2docker-stable
  script:
    - zap-baseline.py -t $STAGING_URL -r zap-report.html || true
  artifacts:
    paths: [zap-report.html]
  only:
    - main
    - develop

# ── Security Gate ─────────────────────────────────────────
security-gate:
  stage: gate
  image: curlimages/curl:latest
  script:
    - |
      RISK_SCORE=$(curl -s -X POST \\
        -H "Authorization: Bearer $PLATFORM_API_KEY" \\
        -d '{{"repo": "{repo_name}", "branch": "$CI_COMMIT_REF_NAME"}}' \\
        $SECURITY_PLATFORM/api/pipeline/score | grep -o '"risk_score":[0-9.]*' | cut -d: -f2)
      echo "Risk Score: $RISK_SCORE"
      if [ $(echo "$RISK_SCORE >= $RISK_THRESHOLD" | bc -l) -eq 1 ]; then
        echo "SECURITY GATE FAILED: Risk score $RISK_SCORE >= $RISK_THRESHOLD"
        exit 1
      fi
      echo "Security gate passed"
  dependencies:
    - sast-bandit
    - sast-semgrep
    - sca-safety

# ── Build ─────────────────────────────────────────────────
build:
  stage: build
  image: docker:24
  services:
    - docker:dind
  script:
    - docker build -t {repo_name.lower().replace(' ', '-')}:$CI_COMMIT_SHA .
  only:
    - main
    - develop

# ── Deploy ────────────────────────────────────────────────
deploy-staging:
  stage: deploy
  script:
    - echo "Deploying {repo_name} to staging..."
  environment:
    name: staging
  only:
    - develop

deploy-production:
  stage: deploy
  script:
    - echo "Deploying {repo_name} to production..."
  environment:
    name: production
  only:
    - main
  when: manual
"""

    def _build_gate_failure_log(self, gate_result: Dict, stats: Dict) -> str:
        return (
            f"{gate_result['reason']}\n\n"
            f"Vulnerability Summary:\n"
            f"  CRITICAL: {stats.get('critical', 0)}\n"
            f"  HIGH:     {stats.get('high', 0)}\n"
            f"  MEDIUM:   {stats.get('medium', 0)}\n"
            f"  LOW:      {stats.get('low', 0)}\n\n"
            f"Action Required: Resolve critical/high findings and re-run pipeline."
        )

    def _build_security_stage_log(self, stage_name: str, stats: Dict, scan_id: int) -> str:
        if "sast" in stage_name.lower():
            return (
                f"✓ Running Bandit + Semgrep static analysis...\n"
                f"✓ AST taint flow analysis...\n"
                f"✓ SAST complete: {stats.get('sast_count', 0)} findings\n"
                f"  CWE mappings generated ✓\n"
                f"  OWASP Top 10 mapping ✓"
            )
        elif "sca" in stage_name.lower() or "dependency" in stage_name.lower():
            return (
                f"✓ Running Safety CVE check...\n"
                f"✓ Running pip-audit...\n"
                f"✓ SCA complete: {stats.get('sca_count', 0)} vulnerable dependencies\n"
                f"  SBOM generated ✓"
            )
        elif "dast" in stage_name.lower() or "dynamic" in stage_name.lower():
            return (
                f"✓ Running OWASP ZAP baseline scan...\n"
                f"✓ SQL injection probing...\n"
                f"✓ XSS payload testing...\n"
                f"✓ DAST complete: {stats.get('dast_count', 0)} findings"
            )
        elif "iast" in stage_name.lower():
            return (
                f"✓ Instrumenting runtime execution...\n"
                f"✓ Taint propagation analysis...\n"
                f"✓ Cross-source correlation...\n"
                f"✓ IAST complete: {stats.get('iast_count', 0)} findings"
            )
        elif "risk" in stage_name.lower() or "ai" in stage_name.lower():
            return (
                f"✓ Extracting 27-dimensional feature vectors...\n"
                f"✓ RandomForest + XGBoost inference...\n"
                f"✓ Deduplication: {stats.get('duplicates', 0)} duplicates removed\n"
                f"✓ AI risk scoring complete\n"
                f"  Risk Score: {stats.get('risk_score', 0):.1f}/100"
            )
        elif "gate" in stage_name.lower():
            return f"Evaluating security gate...\nRisk Score: {stats.get('risk_score', 0):.1f}"
        return f"✓ Stage completed successfully (scan_id: {scan_id})"

    def _build_general_stage_log(self, stage_name: str, repo: Dict) -> str:
        logs = {
            "checkout":   f"✓ Cloned {repo.get('name', 'repository')} [{repo.get('branch', 'main')}]",
            "setup":      "✓ Python 3.11 environment configured\n✓ pip cache restored",
            "install":    "✓ 47 packages installed from requirements.txt",
            "build":      "✓ Docker image built successfully\n✓ Image tagged and pushed",
            "test":       "✓ 127 unit tests passed, 0 failed\n✓ Coverage: 84.3%",
            "deploy":     "✓ Deployment approved by security gate\n✓ Container started",
            "report":     "✓ PDF security report generated\n✓ SARIF uploaded to dashboard",
        }
        for key, msg in logs.items():
            if key in stage_name.lower():
                return msg
        return f"✓ {stage_name} completed"


__all__ = ["PipelineEngine"]
