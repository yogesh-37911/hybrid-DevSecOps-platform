# 🛡️ Hybrid DevSecOps Platform: Comprehensive Project Guide

Welcome to the **Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines** (HybridSecOps Platform). This guide provides a complete overview of the project's purpose, architectural design, component analysis, runtime flow, database structure, and integration mechanisms.

---

## 📋 Table of Contents
1. [🌟 Executive Summary & Use Cases](#-executive-summary--use-cases)
2. [🏗️ High-Level Architecture](#️-high-level-architecture)
3. [🔍 The Hybrid Scanning Engines](#-the-hybrid-scanning-engines)
4. [🧠 AI Risk Scoring & Deduplication Engine](#-ai-risk-scoring--deduplication-engine)
5. [🚦 CI/CD Pipeline Simulator & Security Gates](#-cicd-pipeline-simulator--security-gates)
6. [🛠️ Remediation Workflow & Jira Tickets](#️-remediation-workflow--jira-tickets)
7. [💾 Database Schema & Data Models](#-database-schema--data-models)
8. [🚀 Developer Setup & How to Run](#-developer-setup--how-to-run)

---

## 🌟 Executive Summary & Use Cases

### What is this project?
The **HybridSecOps Platform** is an enterprise-grade DevSecOps control plane that unifies multiple application security testing (AST) methodologies into a single dashboard. Rather than running SAST, DAST, SCA, and IAST in isolated silos (which leads to duplicate alerts and high false-positive rates), this platform orchestrates them together and correlates their findings using a **Machine Learning (ML) Risk Engine**.

```mermaid
graph TD
    A[Source Code Repository] --> B[SCA Scan: Dependencies]
    A --> C[SAST Scan: Bandit/Semgrep]
    D[Live Running App] --> E[DAST Scan: Attacker Simulation]
    A & D --> F[IAST: Runtime Taint flow]
    B & C & E & F --> G[AI Risk Engine: Correlation & Deduplication]
    G --> H[ML Prioritized Vulnerabilities]
    H --> I[Remediation Tickets / Secure Code Fixes]
    H --> J[CI/CD Security Gate: Block/Pass Build]
```

### Why use it?
1. **Deduplication:** A single vulnerability might be flagged by SAST (in the source code) and DAST (at an active endpoint). The platform correlates these into a single security issue.
2. **False Positive Reduction:** By combining static analysis (SAST) with dynamic evidence (DAST) and runtime verification (IAST), it confirms whether a vulnerability is actually exploitable in practice.
3. **Automated Blocking:** Integrated security gates simulate blocking insecure software builds before they reach production.
4. **AI-driven Risk Scoring:** Uses machine learning classifiers (Random Forest / XGBoost) to prioritize issues based on context rather than just static severity.

---

## 🏗️ High-Level Architecture

The project is structured as a Flask-based web application with background executors for security tools, a ML engine, and an automated mock pipeline runner.

### Directory Structure Explained

```text
hybrid-devsecops-platform/
├── app.py                  # Flask Application Factory (configures routes, database, and extensions)
├── run.py                  # Main startup entry point (handles ports, debug modes, CLI args)
├── config.py               # Central environment configurations (database path, ML directories, thresholds)
├── schema.sql              # Core SQLite table definitions and indexes
├── seed_db.py              # Pre-populates the database with rich test cases and sample repos
│
├── database/               # Database manager class wrapping SQLite connection and queries
│   └── db_manager.py
│
├── sast_engine/            # Static Application Security Testing (SAST) Engine
│   ├── bandit_scanner.py   # Code scanner for security issues in Python source code (AST checks)
│   ├── semgrep_scanner.py  # Pattern-matching scanner for cross-language rules
│   └── pattern_rules/      # Customizable YAML rules for syntax and pattern matching
│
├── sca_engine/             # Software Composition Analysis (SCA) Engine
│   └── __init__.py         # Dependency parser (requirements.txt) & CVE matcher
│
├── dast_engine/            # Dynamic Application Security Testing (DAST) Engine
│   ├── __init__.py         # Web crawler and attack proxy simulator (SQLi, XSS, SSRF, SSTI)
│   └── attack_modules/     # Specialized payload injection modules for web forms/endpoints
│
├── iast_engine/            # Interactive Application Security Testing (IAST) Engine
│   └── __init__.py         # Runtime event hooks, taint-flow trace, and dangerous call analyzer
│
├── ai_risk_engine/         # Artificial Intelligence Triage & Scoring Engine
│   ├── __init__.py         # RF/XGBoost ensemble model, NLP classifiers, and Jira ticket generator
│   ├── models/             # Serialized ML model binaries (.pkl)
│   └── training_data/      # Datasets for model calibration and features
│
├── ci_cd/                  # Continuous Integration / Continuous Deployment Simulator
│   └── __init__.py         # Mock pipeline executor (GitHub Actions, GitLab CI, Jenkins)
│
├── routes/                 # Flask Blueprints (controllers mapping URL paths to views)
│   ├── auth.py             # User Authentication & RBAC (Role Based Access Control)
│   ├── main.py             # Global security dashboards and metrics
│   ├── api.py              # RESTful API for remote scanners or CI tools
│   ├── repositories.py     # Repository onboarding and scan triggers
│   ├── vulnerabilities.py  # Vulnerability lists, details, and status updates
│   ├── remediation.py      # Jira-style tickets and fix examples
│   ├── sbom.py             # Software Bill of Materials search & export
│   └── analytics.py        # Charting, MTTR (Mean Time To Resolution), and risk trends
│
├── templates/              # HTML layout templates using Jinja2 and Bootstrap 5
├── static/                 # Front-end stylesheets (CSS), UI scripts (JS), and images
└── reports/                # PDF/JSON/HTML security report generator
```

---

## 🔍 The Hybrid Scanning Engines

The platform implements four types of scanners (the **DevSecOps Quad-Core**):

### 1. SAST (Static Application Security Testing)
- **Role:** Analyzes the application's source code without running it.
- **Implementation:** Integrates **Bandit** (for Python AST analysis) and **Semgrep** (for declarative pattern matching).
- **Vulnerabilities Found:** Hardcoded secrets, weak cryptographic algorithms, unparameterized database queries, unsafe imports.
- **Strength:** Excellent code coverage and exact file-line tracking.
- **Weakness:** High false-positive rate (cannot tell if the vulnerable code is actually reachable or active).

### 2. DAST (Dynamic Application Security Testing)
- **Role:** Attacks the live, running application from the outside (black-box testing).
- **Implementation:** Simulates an OWASP ZAP scanner by crawling endpoints, injecting payloads (SQLi, XSS, SSTI, Path Traversal), and evaluating response codes/headers.
- **Vulnerabilities Found:** Missing security headers, SQL injection outputs, reflected XSS, auth bypasses, rate-limit failures.
- **Strength:** Verifies exploitability. If DAST finds it, it is highly likely to be a real bug.
- **Weakness:** Low code coverage. Cannot test backend processes or unexposed functions.

### 3. SCA (Software Composition Analysis)
- **Role:** Scans application dependencies and libraries.
- **Implementation:** Parses dependency manifest files (e.g. `requirements.txt`) and cross-references package versions with a curated local/remote database of CVEs (Common Vulnerabilities and Exposures).
- **Output:** Generates a detailed **SBOM (Software Bill of Materials)** using CycloneDX specs to track software components, licenses, and transitive packages.

### 4. IAST (Interactive Application Security Testing)
- **Role:** Hybrid agent that instruments the application runtime.
- **Implementation:** Monitores taint propagation from inputs (e.g. HTTP parameters) to execution sinks (e.g. database cursor execution, OS command shells) while tests are run.
- **Core Benefit:** Connects SAST and DAST. If SAST reports a vulnerability on line 12 and DAST hits the endpoint, IAST verifies if the untrusted input reached the database function at runtime.

---

## 🧠 AI Risk Scoring & Deduplication Engine

The heart of the platform is the **AI Risk Engine**, which performs three critical tasks:

### 1. Multi-source Vulnerability Correlation
When multiple security tools scan the same project, they report overlapping issues. The engine correlates them by mapping:
- File paths + line numbers (SAST ↔ IAST)
- Target endpoints + input parameters (DAST ↔ IAST ↔ SAST)
- Common Weakness Enumeration IDs (CWE)

If a vulnerability is confirmed across multiple sources (e.g., both static code checks and live endpoint testing), it is marked as `is_runtime_confirmed = 1`, and duplicate findings are linked to a single master record.

### 2. Machine Learning Prioritization
The platform uses an ensemble of **Random Forest** and **XGBoost** classifiers (trained on multi-dimensional security features) to calculate:
- **AI Exploit Probability:** Likelihood of the vulnerability being successfully exploited.
- **AI Risk Score:** A calibrated value (0 to 100) reflecting the true business impact.

#### Exploitability Features Extracted:
| Feature Category | Features Included |
|------------------|-------------------|
| **Static Context** | CVSS Base Score, CWE Severity, Tool Confidence, Code Snippet presence |
| **Dynamic Verification** | Runtime Confirmation (IAST), Payload Execution (DAST), Endpoint Exposure |
| **Dependency Reachability** | Is the package direct or transitive? Is it reachable in runtime code? |
| **Business Context** | Is this a critical microservice? Is the endpoint exposed to the internet? |

### 3. Smart Remediation Generator
Using Natural Language Processing (NLP), the engine automatically constructs a fix plan including:
- **Jira-Style Ticket Ref:** (e.g. `AUTO-SEC-004`)
- **Fix Code Example:** Side-by-side comparison of vulnerable code and its secure replacement.
- **Reference Links:** OWASP Top 10 and CWE reference guides.

---

## 🚦 CI/CD Pipeline Simulator & Security Gates

The platform contains a built-in CI/CD engine that simulates GitHub Actions, GitLab CI, and Jenkins runs. 

```text
Pipeline Started ──> Checkout ──> Build ──> Run Security Scans ──> [Gate Evaluation] ──> Pass/Fail
```

### How the Security Gate Works:
Developers can configure security gates in `config.py` or the platform Settings page:
- **Maximum Risk Score Allowed:** (e.g., if any single vulnerability has an AI Risk Score > 75, block the build).
- **Critical/High Count Thresholds:** (e.g., if there are >0 Critical or >3 High vulnerabilities, block).

If the thresholds are violated, the pipeline state transitions to **BLOCKED** or **FAILED**, and the deployment stage is cancelled. This prevents vulnerable code from rolling out to production.

---

## 🛠️ Remediation Workflow & Jira Tickets

The lifecycle of a vulnerability is tracked through the **Remediation** system:

1. **Detection:** Scanners run and identify an issue.
2. **AI Triage:** The AI evaluates risk and creates a ticket.
3. **Assignment:** Security managers assign tickets to developers.
4. **Resolution:** The developer reads the secure code example, commits the fix, and updates the ticket status to `resolved`.
5. **Verification:** The next pipeline run automatically verifies the fix. If the vulnerability is no longer detected, the ticket is marked `closed`.

---

## 💾 Database Schema & Data Models

The platform uses a fast, thread-safe SQLite database configured in WAL (Write-Ahead Logging) mode.

```
┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐
│     users       │ ───<  │  repositories   │ ───<  │      scans      │
└─────────────────┘       └─────────────────┘       └─────────────────┘
         │                         │                         │
         │                         │                         ▼
         │                         │                ┌─────────────────┐
         └─────────────────────────┼──────────────< │ vulnerabilities │
                                   │                └─────────────────┘
                                   │                         │
                                   ▼                         ▼
                          ┌─────────────────┐       ┌─────────────────┐
                          │  dependencies   │       │  remediation    │
                          └─────────────────┘       │    tickets      │
                                   │                └─────────────────┘
                                   ▼
                          ┌─────────────────┐
                          │ sbom_components │
                          └─────────────────┘
```

Key tables in [schema.sql](file:///e:/Project/hybrid-devsecops-platform/schema.sql):
- **`users`**: Manages RBAC roles (`admin`, `engineer`, `viewer`) and hashed passwords.
- **`repositories`**: Details of onboarded projects.
- **`scans`**: Tracks scan execution times, statuses, and counts.
- **`vulnerabilities`**: The main repository of findings (stores severity, lines, endpoints, AI scores, and flags).
- **`remediation_tickets`**: Tracks action items for developers.
- **`dependencies`** & **`sbom_components`**: Software Bill of Materials (SBOM) registries.
- **`runtime_events`**: Tracks IAST raw hook activities.
- **`audit_logs`**: Ensures compliance and user action histories are recorded.

---

## 🚀 Developer Setup & How to Run

### Installation & Initialization
1. Make sure Python 3.9+ is installed.
2. Activate your virtual environment and install packages:
   ```bash
   pip install -r requirements.txt
   ```
3. Initialize the database and load rich mock data (creates accounts, repositories, and historical graphs):
   ```bash
   python seed_db.py
   ```
4. Start the server:
   ```bash
   python run.py --port 5000
   ```

### Default Credentials
Seeding creates three accounts with the password matching the username pattern:
- **Admin**: Username: `admin` | Password: `admin123`
- **Engineer**: Username: `engineer` | Password: `engineer123`
- **Viewer**: Username: `viewer` | Password: `viewer123`
