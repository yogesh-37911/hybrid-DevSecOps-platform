# 🛡️ Static + Dynamic Hybrid Analyzer for Secure CI/CD Pipelines

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Flask](https://img.shields.io/badge/Flask-3.0.3-black?logo=flask)](https://flask.palletsprojects.com/)
[![SQLite](https://img.shields.io/badge/SQLite-WAL_Mode-blue?logo=sqlite)](https://sqlite.org/)
[![Bootstrap 5](https://img.shields.io/badge/Bootstrap-5.3.3-purple?logo=bootstrap)](https://getbootstrap.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

An enterprise-grade DevSecOps platform integrating **SAST** (Static), **DAST** (Dynamic), **SCA** (Software Composition Analysis), and **IAST** (Interactive) into a unified, intelligent pipeline with AI-driven risk prioritization.

Built as a comprehensive demonstration for final-year engineering projects, enterprise DevSecOps proofs-of-concept, and cybersecurity portfolios.

---

## ✨ Key Features

- **Unified Security Dashboard:** Single pane of glass aggregating vulnerabilities from multiple security tools.
- **AI Risk Engine:** Utilizes an ensemble of `RandomForest` and `XGBoost` (via `scikit-learn`) to intelligently score and prioritize vulnerabilities based on exploitability probability, significantly reducing false positives.
- **Hybrid Scanning Capabilities:**
  - **SAST:** Source code analysis utilizing tools like Bandit and Semgrep.
  - **DAST:** Dynamic application scanning simulating OWASP ZAP behaviors.
  - **SCA:** Dependency analysis identifying outdated or vulnerable packages (Trivy, Safety).
  - **IAST:** Real-time runtime event tracking (Taint flow analysis, dangerous calls).
- **Automated CI/CD Integration:** Simulates and orchestrates security gates for GitHub Actions, GitLab CI, and Jenkins. Blocks builds automatically if critical vulnerabilities are detected.
- **Remediation Workflow:** Generates automated Jira-style remediation tickets with code-level fix recommendations and OWASP/CWE references.
- **SBOM Generation:** Deep software bill of materials (SBOM) extraction and tracking.

---

## 🛠️ Technology Stack

| Component         | Technologies Used |
|------------------|-------------------|
| **Backend**       | Python 3, Flask, Werkzeug, bcrypt |
| **Frontend**      | HTML5, CSS3, JavaScript, Bootstrap 5.3, Chart.js, FontAwesome |
| **Database**      | SQLite (WAL Mode enabled, Thread-Safe) |
| **Machine Learning** | scikit-learn, XGBoost, numpy, pandas |
| **Simulated Tools** | Bandit, Semgrep, OWASP ZAP, Trivy, Safety, Dependency-Check |

---

## 🚀 Quick Start & Installation

### 1. Prerequisites
- **Python 3.9** or higher installed.
- (Optional) A virtual environment to keep dependencies clean.

### 2. Setup the Environment
Clone the repository and install the required dependencies:

```bash
# Clone the repository
git clone https://github.com/yourusername/hybrid-devsecops-platform.git
cd hybrid-devsecops-platform

# (Optional but recommended) Create and activate a virtual environment
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Mac/Linux:
source venv/bin/activate

# Install the dependencies
pip install -r requirements.txt
```

### 3. Seed the Database with Demo Data
To immediately see the platform in action with rich visual charts, sample repositories, historical metrics, and CI/CD runs, use the seed script:

```bash
python seed_db.py
```
*Note: This will populate the SQLite database with 3 sample repositories, 12 vulnerabilities, 5 CI/CD pipeline runs, and 30 days of risk metrics.*

### 4. Run the Application
Start the Flask production server:

```bash
python run.py --port 5000
```

The platform will now be running locally at `http://localhost:5000`

---

## 🔐 Authentication Credentials

If you seeded the database using `seed_db.py`, the following demo accounts are available:

| Role | Username | Password |
|------|----------|----------|
| **Administrator** | `admin` | `admin123` |
| **Security Engineer** | `engineer` | `engineer123` |
| **Viewer / Auditor** | `viewer` | `viewer123` |

---

## 📖 How to Use the Platform

### 1. The Dashboard (`/`)
Upon login, you are greeted with the primary dashboard. This provides a high-level overview of your organizational security posture.
- View the **Global Risk Score** trend over the past 30 days.
- Check the distribution of vulnerabilities by severity and type.
- Monitor recent CI/CD pipeline runs and their pass/fail status.

### 2. Repositories & Scanning (`/repositories`)
- **Add a Repository:** Click "Add Repository" to onboard a new GitHub/GitLab URL.
- **Trigger Scans:** Select a repository and initiate a scan (`SAST`, `DAST`, `SCA`, or `Full Hybrid`).
- The system orchestrates the background scanning engines, correlates the results, and applies AI scoring to the findings.

### 3. Vulnerability Triage (`/vulnerabilities`)
- All aggregated findings appear here.
- Notice the **AI Risk Score** out of 100 — this helps you cut through the noise of false positives.
- Click on any vulnerability to view code snippets, exact line numbers, CVSS metrics, and the AI's exploit probability assessment.

### 4. Remediation Tickets (`/remediation`)
- When a developer needs to fix an issue, a ticket is created.
- Tickets contain step-by-step fix recommendations and exact **secure code examples**.

### 5. CI/CD Monitoring (`/cicd`)
- Watch simulated pipelines from Jenkins, GitLab, and GitHub Actions.
- View the **Security Gate** status. If a scan detects critical findings, the pipeline is automatically blocked, demonstrating proactive DevSecOps.

---

## 🏗️ Project Architecture

```text
hybrid-devsecops-platform/
├── ai_risk_engine/     # Machine Learning ensemble for risk prioritization
├── ci_cd/              # Pipeline orchestration & security gate logic
├── dast_engine/        # Dynamic application scanning modules
├── database/           # SQLite manager and DB initialization logic
├── iast_engine/        # Interactive/Runtime analysis simulation
├── routes/             # Flask Blueprints (API, Auth, Dashboard, etc.)
├── sast_engine/        # Static analysis modules (Bandit/Semgrep patterns)
├── sca_engine/         # Dependency parsing and CVE matching
├── static/             # CSS, JavaScript, Images
├── templates/          # Jinja2 HTML Templates
├── app.py              # Flask Application Factory
├── run.py              # Main startup script
├── seed_db.py          # Demo data generator
└── schema.sql          # Core SQLite table definitions
```

---

## 👨‍💻 Author & Research
Developed as a comprehensive research prototype and engineering showcase to demonstrate modern DevSecOps integration techniques and AI-assisted vulnerability management. 

Enjoy exploring the HybridSecOps Platform!
