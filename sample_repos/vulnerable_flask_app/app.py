"""
sample_repos/vulnerable_flask_app/app.py
INTENTIONALLY VULNERABLE Flask application for SAST/DAST/SCA demo.
DO NOT DEPLOY — For security testing demonstration ONLY.
"""
import os
import subprocess
import pickle
import sqlite3
import hashlib
import requests
import yaml
from flask import Flask, request, render_template_string, redirect, session

app = Flask(__name__)
# VULNERABILITY: Hardcoded secret key (CWE-321)
app.secret_key = "super_secret_key_12345"
# VULNERABILITY: Debug mode enabled (CWE-94)
app.config["DEBUG"] = True

# Insecure database connection
DB_PATH = "users.db"

def get_db():
    return sqlite3.connect(DB_PATH)

# VULNERABILITY: SQL Injection (CWE-89)
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    conn = get_db()
    # BAD: Direct string concatenation
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    user = conn.execute(query).fetchone()
    if user:
        session["user"] = username
        return "Login successful"
    return "Login failed", 401

# VULNERABILITY: Reflected XSS (CWE-79)
@app.route("/search")
def search():
    query = request.args.get("q", "")
    # BAD: Directly embedding user input into HTML
    template = f"<h1>Search results for: {query}</h1>"
    return render_template_string(template)

# VULNERABILITY: Command Injection (CWE-78)
@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    # BAD: Shell injection via user-controlled input
    result = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return result

# VULNERABILITY: Path Traversal (CWE-22)
@app.route("/file")
def read_file():
    filename = request.args.get("name", "")
    # BAD: No sanitization of file path
    with open(filename, "r") as f:
        return f.read()

# VULNERABILITY: Insecure Deserialization (CWE-502)
@app.route("/deserialize", methods=["POST"])
def deserialize():
    data = request.get_data()
    # BAD: Deserializing untrusted data
    obj = pickle.loads(data)
    return str(obj)

# VULNERABILITY: Weak password hashing (CWE-327)
def hash_password(password: str) -> str:
    # BAD: MD5 is cryptographically broken
    return hashlib.md5(password.encode()).hexdigest()

# VULNERABILITY: SSRF (CWE-918)
@app.route("/fetch")
def fetch_url():
    url = request.args.get("url", "")
    # BAD: No URL validation — SSRF possible
    response = requests.get(url)
    return response.text

# VULNERABILITY: Hardcoded API credentials (CWE-798)
API_KEY = "sk-prod-abc123xyz789-secret-key"
DB_PASSWORD = "admin123"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# VULNERABILITY: Unsafe YAML load (CWE-502)
@app.route("/config", methods=["POST"])
def load_config():
    config_data = request.get_data(as_text=True)
    # BAD: yaml.load without Loader is dangerous
    config = yaml.load(config_data)
    return str(config)

# VULNERABILITY: SSTI — Server-Side Template Injection (CWE-94)
@app.route("/render")
def render_user():
    name = request.args.get("name", "World")
    # BAD: User input directly in template string
    template = "Hello " + name + "! Welcome to our platform."
    return render_template_string(template)

# VULNERABILITY: Missing authentication
@app.route("/admin/users")
def admin_users():
    # BAD: No authentication check
    conn = get_db()
    users = conn.execute("SELECT * FROM users").fetchall()
    return str(users)

if __name__ == "__main__":
    app.run(debug=True)
