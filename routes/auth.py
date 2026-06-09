"""
routes/auth.py — Authentication Blueprint
"""
import bcrypt
from flask import Blueprint, render_template, request, redirect, url_for, flash, current_app, session
from flask_login import login_user, logout_user, login_required, current_user

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = current_app.db
        user_data = db.get_user_by_username(username)

        if user_data:
            try:
                pwd_valid = bcrypt.checkpw(
                    password.encode(),
                    user_data["password_hash"].encode()
                )
            except Exception:
                pwd_valid = False

            if pwd_valid:
                user_obj = current_app.User(user_data)
                login_user(user_obj, remember=bool(request.form.get("remember")))
                db.update_user_login(user_data["id"])
                current_app.audit_log("login", "user", user_data["id"],
                                      {"ip": request.remote_addr})
                flash(f"Welcome back, {username}! 🛡️", "success")
                next_page = request.args.get("next") or url_for("main.dashboard")
                return redirect(next_page)
            else:
                flash("Invalid credentials. Please try again.", "danger")
        else:
            flash("Invalid credentials. Please try again.", "danger")

    return render_template("login.html")


@auth_bp.route("/logout")
@login_required
def logout():
    current_app.audit_log("logout", "user", current_user.id)
    logout_user()
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Admin-only: Create new user via UI."""
    if not current_user.is_authenticated or not current_user.is_admin():
        flash("Only admins can create new accounts.", "danger")
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email    = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        role     = request.form.get("role", "engineer")

        if len(password) < 8:
            flash("Password must be at least 8 characters.", "warning")
            return render_template("register.html")

        try:
            uid = current_app.db.create_user(username, email, password, role)
            current_app.audit_log("create_user", "user", uid, {"username": username, "role": role})
            flash(f"User '{username}' created successfully.", "success")
            return redirect(url_for("settings_bp.settings"))
        except Exception as e:
            flash(f"Error creating user: {str(e)}", "danger")

    return render_template("register.html")
