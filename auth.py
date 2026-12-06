"""Sign in, registration, password change and notifications."""

import psycopg2
from flask import flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import config
from core import app
from database import get_db
from helpers import (clear_login_attempts, client_ip, login_attempt_count,
                     login_rate_limited, login_required, lockout_message,
                     now_iso, record_login_attempt, run_maintenance)
from validators import FULL_NAME_RE, STUDENT_ID_RE, password_problem

_DUMMY_HASH = generate_password_hash("not-a-real-password")


@app.route("/")
def home():
    if "user_id" not in session:
        return redirect(url_for("login"))
    if session.get("role") in ("librarian", "admin"):
        return redirect(url_for("librarian_dashboard"))
    return redirect(url_for("books"))


@app.route("/healthz")
def healthz():
    return {"status": "ok"}


@app.route("/register", methods=["GET", "POST"])
def register():
    # Registration is for new students only; signed-in users have no use for it.
    if "user_id" in session:
        return redirect(url_for("home"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        # Collapse repeated spaces so "Juan   Dela  Cruz" is stored cleanly.
        full_name = " ".join(request.form.get("full_name", "").split())
        student_id = request.form.get("student_id", "").strip() or None
        # NOTE: no "role" field is ever read from the form. Every account
        # created here is a student; staff roles are granted by an admin only.

        db = get_db()
        if not username or not password or not full_name:
            flash("Username, password and full name are required.", "error")
        elif not (3 <= len(username) <= 30 and username.isascii() and username.isalpha()):
            flash("Username must be 3–30 letters only. Numbers, spaces and symbols are not allowed.", "error")
        elif username.lower().startswith(config.RESERVED_USERNAME_PREFIXES):
            flash("That username is reserved. Please choose another.", "error")
        elif password_problem(password):
            flash(password_problem(password), "error")
        elif password != confirm_password:
            flash("Passwords do not match.", "error")
        elif len(full_name) > 100:
            flash("Full name is too long.", "error")
        elif not FULL_NAME_RE.match(full_name):
            flash("Full name may contain letters and spaces only. "
                  "Numbers and symbols are not allowed.", "error")
        elif student_id and not STUDENT_ID_RE.match(student_id):
            flash("Student ID may contain numbers and dashes only (for example "
                  "2021-00123), up to 30 characters. No letters, spaces or "
                  "other symbols.", "error")
        elif db.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)",
                        (username,)).fetchone():
            flash("That username is already taken.", "error")
        elif student_id and db.execute("SELECT 1 FROM users WHERE student_id=?",
                                       (student_id,)).fetchone():
            flash("That student ID is already registered.", "error")
        else:
            try:
                db.execute(
                    "INSERT INTO users(username, password_hash, full_name, student_id, email, role) "
                    "VALUES (?,?,?,?,?,'student')",
                    (username, generate_password_hash(password),
                     full_name, student_id, None))
                db.commit()
            except psycopg2.IntegrityError:
                # Two simultaneous sign-ups used to cause a 500.
                db.rollback()
                flash("That username or student ID is already registered.", "error")
            else:
                flash("Account created. You may now log in.", "success")
                return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET" and "user_id" in session:
        return redirect(url_for("home"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        ip = client_ip()
        # Locked out after LOGIN_MAX_ATTEMPTS failed logins.
        if login_rate_limited(db, ip, username):
            flash(lockout_message(), "error")
            return render_template("login.html")
        user = db.execute("SELECT * FROM users WHERE username=?",
                          (username,)).fetchone()
        # Always do one hash check so response time does not reveal
        # whether the username exists.
        hash_to_check = user["password_hash"] if user else _DUMMY_HASH
        valid = check_password_hash(hash_to_check, password)
        if user and valid:
            clear_login_attempts(db, ip, username)
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]
            if user["must_change_password"]:
                flash("Please set a new password before continuing.", "info")
                return redirect(url_for("change_password"))
            try:  # create due-soon / overdue notices right away
                run_maintenance(db)
            except Exception:
                pass
            flash(f"Welcome back, {user['full_name']}!", "success")
            return redirect(url_for("home"))
        record_login_attempt(db, ip, username)
        used = login_attempt_count(db, ip, username)
        remaining = config.LOGIN_MAX_ATTEMPTS - used
        if remaining <= 0:
            # Third failed attempt: lock right away.
            flash(lockout_message(), "error")
        else:
            flash(f"Invalid username or password. {remaining} attempt(s) left "
                  "before sign-in is locked.", "error")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    """Let any signed-in user change their own password."""
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id=?",
                          (session["user_id"],)).fetchone()
        if not check_password_hash(user["password_hash"], current):
            flash("Your current password is incorrect.", "error")
        elif password_problem(new):
            flash(password_problem(new), "error")
        elif new != confirm:
            flash("New passwords do not match.", "error")
        elif check_password_hash(user["password_hash"], new):
            flash("The new password must be different from the current one.", "error")
        else:
            db.execute("UPDATE users SET password_hash=?, must_change_password=0 "
                       "WHERE id=?", (generate_password_hash(new), user["id"]))
            db.commit()
            flash("Password changed.", "success")
            return redirect(url_for("home"))
    return render_template("change_password.html")


@app.route("/notifications")
@login_required
def notifications():
    db = get_db()
    try:
        run_maintenance(db)
    except Exception:
        pass
    rows = db.execute(
        "SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 50",
        (session["user_id"],)).fetchall()
    items = [dict(r, is_new=r["read_at"] is None) for r in rows]
    db.execute("UPDATE notifications SET read_at=? WHERE user_id=? AND read_at IS NULL",
               (now_iso(), session["user_id"]))
    return render_template("notifications.html", items=items)
