"""Flask application object, security hooks, template globals, error pages.

Route modules do `from core import app` and register themselves on it.
"""

from flask import Flask, abort, redirect, render_template, request, session, url_for
import hmac

import config
from database import close_db, get_db
from helpers import csrf_token, fine_for, loan_fine

app = Flask(__name__)  # templates/ and static/ are picked up automatically
app.config.update(
    SECRET_KEY=config.SECRET_KEY,
    SESSION_COOKIE_NAME="lqs_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=config.SESSION_COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=config.PERMANENT_SESSION_LIFETIME,
)

app.teardown_appcontext(close_db)


@app.context_processor
def inject_globals():
    unread = 0
    if "user_id" in session:
        try:
            unread = get_db().execute(
                "SELECT COUNT(*) AS c FROM notifications "
                "WHERE user_id=? AND read_at IS NULL",
                (session["user_id"],)).fetchone()["c"]
        except Exception:
            unread = 0
    return {"csrf_token": csrf_token, "loan_days": config.LOAN_DAYS,
            "hold_hours": config.RESERVATION_HOLD_HOURS, "fine_for": fine_for,
            "loan_fine": loan_fine, "unread_count": unread,
            "fine_per_day": config.FINE_PER_DAY,
            "max_renewals": config.MAX_RENEWALS,
            "max_loans": config.MAX_ACTIVE_LOANS,
            "max_fine": config.MAX_UNPAID_FINE}


@app.before_request
def security_checks():
    if request.endpoint == "static":
        return None
    if request.method == "POST":
        expected = session.get("_csrf_token", "")
        supplied = request.form.get("_csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(400)
    uid = session.get("user_id")
    if uid:
        user = get_db().execute(
            "SELECT id, username, full_name, role, must_change_password "
            "FROM users WHERE id=?", (uid,)
        ).fetchone()
        if user is None:
            session.clear()
        else:
            # The role is always re-read from the database, so a demotion or
            # a forged role in the cookie never grants staff access.
            session.update(
                username=user["username"],
                full_name=user["full_name"],
                role=user["role"],
            )
            # Accounts with a temporary / default password must set a new one
            # before using anything else.
            if (user["must_change_password"] and request.endpoint not in
                    ("change_password", "logout", "healthz", "static")):
                return redirect(url_for("change_password"))
    return None


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Don't let browsers/proxies cache pages with personal data.
    if "user_id" in session:
        response.headers.setdefault("Cache-Control", "no-store")
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers.setdefault("Strict-Transport-Security",
                                    "max-age=31536000; includeSubDomains")
    return response


# ---- Error pages ----------------------------------------------------------
@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403,
                           message="You do not have permission to view this page."), 403


@app.errorhandler(400)
def bad_request(_e):
    return render_template("error.html", code=400,
                           message="The request expired or was invalid. Reload the page and try again."), 400


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404,
                           message="The page or record you requested was not found."), 404


@app.errorhandler(405)
def method_not_allowed(_e):
    return render_template("error.html", code=405,
                           message="That action is not allowed on this page."), 405


@app.errorhandler(500)
def server_error(_e):
    return render_template("error.html", code=500,
                           message="Something went wrong on our side. Please try again."), 500
