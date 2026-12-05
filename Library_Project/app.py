"""
Library Queue Monitoring and Book Reservation System
----------------------------------------------------
A single-file Flask + Neon PostgreSQL web application.

Features
  * Student / Librarian / Admin accounts (hashed passwords)
  * Public registration creates STUDENT accounts only (strong password +
    password confirmation required; no email collected)
  * Full name accepts letters and spaces only, username accepts letters only,
    and student ID accepts digits and dashes only (checked in the browser and
    on the server)
  * Librarian and admin accounts can only be created by an existing admin
  * Book inventory: search, view availability, admin CRUD
  * Book reservations (pending -> ready -> fulfilled / cancelled / expired)
  * Virtual first-come-first-served queue for BORROW and RETURN transactions
  * Librarian dashboard: live queue monitor, serve / cancel entries,
    confirm reservations, overdue tracking, recent activity
  * Admin panel: manage books, user roles, and delete accounts
  * Borrow limit per student (MAX_ACTIVE_LOANS)
  * Overdue fines (FINE_PER_DAY) with a "mark paid" action for staff;
    borrowing is blocked while unpaid fines exceed MAX_UNPAID_FINE
  * Loan renewals (MAX_RENEWALS) unless another student has reserved
  * Change password; admin "reset password" (temporary password, must be
    changed at next sign-in); the built-in default admin password must be
    changed on first login

  * Students can cancel their own reservations
  * "Issue & Return" desk page for walk-in checkout and return
  * In-app notifications:
      - STUDENTS are notified when a reservation is ready / expired /
        cancelled, when staff serve their borrow request or issue their
        reservation, when their return is processed, and for due soon /
        overdue / fines
      - STAFF (librarians and admins) are notified when a student reserves a
        book, joins the borrow or return queue, or cancels a reservation /
        leaves a queue
  * Audit log of staff / admin actions (admin page)
  * Fines are stored at return time (changing FINE_PER_DAY no longer
    rewrites history); admins can waive a fine; accounts with unpaid fines
    cannot be deleted
  * Login throttling stored in the database (works on serverless):
    3 failed attempts lock the sign-in for 5 minutes
  * Pagination on long lists
  * Reports page with CSV export
  * All dates and times are in Philippine time (UTC+08:00)

Run:
    pip install -r requirements.txt
    export DATABASE_URL="<Neon PostgreSQL connection string>"
    export SECRET_KEY="<long random string>"
    export ADMIN_PASSWORD="<strong initial admin password>"
    python app.py
    open http://127.0.0.1:5000

The initial administrator is created from ADMIN_USERNAME and ADMIN_PASSWORD environment variables. Students register themselves; the admin promotes librarians from the Users page.

Database changes are applied automatically at start-up by init_db():
new tables (notifications, audit_log, login_attempts) and new columns
(transactions.fine_amount, transactions.fine_waived). Existing data is kept.
"""

import csv
import functools
import hmac
import io
import os
import re
import secrets
import string
import time
import warnings

import psycopg2
from psycopg2.extras import RealDictCursor
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from jinja2 import DictLoader
from werkzeug.security import check_password_hash, generate_password_hash

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
ON_VERCEL = bool(os.environ.get("VERCEL"))
DATABASE_URL = os.environ.get("DATABASE_URL") or os.environ.get("NEON_DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL is missing. Add your Neon PostgreSQL connection string "
        "to the Vercel project's Environment Variables."
    )

LOAN_DAYS = 14           # borrowing period
AVG_SERVICE_MINUTES = 2  # used for wait-time estimates
RESERVATION_HOLD_HOURS = 48
DASHBOARD_REFRESH_SECONDS = 15

MAX_ACTIVE_LOANS = 5     # books a student may hold at once
MAX_RENEWALS = 1         # times one loan can be extended
FINE_PER_DAY = 5         # pesos per day overdue
MAX_UNPAID_FINE = 100    # borrowing is blocked when unpaid fines exceed this

DUE_SOON_DAYS = 2        # "due soon" notification window
PER_PAGE = 20            # rows per page on long lists
NOTIFICATION_KEEP_DAYS = 60

# All dates and times in the app use Philippine time (UTC+08:00), whatever the
# server's own clock is set to (Vercel servers run on UTC). The Philippines has
# no daylight saving time, so a fixed offset is exact and needs no tz database.
PH_TZ = timezone(timedelta(hours=8), "PHT")

# Usernames that students may not register (prevents look-alike staff names).
# Built-in administrator login (override with ADMIN_USERNAME / ADMIN_PASSWORD).
DEFAULT_ADMIN_USERNAME = "LibAdmin"
DEFAULT_ADMIN_PASSWORD = "Admin_2O26*"

RESERVED_USERNAME_PREFIXES = ("admin", "libadmin", "librarian", "staff", "root",
                              "system")

# Old demo credentials. Only used to clean them out of databases created by
# earlier versions of this app (see purge_demo_accounts).
_LEGACY_DEMO_ACCOUNTS = (
    ("admin", "admin123"),
    ("librarian", "lib123"),
    ("juan", "student123"),
    ("ana", "student123"),
)

# Never run a public deployment with the well-known development key
# (anyone could forge an admin session with it).
_secret_key = os.environ.get("SECRET_KEY")
if not _secret_key:
    if ON_VERCEL:
        raise RuntimeError(
            "SECRET_KEY is missing. Add a long random SECRET_KEY in Vercel "
            "Environment Variables."
        )
    _secret_key = secrets.token_hex(32)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=_secret_key,
    SESSION_COOKIE_NAME="lqs_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Secure cookies are the default on Vercel (always HTTPS).
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE",
                                         "1" if ON_VERCEL else "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

# Login throttling (stored in the login_attempts table so it works across
# serverless instances). After LOGIN_MAX_ATTEMPTS failed logins the sign-in is
# locked for LOGIN_WINDOW_SECONDS.
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_ATTEMPTS = 3
_DUMMY_HASH = generate_password_hash("not-a-real-password")

PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128

# Registration field rules.
# Full name: letters (including accented ones such as ñ) separated by single
# spaces. No numbers or symbols.
FULL_NAME_RE = re.compile(r"^[^\W\d_]+(?: [^\W\d_]+)*$")
# Student ID: digits (ASCII 0-9) with single dashes between digit groups,
# e.g. 2021-00123. Must start and end with a digit; up to 30 characters.
STUDENT_ID_RE = re.compile(r"^(?=.{1,30}$)[0-9]+(?:-[0-9]+)*$")


def password_problem(password):
    """Return a message describing why the password is too weak, or None.

    Policy: 8-128 characters with at least one uppercase letter, one
    lowercase letter, one number and one special character.
    """
    if not (PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH):
        return (f"Password must be {PASSWORD_MIN_LENGTH}–{PASSWORD_MAX_LENGTH} "
                "characters long.")
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return "Password must include at least one number."
    if not any(ch in string.punctuation for ch in password):
        return "Password must include at least one special character (for example ! @ # $ % & *)."
    return None


# --------------------------------------------------------------------------
# Database helpers
# --------------------------------------------------------------------------
class PgCursorWrapper:
    """Cursor compatibility for the sqlite-style API used by this application."""

    def __init__(self, cursor, lastrowid=None):
        self._cursor = cursor
        self._lastrowid = lastrowid

    @property
    def rowcount(self):
        return self._cursor.rowcount

    @property
    def lastrowid(self):
        return self._lastrowid

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    def __iter__(self):
        return iter(self._cursor)


class PgConnWrapper:
    """Translate SQLite-style placeholders and transaction calls for PostgreSQL."""

    def __init__(self, dsn):
        self._conn = psycopg2.connect(
            dsn,
            cursor_factory=RealDictCursor,
            connect_timeout=10,
            sslmode="require",
        )
        self._conn.autocommit = True

    def execute(self, sql, params=None):
        query = sql.strip()
        upper = query.upper()

        if upper == "BEGIN IMMEDIATE":
            self._conn.autocommit = False
            cur = self._conn.cursor()
            cur.execute("BEGIN")
            # SQLite's BEGIN IMMEDIATE reserves the write transaction up front.
            # Acquire consistent PostgreSQL table locks to avoid check/update races.
            cur.execute(
                "LOCK TABLE users, books, transactions, reservations, queue_entries "
                "IN SHARE ROW EXCLUSIVE MODE"
            )
            return PgCursorWrapper(cur)

        if upper.startswith("PRAGMA"):
            return PgCursorWrapper(self._conn.cursor())

        # NOTE: SQL passed through here must not contain a literal "?" or "%"
        # (they are placeholders) and "MIN(" is rewritten to "LEAST(".
        pg_sql = query.replace("?", "%s")
        pg_sql = re.sub(r"\bMIN\s*\(", "LEAST(", pg_sql, flags=re.IGNORECASE)

        lastrowid = None
        # Reservations and queue entries return their new id so callers can
        # build per-row notification keys.
        if ((upper.startswith("INSERT INTO RESERVATIONS")
             or upper.startswith("INSERT INTO QUEUE_ENTRIES"))
                and "RETURNING" not in upper):
            pg_sql += " RETURNING id"

        cur = self._conn.cursor()
        cur.execute(pg_sql, params or ())
        if " RETURNING ID" in pg_sql.upper():
            inserted = cur.fetchone()
            lastrowid = inserted["id"] if inserted else None
        return PgCursorWrapper(cur, lastrowid=lastrowid)

    def executemany(self, sql, seq_of_params):
        pg_sql = sql.strip().replace("?", "%s")
        cur = self._conn.cursor()
        cur.executemany(pg_sql, seq_of_params)
        return PgCursorWrapper(cur)

    def commit(self):
        if not self._conn.autocommit:
            self._conn.commit()
            self._conn.autocommit = True

    def rollback(self):
        if not self._conn.autocommit:
            self._conn.rollback()
            self._conn.autocommit = True

    def close(self):
        self._conn.close()


def get_db():
    if "db" not in g:
        g.db = PgConnWrapper(DATABASE_URL)
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    student_id TEXT UNIQUE,
    email TEXT UNIQUE,
    role TEXT NOT NULL DEFAULT 'student'
         CHECK (role IN ('student','librarian','admin')),
    must_change_password INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS books (
    id BIGSERIAL PRIMARY KEY,
    isbn TEXT,
    title TEXT NOT NULL,
    author TEXT NOT NULL,
    category TEXT,
    total_copies INTEGER NOT NULL DEFAULT 1 CHECK (total_copies >= 1),
    available_copies INTEGER NOT NULL DEFAULT 1
        CHECK (available_copies >= 0 AND available_copies <= total_copies)
);

CREATE TABLE IF NOT EXISTS transactions (
    id BIGSERIAL PRIMARY KEY,
    book_id BIGINT NOT NULL REFERENCES books(id),
    user_id BIGINT NOT NULL REFERENCES users(id),
    borrow_date TEXT NOT NULL,
    due_date TEXT NOT NULL,
    return_date TEXT,
    status TEXT NOT NULL DEFAULT 'borrowed'
        CHECK (status IN ('borrowed','returned','overdue')),
    renewals INTEGER NOT NULL DEFAULT 0,
    fine_paid INTEGER NOT NULL DEFAULT 0,
    fine_amount INTEGER NOT NULL DEFAULT 0,
    fine_waived INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS reservations (
    id BIGSERIAL PRIMARY KEY,
    book_id BIGINT NOT NULL REFERENCES books(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','ready','fulfilled','cancelled','expired')),
    created_at TEXT NOT NULL,
    ready_at TEXT,
    expires_at TEXT
);

CREATE TABLE IF NOT EXISTS queue_entries (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    book_id BIGINT REFERENCES books(id) ON DELETE SET NULL,
    transaction_id BIGINT REFERENCES transactions(id) ON DELETE SET NULL,
    action TEXT NOT NULL CHECK (action IN ('borrow','return')),
    status TEXT NOT NULL DEFAULT 'waiting'
        CHECK (status IN ('waiting','done','cancelled')),
    created_at TEXT NOT NULL,
    served_at TEXT,
    served_by BIGINT REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS notifications (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    message TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'info',
    link TEXT,
    created_at TEXT NOT NULL,
    read_at TEXT,
    dedupe_key TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    created_at TEXT NOT NULL,
    actor_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    actor_name TEXT,
    action TEXT NOT NULL,
    target TEXT,
    details TEXT
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id BIGSERIAL PRIMARY KEY,
    ip TEXT NOT NULL,
    username TEXT NOT NULL,
    attempted_at DOUBLE PRECISION NOT NULL
);
"""


def _pg_columns(conn, table_name):
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND table_name = ?",
        (table_name,),
    ).fetchall()
    return {row["column_name"] for row in rows}


def init_db():
    """Create/migrate the Neon schema, clean legacy demo users and seed books."""
    conn = PgConnWrapper(DATABASE_URL)
    try:
        for statement in SCHEMA.strip().split(";"):
            if statement.strip():
                conn.execute(statement)

        migrations = (
            ("users", "must_change_password",
             "ALTER TABLE users ADD COLUMN IF NOT EXISTS "
             "must_change_password INTEGER NOT NULL DEFAULT 0"),
            ("transactions", "renewals",
             "ALTER TABLE transactions ADD COLUMN IF NOT EXISTS "
             "renewals INTEGER NOT NULL DEFAULT 0"),
            ("transactions", "fine_paid",
             "ALTER TABLE transactions ADD COLUMN IF NOT EXISTS "
             "fine_paid INTEGER NOT NULL DEFAULT 0"),
            ("transactions", "fine_amount",
             "ALTER TABLE transactions ADD COLUMN IF NOT EXISTS "
             "fine_amount INTEGER NOT NULL DEFAULT 0"),
            ("transactions", "fine_waived",
             "ALTER TABLE transactions ADD COLUMN IF NOT EXISTS "
             "fine_waived INTEGER NOT NULL DEFAULT 0"),
            ("reservations", "ready_at",
             "ALTER TABLE reservations ADD COLUMN IF NOT EXISTS ready_at TEXT"),
            ("reservations", "expires_at",
             "ALTER TABLE reservations ADD COLUMN IF NOT EXISTS expires_at TEXT"),
        )
        for table, column, ddl in migrations:
            if column not in _pg_columns(conn, table):
                conn.execute(ddl)
                if (table, column) == ("transactions", "fine_amount"):
                    # One-time backfill: freeze the fine of loans that were
                    # already returned, using the current daily rate.
                    conn.execute(
                        "UPDATE transactions SET fine_amount = "
                        "GREATEST(0, (return_date::date - due_date::date)) "
                        f"* {int(FINE_PER_DAY)} WHERE return_date IS NOT NULL"
                    )

        for statement in (
            "CREATE INDEX IF NOT EXISTS idx_queue_waiting_order "
            "ON queue_entries(status, action, created_at, id)",
            "CREATE INDEX IF NOT EXISTS idx_queue_user_book "
            "ON queue_entries(user_id, book_id, action, status)",
            "CREATE INDEX IF NOT EXISTS idx_reservations_book_order "
            "ON reservations(book_id, status, created_at, id)",
            "CREATE INDEX IF NOT EXISTS idx_transactions_user_book_status "
            "ON transactions(user_id, book_id, status)",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_dedupe "
            "ON notifications(user_id, dedupe_key)",
            "CREATE INDEX IF NOT EXISTS idx_notifications_user "
            "ON notifications(user_id, read_at, id)",
            "CREATE INDEX IF NOT EXISTS idx_login_attempts_lookup "
            "ON login_attempts(ip, username, attempted_at)",
        ):
            conn.execute(statement)

        purge_demo_accounts(conn)
        bootstrap_admin(conn)

        book_count = conn.execute(
            "SELECT COUNT(*) AS c FROM books"
        ).fetchone()["c"]
        if book_count == 0:
            books = [
                ("978-0132350884", "Clean Code", "Robert C. Martin",
                 "Computer Science", 3, 3),
                ("978-0134685991", "Effective Java", "Joshua Bloch",
                 "Computer Science", 2, 2),
                ("978-0062316097", "Sapiens", "Yuval Noah Harari",
                 "History", 4, 4),
                ("978-0143127741", "The Body Keeps the Score", "Bessel van der Kolk",
                 "Psychology", 2, 2),
                ("978-1501139154", "Educated", "Tara Westover",
                 "Biography", 1, 1),
                ("978-0321563842", "The C Programming Language", "Brian W. Kernighan",
                 "Computer Science", 3, 3),
                ("978-0061120084", "To Kill a Mockingbird", "Harper Lee",
                 "Fiction", 5, 5),
            ]
            conn.executemany(
                "INSERT INTO books(isbn, title, author, category, total_copies, "
                "available_copies) VALUES (?,?,?,?,?,?)",
                books,
            )
    finally:
        conn.close()


def ph_now():
    """Current Philippine time (UTC+08:00).

    Returned without tzinfo so it matches the "YYYY-MM-DDTHH:MM:SS" text stored
    in the database and can be compared with it directly.
    """
    return datetime.now(PH_TZ).replace(tzinfo=None)


def now_iso():
    return ph_now().isoformat(timespec="seconds")


def today_iso():
    return ph_now().date().isoformat()


def parse_int(value, default=None, min_val=None, max_val=None):
    """Robust integer parsing for form inputs."""
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    if min_val is not None and n < min_val:
        return default
    if max_val is not None and n > max_val:
        return default
    return n


def like_pattern(text):
    """Escape LIKE wildcards so a search for '%' or '_' is literal."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def page_info(total, per_page=PER_PAGE):
    """Pagination values for the current ?page= argument."""
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(parse_int(request.args.get("page"), default=1, min_val=1), pages)
    return {"page": page, "pages": pages, "per_page": per_page,
            "offset": (page - 1) * per_page, "total": total}


def redirect_back(fallback="home"):
    """Only follow the Referer if it points back to this site."""
    ref = request.referrer
    if ref:
        parsed = urlparse(ref)
        if (parsed.netloc == request.host and parsed.path.startswith("/")
                and not parsed.path.startswith("//")):
            target = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            return redirect(target)
    return redirect(url_for(fallback))


def refresh_overdue(db):
    """Flag borrowed books whose due date has passed."""
    db.execute(
        "UPDATE transactions SET status='overdue' "
        "WHERE status='borrowed' AND due_date < ?",
        (today_iso(),),
    )


# ---- Fines and borrowing limits -------------------------------------------
def fine_for(due_date, return_date=None):
    """Fine in pesos: whole days late (until return, or today) x FINE_PER_DAY."""
    try:
        end = datetime.fromisoformat(return_date or today_iso()).date()
        due = datetime.fromisoformat(due_date).date()
    except (TypeError, ValueError):
        return 0
    return max(0, (end - due).days) * FINE_PER_DAY


def loan_fine(row):
    """Current fine for a transaction row.

    Returned loans use the fine stored at return time (so changing
    FINE_PER_DAY never rewrites history); loans still out grow daily.
    Waived fines count as zero.
    """
    if row["fine_waived"]:
        return 0
    if row["return_date"]:
        return row["fine_amount"] or 0
    return fine_for(row["due_date"])


# SQL condition for "this loan carries an unpaid fine" (alias-free columns).
_UNPAID_CONDITION = (
    "fine_paid=0 AND fine_waived=0 AND "
    "((return_date IS NOT NULL AND fine_amount>0) "
    " OR (return_date IS NULL AND due_date < ?))"
)


def unpaid_fines(db, user_id):
    """Total of this student's unpaid fines (returned-late and still-overdue)."""
    rows = db.execute(
        "SELECT due_date, return_date, fine_amount, fine_waived FROM transactions "
        "WHERE user_id=? AND " + _UNPAID_CONDITION,
        (user_id, today_iso())).fetchall()
    return sum(loan_fine(r) for r in rows)


def active_loan_count(db, user_id):
    return db.execute(
        "SELECT COUNT(*) AS c FROM transactions WHERE user_id=? "
        "AND status IN ('borrowed','overdue')", (user_id,)).fetchone()["c"]


def borrow_block_reason(db, user_id):
    """Return why this student may not borrow right now, or None."""
    if active_loan_count(db, user_id) >= MAX_ACTIVE_LOANS:
        return (f"Borrowing is blocked: the limit of {MAX_ACTIVE_LOANS} "
                "active loans is reached.")
    owed = unpaid_fines(db, user_id)
    if owed > MAX_UNPAID_FINE:
        return (f"Borrowing is blocked: unpaid fines of ₱{owed} exceed "
                f"the ₱{MAX_UNPAID_FINE} limit.")
    return None


def humanize_since(iso_string):
    """Turn an ISO timestamp into a short 'how long ago' label."""
    try:
        then = datetime.fromisoformat(iso_string)
    except (TypeError, ValueError):
        return "—"
    seconds = max(0, (ph_now() - then).total_seconds())
    if seconds < 60:
        return "just now"
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes} min"
    hours = minutes // 60
    if hours < 24:
        return f"{hours} hr {minutes % 60} min"
    return f"{hours // 24} day(s)"


# ---- Audit log and notifications -------------------------------------------
def audit(db, action, target=None, details=None):
    """Record who did what. Call it before commit so it is part of the action."""
    db.execute(
        "INSERT INTO audit_log(created_at, actor_id, actor_name, action, target, details) "
        "VALUES (?,?,?,?,?,?)",
        (now_iso(), session.get("user_id"), session.get("username"), action,
         (target or "")[:200] or None, (details or "")[:500] or None))


def notify(db, user_id, message, kind="info", link="/my/queue", dedupe=None):
    """Create an in-app notification (ignored if the dedupe key already exists)."""
    db.execute(
        "INSERT INTO notifications(user_id, message, kind, link, created_at, dedupe_key) "
        "VALUES (?,?,?,?,?,?) ON CONFLICT (user_id, dedupe_key) DO NOTHING",
        (user_id, message[:500], kind, link, now_iso(), dedupe))


def notify_staff(db, message, kind="info", link="/librarian", dedupe=None):
    """Send one notification to every librarian and admin account.

    Call it inside the same transaction as the student's action so the
    notice only exists if the action succeeded.
    """
    db.execute(
        "INSERT INTO notifications(user_id, message, kind, link, created_at, dedupe_key) "
        "SELECT id, ?::text, ?::text, ?::text, ?::text, ?::text FROM users "
        "WHERE role IN ('librarian','admin') "
        "ON CONFLICT (user_id, dedupe_key) DO NOTHING",
        (message[:500], kind, link, now_iso(), dedupe))


def generate_due_notifications(db):
    """Create 'due soon' and 'overdue' notices for every active loan (idempotent)."""
    today = ph_now().date()
    now = now_iso()
    db.execute(
        "INSERT INTO notifications(user_id, message, kind, link, created_at, dedupe_key) "
        "SELECT t.user_id, 'Overdue: “' || b.title || '” was due on ' || t.due_date || "
        "'. Please return it; a fine of ₱' || ? || ' per day applies.', "
        "'error', '/my/queue', ?, 'overdue-' || t.id "
        "FROM transactions t JOIN books b ON b.id=t.book_id "
        "WHERE t.status IN ('borrowed','overdue') AND t.due_date < ? "
        "ON CONFLICT (user_id, dedupe_key) DO NOTHING",
        (str(FINE_PER_DAY), now, today.isoformat()))
    db.execute(
        "INSERT INTO notifications(user_id, message, kind, link, created_at, dedupe_key) "
        "SELECT t.user_id, 'Due soon: “' || b.title || '” is due on ' || t.due_date || '.', "
        "'warn', '/my/queue', ?, 'due-' || t.id || '-' || t.due_date "
        "FROM transactions t JOIN books b ON b.id=t.book_id "
        "WHERE t.status='borrowed' AND t.due_date >= ? AND t.due_date <= ? "
        "ON CONFLICT (user_id, dedupe_key) DO NOTHING",
        (now, today.isoformat(),
         (today + timedelta(days=DUE_SOON_DAYS)).isoformat()))


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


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
    return {"csrf_token": csrf_token, "loan_days": LOAN_DAYS,
            "hold_hours": RESERVATION_HOLD_HOURS, "fine_for": fine_for,
            "loan_fine": loan_fine, "unread_count": unread,
            "fine_per_day": FINE_PER_DAY, "max_renewals": MAX_RENEWALS,
            "max_loans": MAX_ACTIVE_LOANS, "max_fine": MAX_UNPAID_FINE}


@app.before_request
def security_checks():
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


def active_loan_exists(db, user_id, book_id):
    return db.execute(
        "SELECT 1 FROM transactions WHERE user_id=? AND book_id=? "
        "AND status IN ('borrowed','overdue') LIMIT 1", (user_id, book_id)
    ).fetchone() is not None


def next_pending_reservation(db, book_id):
    """Oldest pending reservation whose owner has no active loan of the book."""
    return db.execute(
        """SELECT r.* FROM reservations r
           WHERE r.book_id=? AND r.status='pending'
             AND NOT EXISTS (
               SELECT 1 FROM transactions t WHERE t.user_id=r.user_id
               AND t.book_id=r.book_id AND t.status IN ('borrowed','overdue'))
           ORDER BY r.created_at,r.id LIMIT 1""", (book_id,)
    ).fetchone()


def allocate_reservations(db, book_id):
    """Allocate available copies to the oldest eligible reservations."""
    allocated = []
    while True:
        stock = db.execute(
            "SELECT available_copies, title FROM books WHERE id=?", (book_id,)
        ).fetchone()
        if not stock or stock["available_copies"] < 1:
            break
        candidate = next_pending_reservation(db, book_id)
        if not candidate:
            break
        changed = db.execute(
            "UPDATE books SET available_copies=available_copies-1 "
            "WHERE id=? AND available_copies>0", (book_id,)
        )
        if changed.rowcount != 1:
            break
        ready = now_iso()
        expiry = (ph_now() + timedelta(hours=RESERVATION_HOLD_HOURS)
                  ).isoformat(timespec="seconds")
        db.execute(
            "UPDATE reservations SET status='ready',ready_at=?,expires_at=? "
            "WHERE id=? AND status='pending'", (ready, expiry, candidate["id"])
        )
        notify(db, candidate["user_id"],
               f"Your reservation is ready: “{stock['title']}”. Collect it at the "
               f"desk within {RESERVATION_HOLD_HOURS} hours.",
               kind="success", dedupe=f"res-ready-{candidate['id']}")
        allocated.append(candidate["id"])
    return allocated


def refresh_reservations(db):
    """Expire holds, return their copies to stock, then allocate in FCFS order."""
    expired = db.execute(
        "SELECT r.id, r.book_id, r.user_id, b.title FROM reservations r "
        "JOIN books b ON b.id=r.book_id WHERE r.status='ready' "
        "AND r.expires_at IS NOT NULL AND r.expires_at<=?", (now_iso(),)
    ).fetchall()
    affected = set()
    for item in expired:
        # Only restore the copy if *this* call expired the hold, so two
        # concurrent refreshes can never return the same copy to stock twice.
        changed = db.execute(
            "UPDATE reservations SET status='expired' "
            "WHERE id=? AND status='ready'", (item["id"],))
        if changed.rowcount == 1:
            db.execute(
                "UPDATE books SET available_copies=MIN(total_copies,available_copies+1) "
                "WHERE id=?", (item["book_id"],)
            )
            notify(db, item["user_id"],
                   f"Your reservation for “{item['title']}” expired because it "
                   "was not collected in time.",
                   kind="error", dedupe=f"res-expired-{item['id']}")
            affected.add(item["book_id"])
    pending_ids = {r["book_id"] for r in db.execute(
        "SELECT DISTINCT book_id FROM reservations WHERE status='pending'"
    )}
    for book_id in pending_ids | affected:
        allocate_reservations(db, book_id)


def run_maintenance(db):
    """Run overdue/expiry/notification housekeeping inside one write transaction."""
    try:
        db.execute("BEGIN IMMEDIATE")
        refresh_overdue(db)
        refresh_reservations(db)
        generate_due_notifications(db)
        cutoff = (ph_now() - timedelta(days=NOTIFICATION_KEEP_DAYS)
                  ).isoformat(timespec="seconds")
        db.execute("DELETE FROM notifications WHERE read_at IS NOT NULL "
                   "AND created_at < ?", (cutoff,))
        db.execute("DELETE FROM login_attempts WHERE attempted_at < ?",
                   (time.time() - 3600,))
        db.commit()
    except Exception:
        db.rollback()
        raise


def complete_return(db, tx, returned_on):
    """Mark a loan returned and freeze its fine.

    Returns the fine in pesos, or None if the loan was already returned.
    Call inside a BEGIN IMMEDIATE transaction.
    """
    late_fine = fine_for(tx["due_date"], returned_on)
    updated = db.execute(
        "UPDATE transactions SET status='returned', return_date=?, fine_amount=? "
        "WHERE id=? AND status IN ('borrowed','overdue')",
        (returned_on, late_fine, tx["id"]))
    if updated.rowcount != 1:
        return None
    db.execute(
        "UPDATE books SET available_copies=MIN(available_copies+1,total_copies) "
        "WHERE id=?", (tx["book_id"],))
    allocate_reservations(db, tx["book_id"])
    if late_fine:
        notify(db, tx["user_id"],
               f"“{tx['title']}” was returned late. Fine due at the desk: ₱{late_fine}.",
               kind="warn", dedupe=f"fine-{tx['id']}")
    return late_fine


def annotate_queue(db, waiting):
    """Compute queue positions, ETAs and wait reasons in one pass.

    `waiting` must be ordered by (created_at, id). Ready reservations are not
    counted as "ahead": a ready hold has already taken its copy out of stock.
    """
    pending = {r["book_id"]: r["c"] for r in db.execute(
        "SELECT book_id, COUNT(*) AS c FROM reservations "
        "WHERE status='pending' GROUP BY book_id")}
    stock = {r["id"]: r["available_copies"] for r in db.execute(
        "SELECT id, available_copies FROM books")}
    per_book = {}
    return_pos = 0
    result = []
    for row in waiting:
        item = dict(row)
        if row["action"] == "borrow":
            position = per_book.get(row["book_id"], 0) + 1
            per_book[row["book_id"]] = position
            ahead = pending.get(row["book_id"], 0)
        else:
            return_pos += 1
            position = return_pos
            ahead = 0
        item["position"] = position
        item["reservations_ahead"] = ahead
        item["eta"] = f"~{(position - 1 + ahead) * AVG_SERVICE_MINUTES} min"
        item["waiting_for"] = humanize_since(row["created_at"])
        item["blocked_by_reservation"] = row["action"] == "borrow" and ahead > 0
        if item["blocked_by_reservation"]:
            item["waiting_reason"] = f"{ahead} reservation(s) have priority"
        elif row["action"] == "return":
            item["waiting_reason"] = "Waiting for return processing"
        elif stock.get(row["book_id"], 0) < 1:
            item["waiting_reason"] = "Waiting for an available copy"
        elif position > 1:
            item["waiting_reason"] = "Waiting for earlier requests"
        else:
            item["waiting_reason"] = "Ready for librarian"
        result.append(item)
    return result


def purge_demo_accounts(conn):
    """Remove leftover demo users created by older versions of this app.

    A legacy account is only touched if its password is STILL the published
    demo password, so a real account that happens to share a name (and has a
    different password) is never affected. If the account has loan history it
    cannot be deleted, so it is demoted to a student and locked with a random
    password instead.
    """
    for username, password in _LEGACY_DEMO_ACCOUNTS:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE username=?",
            (username,)).fetchone()
        if row is None or not check_password_hash(row["password_hash"], password):
            continue
        try:
            conn.execute("DELETE FROM users WHERE id=?", (row["id"],))
        except psycopg2.IntegrityError:
            conn.execute(
                "UPDATE users SET password_hash=?, role='student' WHERE id=?",
                (generate_password_hash(secrets.token_urlsafe(32)), row["id"]))


def bootstrap_admin(conn):
    """Create the first administrator when the database has no admin at all.

    Credentials come from ADMIN_USERNAME / ADMIN_PASSWORD when set, otherwise
    from DEFAULT_ADMIN_USERNAME / DEFAULT_ADMIN_PASSWORD. Once any admin exists
    this does nothing, so an account an admin deletes is never re-created and
    a password changed later is never overwritten.

    When the built-in default password is used, the admin must change it at
    first login.
    """
    if conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
        return
    username = (os.environ.get("ADMIN_USERNAME") or DEFAULT_ADMIN_USERNAME).strip()
    configured_password = os.environ.get("ADMIN_PASSWORD")
    if ON_VERCEL and not configured_password:
        raise RuntimeError(
            "ADMIN_PASSWORD is missing. Set a strong initial administrator "
            "password in Vercel Environment Variables."
        )
    password = configured_password or DEFAULT_ADMIN_PASSWORD
    if ON_VERCEL:
        problem = password_problem(password)
        if problem:
            raise RuntimeError("ADMIN_PASSWORD is too weak: " + problem)
    elif len(password) < 8:
        warnings.warn("ADMIN_PASSWORD must be at least 8 characters; "
                      "admin account not created.")
        return
    existing = conn.execute(
        "SELECT username, role FROM users WHERE lower(username)=lower(?)",
        (username,)).fetchone()
    if existing:
        if existing["role"] != "admin":
            warnings.warn(f"The username '{existing['username']}' already exists "
                          "as a non-admin account; promote it from the Users "
                          "page or choose a different ADMIN_USERNAME.")
        return
    conn.execute(
        "INSERT INTO users(username, password_hash, full_name, student_id, email, "
        "role, must_change_password) VALUES (?,?,?,?,?,'admin',?)",
        (username, generate_password_hash(password),
         (os.environ.get("ADMIN_FULL_NAME") or "Library Administrator").strip(),
         None, None, 0 if os.environ.get("ADMIN_PASSWORD") else 1))


# --------------------------------------------------------------------------
# Access-control decorators
# --------------------------------------------------------------------------
def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def decorator(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in to continue.", "error")
                return redirect(url_for("login"))
            if session.get("role") not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


# --------------------------------------------------------------------------
# Login throttling helpers (database-backed)
# --------------------------------------------------------------------------
def _client_ip():
    # Vercel overwrites X-Forwarded-For, so its first entry is the real client.
    if ON_VERCEL:
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()[:64]
    return (request.remote_addr or "?")[:64]


def _login_attempt_count(db, ip, username):
    """Number of failed logins from this client for this username in the window."""
    # Keyed on client + username so one attacker cannot lock a real user out
    # of their own account from a different address.
    cutoff = time.time() - LOGIN_WINDOW_SECONDS
    row = db.execute(
        "SELECT COUNT(*) AS c FROM login_attempts "
        "WHERE ip=? AND username=? AND attempted_at>?",
        (ip, username.lower()[:64], cutoff)).fetchone()
    return row["c"]


def _login_rate_limited(db, ip, username):
    return _login_attempt_count(db, ip, username) >= LOGIN_MAX_ATTEMPTS


def _lockout_message():
    minutes = max(1, LOGIN_WINDOW_SECONDS // 60)
    return (f"Too many failed login attempts. Sign-in is locked for "
            f"{minutes} minute(s). Please try again later.")


def _record_login_attempt(db, ip, username):
    db.execute("INSERT INTO login_attempts(ip, username, attempted_at) VALUES (?,?,?)",
               (ip, username.lower()[:64], time.time()))


def _clear_login_attempts(db, ip, username):
    db.execute("DELETE FROM login_attempts WHERE ip=? AND username=?",
               (ip, username.lower()[:64]))


# --------------------------------------------------------------------------
# Authentication routes
# --------------------------------------------------------------------------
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
        elif username.lower().startswith(RESERVED_USERNAME_PREFIXES):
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
        ip = _client_ip()
        # Locked out after LOGIN_MAX_ATTEMPTS failed logins.
        if _login_rate_limited(db, ip, username):
            flash(_lockout_message(), "error")
            return render_template("login.html")
        user = db.execute("SELECT * FROM users WHERE username=?",
                          (username,)).fetchone()
        # Always do one hash check so response time does not reveal
        # whether the username exists.
        hash_to_check = user["password_hash"] if user else _DUMMY_HASH
        valid = check_password_hash(hash_to_check, password)
        if user and valid:
            _clear_login_attempts(db, ip, username)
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
        _record_login_attempt(db, ip, username)
        used = _login_attempt_count(db, ip, username)
        remaining = LOGIN_MAX_ATTEMPTS - used
        if remaining <= 0:
            # Third failed attempt: lock right away.
            flash(_lockout_message(), "error")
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


# --------------------------------------------------------------------------
# Notifications
# --------------------------------------------------------------------------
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


# --------------------------------------------------------------------------
# Book catalogue
# --------------------------------------------------------------------------
@app.route("/books")
@login_required
def books():
    query = request.args.get("q", "").strip()[:100]
    db = get_db()
    where = ""
    params = []
    if query:
        where = (" WHERE b.title LIKE ? ESCAPE '\\' OR b.author LIKE ? ESCAPE '\\' "
                 "OR b.isbn LIKE ? ESCAPE '\\' OR b.category LIKE ? ESCAPE '\\'")
        like = like_pattern(query)
        params = [like, like, like, like]
    total = db.execute("SELECT COUNT(*) AS c FROM books b" + where,
                       params).fetchone()["c"]
    pg = page_info(total)
    sql = """
        SELECT b.*,
               (SELECT COUNT(*) FROM reservations r
                WHERE r.book_id = b.id AND r.status IN ('pending','ready')
               ) AS pending_reservations
        FROM books b
    """ + where + " ORDER BY b.title LIMIT ? OFFSET ?"
    rows = db.execute(sql, params + [pg["per_page"], pg["offset"]]).fetchall()
    return render_template("books.html", books=rows, q=query, pg=pg)


@app.route("/books/<int:book_id>")
@login_required
def book_detail(book_id):
    db = get_db()
    book = db.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
    if book is None:
        abort(404)
    pending = db.execute(
        "SELECT COUNT(*) AS c FROM reservations WHERE book_id=? AND status IN ('pending','ready')",
        (book_id,)).fetchone()["c"]
    waiting = db.execute(
        """SELECT q.*, u.full_name FROM queue_entries q
           JOIN users u ON u.id = q.user_id
           WHERE q.book_id=? AND q.action='borrow' AND q.status='waiting'
           ORDER BY q.created_at, q.id""", (book_id,)).fetchall()
    # Hide other students' names from non-staff viewers (but let a student
    # recognise their own place in the line).
    is_staff = session.get("role") in ("librarian", "admin")
    me = session.get("user_id")
    queue = []
    for i, row in enumerate(waiting, 1):
        item = dict(row)
        if not is_staff:
            item["full_name"] = "You" if row["user_id"] == me else f"Student #{i}"
        queue.append(item)
    return render_template("book_detail.html", book=book,
                           pending_reservations=pending, queue=queue,
                           queue_len=len(queue))


@app.post("/books/<int:book_id>/reserve")
@role_required("student")
def reserve(book_id):
    db = get_db()
    book = db.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
    if book is None:
        abort(404)
    uid = session["user_id"]
    try:
        db.execute("BEGIN IMMEDIATE")
        refresh_reservations(db)
        duplicate = db.execute(
            "SELECT 1 FROM reservations WHERE book_id=? AND user_id=? "
            "AND status IN ('pending','ready')", (book_id, uid)
        ).fetchone()
        queued = db.execute(
            "SELECT 1 FROM queue_entries WHERE book_id=? AND user_id=? "
            "AND action='borrow' AND status='waiting'", (book_id, uid)
        ).fetchone()
        block = borrow_block_reason(db, uid)
        if block:
            db.rollback()
            flash(block, "info")
        elif active_loan_exists(db, uid, book_id):
            db.rollback()
            flash("You already have this book on loan.", "info")
        elif duplicate:
            db.rollback()
            flash("You already have an active reservation for this book.", "info")
        elif queued:
            db.rollback()
            flash("You are already in the borrow queue for this book.", "info")
        else:
            cur = db.execute(
                "INSERT INTO reservations(book_id,user_id,status,created_at) "
                "VALUES (?,?,'pending',?)", (book_id, uid, now_iso())
            )
            allocate_reservations(db, book_id)
            status = db.execute(
                "SELECT status FROM reservations WHERE id=?", (cur.lastrowid,)
            ).fetchone()["status"]
            # Tell every librarian / admin about the new reservation.
            notify_staff(
                db,
                f"{session.get('full_name')} reserved “{book['title']}”"
                + (" (a copy is ready for pickup)." if status == "ready"
                   else " (waiting for a copy)."),
                kind="info", link="/librarian",
                dedupe=f"staff-res-{cur.lastrowid}")
            db.commit()
            if status == "ready":
                flash(f"{book['title']} is ready for pickup. Collect within "
                      f"{RESERVATION_HOLD_HOURS} hours.", "success")
            else:
                flash(f"Reservation placed for {book['title']}; it will be "
                      f"allocated when stock is available.", "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("book_detail", book_id=book_id))


@app.post("/reservations/<int:res_id>/cancel")
@role_required("student")
def reservation_cancel(res_id):
    """Let a student cancel their own pending or ready reservation."""
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        refresh_reservations(db)
        res = db.execute(
            """SELECT r.*, b.title FROM reservations r JOIN books b ON b.id=r.book_id
               WHERE r.id=? AND r.user_id=? AND r.status IN ('pending','ready')""",
            (res_id, session["user_id"])).fetchone()
        if res is None:
            db.rollback()
            flash("That reservation is no longer active.", "error")
        else:
            if res["status"] == "ready":
                # A ready hold had taken a copy off the shelf: give it back.
                db.execute(
                    "UPDATE books SET available_copies=MIN(total_copies,available_copies+1) "
                    "WHERE id=?", (res["book_id"],))
            db.execute("UPDATE reservations SET status='cancelled' "
                       "WHERE id=? AND status IN ('pending','ready')", (res_id,))
            allocate_reservations(db, res["book_id"])
            notify_staff(
                db,
                f"{session.get('full_name')} cancelled their reservation for "
                f"“{res['title']}”.",
                kind="warn", link="/librarian",
                dedupe=f"staff-rescancel-{res_id}")
            db.commit()
            flash(f"Reservation for “{res['title']}” cancelled.", "info")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("my_queue"))


@app.post("/queue/join")
@role_required("student")
def queue_join():
    db = get_db()
    action = request.form.get("action")
    if action not in ("borrow", "return"):
        flash("Invalid queue action.", "error")
        return redirect(url_for("books"))
    user_id = session["user_id"]
    try:
        db.execute("BEGIN IMMEDIATE")
        if action == "borrow":
            book_id = request.form.get("book_id", type=int)
            book = db.execute("SELECT * FROM books WHERE id=?",
                              (book_id,)).fetchone()
            if book is None:
                db.rollback()
                flash("Book not found.", "error")
                return redirect(url_for("books"))
            block = borrow_block_reason(db, user_id)
            if block:
                db.rollback()
                flash(block, "info")
                return redirect(url_for("book_detail", book_id=book_id))
            duplicate = db.execute(
                "SELECT 1 FROM queue_entries WHERE user_id=? AND action='borrow' "
                "AND book_id=? AND status='waiting'",
                (user_id, book_id)).fetchone()
            active_loan = active_loan_exists(db, user_id, book_id)
            active_hold = db.execute(
                "SELECT 1 FROM reservations WHERE user_id=? AND book_id=? "
                "AND status IN ('pending','ready')",
                (user_id, book_id)).fetchone()
            if duplicate or active_loan or active_hold:
                db.rollback()
                flash("You are already queued, have this book on loan, "
                      "or have an active reservation.", "info")
                return redirect(url_for("book_detail", book_id=book_id))
            cur = db.execute(
                "INSERT INTO queue_entries(user_id,book_id,action,status,created_at) "
                "VALUES (?,?,?,'waiting',?)",
                (user_id, book_id, "borrow", now_iso()))
            notify_staff(
                db,
                f"{session.get('full_name')} joined the borrow queue for "
                f"“{book['title']}”.",
                kind="info", link="/librarian",
                dedupe=f"staff-queue-{cur.lastrowid}")
            db.commit()
            flash(f"You joined the borrow queue for “{book['title']}”. "
                  "Reservations are served first.", "success")
            return redirect(url_for("my_queue"))

        transaction_id = request.form.get("transaction_id", type=int)
        tx = db.execute(
            "SELECT t.*, b.title FROM transactions t JOIN books b ON b.id=t.book_id "
            "WHERE t.id=? AND t.user_id=? AND t.status IN ('borrowed','overdue')",
            (transaction_id, user_id)).fetchone()
        if tx is None:
            db.rollback()
            flash("That borrowed book could not be found.", "error")
            return redirect(url_for("my_queue"))
        duplicate = db.execute(
            "SELECT 1 FROM queue_entries WHERE user_id=? AND action='return' "
            "AND transaction_id=? AND status='waiting'",
            (user_id, transaction_id)).fetchone()
        if duplicate:
            db.rollback()
            flash("You are already in the return queue for this book.", "info")
            return redirect(url_for("my_queue"))
        cur = db.execute(
            "INSERT INTO queue_entries(user_id,book_id,transaction_id,action,status,created_at) "
            "VALUES (?,?,?,'return','waiting',?)",
            (user_id, tx["book_id"], transaction_id, now_iso()))
        notify_staff(
            db,
            f"{session.get('full_name')} joined the return queue for "
            f"“{tx['title']}”.",
            kind="info", link="/librarian",
            dedupe=f"staff-queue-{cur.lastrowid}")
        db.commit()
        flash("You joined the return queue.", "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("my_queue"))


@app.post("/queue/<int:entry_id>/cancel")
@login_required
def queue_cancel(entry_id):
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        entry = db.execute(
            "SELECT q.*, b.title FROM queue_entries q "
            "LEFT JOIN books b ON b.id=q.book_id "
            "WHERE q.id=? AND q.status='waiting'", (entry_id,)).fetchone()
        if entry is None:
            db.rollback()
            flash("That queue entry is no longer waiting.", "error")
        elif (entry["user_id"] != session["user_id"]
              and session.get("role") not in ("librarian", "admin")):
            db.rollback()
            flash("You are not allowed to cancel that entry.", "error")
        else:
            db.execute("UPDATE queue_entries SET status='cancelled' "
                       "WHERE id=? AND status='waiting'", (entry_id,))
            if entry["user_id"] != session["user_id"]:
                # Staff removed a student's entry: tell the student.
                audit(db, "queue.remove", f"queue#{entry_id}",
                      f"{entry['action']} entry of user #{entry['user_id']}")
                notify(db, entry["user_id"],
                       f"Your {entry['action']} queue request"
                       + (f" for “{entry['title']}”" if entry["title"] else "")
                       + " was removed by library staff.",
                       kind="warn", dedupe=f"queue-removed-{entry_id}")
            else:
                # The student left the line: tell the staff.
                notify_staff(
                    db,
                    f"{session.get('full_name')} left the {entry['action']} queue"
                    + (f" for “{entry['title']}”." if entry["title"] else "."),
                    kind="warn", link="/librarian",
                    dedupe=f"staff-queue-left-{entry_id}")
            db.commit()
            flash("Queue entry cancelled.", "info")
    except Exception:
        db.rollback()
        raise
    return redirect_back()


@app.post("/loans/<int:tx_id>/renew")
@role_required("student")
def renew_loan(tx_id):
    """Extend a loan by LOAN_DAYS, up to MAX_RENEWALS times.

    Not allowed when the loan is already overdue or when another student has
    a pending reservation for the same book.
    """
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        tx = db.execute(
            "SELECT * FROM transactions WHERE id=? AND user_id=? AND status='borrowed'",
            (tx_id, session["user_id"])).fetchone()
        if tx is None or tx["due_date"] < today_iso():
            db.rollback()
            flash("Only loans that are not overdue can be renewed.", "error")
        elif tx["renewals"] >= MAX_RENEWALS:
            db.rollback()
            flash(f"This loan was already renewed {MAX_RENEWALS} time(s).", "error")
        elif next_pending_reservation(db, tx["book_id"]):
            db.rollback()
            flash("Another student has reserved this book, so it can't be renewed.",
                  "error")
        else:
            new_due = (datetime.fromisoformat(tx["due_date"]).date()
                       + timedelta(days=LOAN_DAYS)).isoformat()
            db.execute("UPDATE transactions SET due_date=?, renewals=renewals+1 "
                       "WHERE id=?", (new_due, tx_id))
            db.commit()
            flash(f"Loan renewed. New due date: {new_due}.", "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("my_queue"))


@app.route("/my/queue")
@login_required
def my_queue():
    db = get_db()
    run_maintenance(db)
    waiting = db.execute(
        """SELECT q.*, b.title FROM queue_entries q LEFT JOIN books b ON b.id=q.book_id
           WHERE q.status='waiting' ORDER BY q.created_at,q.id""").fetchall()
    my_entries = [item for item in annotate_queue(db, waiting)
                  if item["user_id"] == session["user_id"]]
    reservations = db.execute(
        """SELECT r.*,b.title,b.author FROM reservations r JOIN books b ON b.id=r.book_id
           WHERE r.user_id=? ORDER BY r.created_at DESC,r.id DESC""",
        (session["user_id"],)).fetchall()
    transactions = db.execute(
        """SELECT t.*,b.title FROM transactions t JOIN books b ON b.id=t.book_id
           WHERE t.user_id=? ORDER BY t.borrow_date DESC,t.id DESC""",
        (session["user_id"],)).fetchall()
    return render_template("my_queue.html", my_entries=my_entries,
                           reservations=reservations,
                           transactions=transactions, queue_len=len(waiting),
                           today=today_iso(),
                           unpaid=unpaid_fines(db, session["user_id"]),
                           active_loans=active_loan_count(db, session["user_id"]))


@app.route("/librarian")
@role_required("librarian", "admin")
def librarian_dashboard():
    db = get_db()
    run_maintenance(db)
    queue_filter = request.args.get("filter", "all")
    if queue_filter not in ("all", "borrow", "return"):
        queue_filter = "all"
    waiting = db.execute(
        """SELECT q.*,u.full_name,u.student_id,b.title FROM queue_entries q
           JOIN users u ON u.id=q.user_id LEFT JOIN books b ON b.id=q.book_id
           WHERE q.status='waiting' ORDER BY q.created_at,q.id""").fetchall()
    # Positions are computed on the full queue, then filtered for display.
    queue = [item for item in annotate_queue(db, waiting)
             if queue_filter == "all" or item["action"] == queue_filter]
    reservations = db.execute(
        """SELECT r.*,b.title,u.full_name,u.student_id FROM reservations r
           JOIN books b ON b.id=r.book_id JOIN users u ON u.id=r.user_id
           WHERE r.status IN ('pending','ready')
           ORDER BY CASE r.status WHEN 'ready' THEN 0 ELSE 1 END,
                    r.created_at,r.id""").fetchall()
    recent = db.execute(
        """SELECT t.*,b.title,u.full_name FROM transactions t
           JOIN books b ON b.id=t.book_id JOIN users u ON u.id=t.user_id
           ORDER BY t.borrow_date DESC,t.id DESC LIMIT 15""").fetchall()
    fines = [{**dict(r), "fine": loan_fine(r)}
             for r in db.execute(
        """SELECT t.*,b.title,u.full_name,u.student_id FROM transactions t
           JOIN books b ON b.id=t.book_id JOIN users u ON u.id=t.user_id
           WHERE t.fine_paid=0 AND t.fine_waived=0 AND
             ((t.return_date IS NOT NULL AND t.fine_amount>0)
              OR (t.return_date IS NULL AND t.due_date < ?))
           ORDER BY t.due_date""", (today_iso(),)).fetchall()]
    stats = {
        "titles": db.execute("SELECT COUNT(*) AS c FROM books").fetchone()["c"],
        "available": db.execute(
            "SELECT COALESCE(SUM(available_copies),0) AS c FROM books").fetchone()["c"],
        "borrowed": db.execute(
            "SELECT COUNT(*) AS c FROM transactions WHERE status IN ('borrowed','overdue')"
        ).fetchone()["c"],
        "overdue": db.execute(
            "SELECT COUNT(*) AS c FROM transactions WHERE status='overdue'").fetchone()["c"],
        "waiting": len(waiting),
        "reservations": len(reservations),
    }
    return render_template("librarian.html", queue=queue, reservations=reservations,
                           stats=stats, recent=recent, fines=fines,
                           today=today_iso(), queue_filter=queue_filter,
                           refresh_seconds=DASHBOARD_REFRESH_SECONDS)


@app.post("/librarian/queue/<int:entry_id>/serve")
@role_required("librarian", "admin")
def serve_queue(entry_id):
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        refresh_reservations(db)
        entry = db.execute("SELECT * FROM queue_entries WHERE id=? AND status='waiting'",
                           (entry_id,)).fetchone()
        if entry is None:
            db.rollback()
            flash("That queue entry is no longer waiting.", "error")
            return redirect(url_for("librarian_dashboard"))
        if entry["action"] == "borrow":
            first = db.execute(
                """SELECT id FROM queue_entries WHERE status='waiting'
                   AND action='borrow' AND book_id=?
                   ORDER BY created_at,id LIMIT 1""", (entry["book_id"],)).fetchone()
        else:
            first = db.execute(
                "SELECT id FROM queue_entries WHERE status='waiting' "
                "AND action='return' ORDER BY created_at,id LIMIT 1").fetchone()
        if first is None or first["id"] != entry_id:
            db.rollback()
            flash("Serve the oldest request in this queue first.", "error")
            return redirect(url_for("librarian_dashboard"))
        now = ph_now()
        if entry["action"] == "borrow":
            book = db.execute("SELECT * FROM books WHERE id=?",
                              (entry["book_id"],)).fetchone()
            if book is None:
                db.rollback()
                flash("The requested book no longer exists.", "error")
                return redirect(url_for("librarian_dashboard"))
            if next_pending_reservation(db, book["id"]):
                db.rollback()
                flash("A pending reservation has priority for this book. "
                      "Process the oldest eligible reservation first.", "error")
                return redirect(url_for("librarian_dashboard"))
            if active_loan_exists(db, entry["user_id"], book["id"]):
                db.rollback()
                flash("This student already has an active loan. "
                      "Cancel the duplicate queue entry.", "error")
                return redirect(url_for("librarian_dashboard"))
            reason = borrow_block_reason(db, entry["user_id"])
            if reason:
                db.rollback()
                flash(reason + " Remove the request or settle it first.", "error")
                return redirect(url_for("librarian_dashboard"))
            updated = db.execute(
                "UPDATE books SET available_copies=available_copies-1 "
                "WHERE id=? AND available_copies>0", (book["id"],))
            if updated.rowcount != 1:
                db.rollback()
                flash("No copy is available. The student keeps their place.", "error")
                return redirect(url_for("librarian_dashboard"))
            due_date = (now + timedelta(days=LOAN_DAYS)).date().isoformat()
            db.execute(
                "INSERT INTO transactions(book_id,user_id,borrow_date,due_date,status) "
                "VALUES (?,?,?,?,'borrowed')",
                (book["id"], entry["user_id"], now.date().isoformat(), due_date))
            message = f"Borrow served — “{book['title']}” issued (due {due_date})."
            # Tell the student their borrow request was served.
            notify(db, entry["user_id"],
                   f"Your borrow request was served: “{book['title']}” has been "
                   f"issued to you. Due on {due_date}.",
                   kind="success", dedupe=f"served-borrow-{entry_id}")
        else:
            tx = db.execute(
                """SELECT t.*,b.title FROM transactions t JOIN books b ON b.id=t.book_id
                   WHERE t.id=? AND t.user_id=?""",
                (entry["transaction_id"], entry["user_id"])).fetchone()
            if tx is None or tx["status"] not in ("borrowed", "overdue"):
                db.rollback()
                flash("The linked borrowing record is invalid or already returned.", "error")
                return redirect(url_for("librarian_dashboard"))
            late_fine = complete_return(db, tx, now.date().isoformat())
            if late_fine is None:
                db.rollback()
                flash("This return has already been processed.", "error")
                return redirect(url_for("librarian_dashboard"))
            message = f"Return served — “{tx['title']}” is back."
            if late_fine:
                message += (f" Late fine due: ₱{late_fine} "
                            "(see the Fines list to mark it paid).")
            if next_pending_reservation(db, tx["book_id"]):
                message += (" A pending reservation now has priority for this copy; "
                            "fulfil it before ordinary borrowing.")
            # Tell the student their return was processed.
            notify(db, entry["user_id"],
                   f"Your return was processed: “{tx['title']}” is back at the "
                   "library. Thank you!",
                   kind="success", dedupe=f"served-return-{entry_id}")
        updated = db.execute(
            "UPDATE queue_entries SET status='done',served_at=?,served_by=? "
            "WHERE id=? AND status='waiting'",
            (now.isoformat(timespec="seconds"), session["user_id"], entry_id))
        if updated.rowcount != 1:
            db.rollback()
            flash("Queue entry changed before it could be served.", "error")
            return redirect(url_for("librarian_dashboard"))
        audit(db, f"queue.serve_{entry['action']}", f"queue#{entry_id}",
              f"user #{entry['user_id']}: {message}")
        db.commit()
        flash(message, "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("librarian_dashboard"))


@app.post("/librarian/reservations/<int:res_id>/<string:decision>")
@role_required("librarian", "admin")
def handle_reservation(res_id, decision):
    if decision not in ("cancel", "fulfill"):
        abort(400)
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        refresh_reservations(db)
        res = db.execute(
            """SELECT r.*,b.title FROM reservations r JOIN books b ON b.id=r.book_id
               WHERE r.id=?""", (res_id,)).fetchone()
        if res is None or res["status"] not in ("pending", "ready"):
            db.rollback()
            flash("Reservation not found or already processed.", "error")
            return redirect(url_for("librarian_dashboard"))
        if decision == "cancel":
            if res["status"] == "ready":
                db.execute(
                    "UPDATE books SET available_copies=MIN(total_copies,available_copies+1) "
                    "WHERE id=?", (res["book_id"],))
            db.execute(
                "UPDATE reservations SET status='cancelled' "
                "WHERE id=? AND status IN ('pending','ready')", (res_id,))
            allocate_reservations(db, res["book_id"])
            notify(db, res["user_id"],
                   f"Your reservation for “{res['title']}” was cancelled by library staff.",
                   kind="warn", dedupe=f"res-cancelled-{res_id}")
            audit(db, "reservation.cancel", f"reservation#{res_id}",
                  f"“{res['title']}” for user #{res['user_id']}")
            db.commit()
            flash("Reservation cancelled.", "info")
            return redirect(url_for("librarian_dashboard"))

        if res["status"] == "pending":
            first = next_pending_reservation(db, res["book_id"])
            if first is None or first["id"] != res_id:
                db.rollback()
                flash("Process the oldest eligible reservation first.", "error")
                return redirect(url_for("librarian_dashboard"))
            allocate_reservations(db, res["book_id"])
            res = db.execute(
                """SELECT r.*,b.title FROM reservations r JOIN books b ON b.id=r.book_id
                   WHERE r.id=?""", (res_id,)).fetchone()
        if res["status"] != "ready":
            db.rollback()
            flash("No copy is available yet. The reservation remains pending.", "error")
            return redirect(url_for("librarian_dashboard"))

        if active_loan_exists(db, res["user_id"], res["book_id"]):
            db.rollback()
            flash("This student already has an active loan for this book.",
                  "error")
            return redirect(url_for("librarian_dashboard"))

        reason = borrow_block_reason(db, res["user_id"])
        if reason:
            db.rollback()
            flash(reason, "error")
            return redirect(url_for("librarian_dashboard"))

        now = ph_now()
        due = (now + timedelta(days=LOAN_DAYS)).date().isoformat()
        db.execute(
            "INSERT INTO transactions(book_id,user_id,borrow_date,due_date,status) "
            "VALUES (?,?,?,?,'borrowed')",
            (res["book_id"], res["user_id"], now.date().isoformat(), due))
        db.execute("UPDATE reservations SET status='fulfilled' "
                   "WHERE id=? AND status='ready'", (res_id,))
        # Tell the student their reserved book has been issued.
        notify(db, res["user_id"],
               f"Your reserved book “{res['title']}” has been issued to you. "
               f"Due on {due}.",
               kind="success", dedupe=f"res-issued-{res_id}")
        audit(db, "reservation.fulfill", f"reservation#{res_id}",
              f"“{res['title']}” issued to user #{res['user_id']}, due {due}")
        db.commit()
        flash(f"Reservation fulfilled — {res['title']} issued (due {due}).",
              "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("librarian_dashboard"))


@app.post("/librarian/loans/<int:tx_id>/fine-paid")
@role_required("librarian", "admin")
def mark_fine_paid(tx_id):
    """Mark a returned loan's fine as paid (fines on unreturned books keep growing)."""
    db = get_db()
    row = db.execute(
        "SELECT user_id, fine_amount FROM transactions WHERE id=? AND fine_paid=0 "
        "AND fine_waived=0 AND return_date IS NOT NULL AND fine_amount>0",
        (tx_id,)).fetchone()
    changed = db.execute(
        "UPDATE transactions SET fine_paid=1 "
        "WHERE id=? AND fine_paid=0 AND fine_waived=0 AND return_date IS NOT NULL "
        "AND fine_amount>0", (tx_id,))
    if changed.rowcount:
        audit(db, "fine.paid", f"loan#{tx_id}")
        if row:
            notify(db, row["user_id"],
                   f"Your fine of ₱{row['fine_amount']} was recorded as paid. "
                   "Thank you!",
                   kind="success", dedupe=f"fine-paid-{tx_id}")
        flash("Fine marked as paid.", "success")
    else:
        flash("Nothing to mark (book not yet returned, or already settled).", "error")
    db.commit()
    return redirect(url_for("librarian_dashboard"))


@app.post("/admin/loans/<int:tx_id>/waive-fine")
@role_required("admin")
def waive_fine(tx_id):
    """Admin only: cancel a returned loan's unpaid fine."""
    db = get_db()
    row = db.execute(
        "SELECT user_id, fine_amount FROM transactions WHERE id=? AND fine_paid=0 "
        "AND fine_waived=0 AND return_date IS NOT NULL AND fine_amount>0",
        (tx_id,)).fetchone()
    if row is None:
        flash("Nothing to waive (book not yet returned, or already settled).", "error")
    else:
        db.execute("UPDATE transactions SET fine_waived=1 WHERE id=?", (tx_id,))
        notify(db, row["user_id"],
               f"A fine of ₱{row['fine_amount']} was waived by the library.",
               kind="success", dedupe=f"fine-waived-{tx_id}")
        audit(db, "fine.waive", f"loan#{tx_id}", f"₱{row['fine_amount']} waived")
        flash("Fine waived.", "success")
    db.commit()
    return redirect(url_for("librarian_dashboard"))


# --------------------------------------------------------------------------
# Desk: walk-in issue and return
# --------------------------------------------------------------------------
@app.route("/librarian/desk")
@role_required("librarian", "admin")
def librarian_desk():
    db = get_db()
    run_maintenance(db)
    q = request.args.get("loan_q", "").strip()[:100]
    sql = """SELECT t.*, b.title, u.full_name, u.student_id, u.username
             FROM transactions t JOIN books b ON b.id=t.book_id
             JOIN users u ON u.id=t.user_id
             WHERE t.status IN ('borrowed','overdue')"""
    params = []
    if q:
        sql += (" AND (u.full_name LIKE ? ESCAPE '\\' OR u.username LIKE ? ESCAPE '\\' "
                "OR u.student_id LIKE ? ESCAPE '\\' OR b.title LIKE ? ESCAPE '\\')")
        like = like_pattern(q)
        params = [like, like, like, like]
    sql += " ORDER BY t.due_date, t.id LIMIT 50"
    loans = [{**dict(r), "fine": loan_fine(r)}
             for r in db.execute(sql, params).fetchall()]
    book_list = db.execute(
        "SELECT id, title, author, available_copies FROM books ORDER BY title"
    ).fetchall()
    return render_template("desk.html", loans=loans, book_list=book_list, q=q)


@app.post("/librarian/desk/issue")
@role_required("librarian", "admin")
def desk_issue():
    """Issue a book directly to a student standing at the desk."""
    ident = request.form.get("student", "").strip()[:60]
    book_id = request.form.get("book_id", type=int)
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        refresh_reservations(db)
        student = None
        if ident:
            student = db.execute(
                "SELECT id, username, full_name FROM users WHERE role='student' "
                "AND (lower(username)=lower(?) OR student_id=?)",
                (ident, ident)).fetchone()
        book = (db.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
                if book_id else None)
        problem = None
        first = None
        if student is None:
            problem = "No student account matches that username or student ID."
        elif book is None:
            problem = "Choose a book."
        else:
            ready = db.execute(
                "SELECT 1 FROM reservations WHERE user_id=? AND book_id=? "
                "AND status='ready'", (student["id"], book["id"])).fetchone()
            if ready:
                problem = ("This student has a reservation ready for this book. "
                           "Issue it from the Reservations list on the Service Desk.")
            elif active_loan_exists(db, student["id"], book["id"]):
                problem = "This student already has this book on loan."
            else:
                problem = borrow_block_reason(db, student["id"])
            if not problem:
                first = db.execute(
                    """SELECT id, user_id FROM queue_entries WHERE status='waiting'
                       AND action='borrow' AND book_id=?
                       ORDER BY created_at,id LIMIT 1""", (book["id"],)).fetchone()
                pending = next_pending_reservation(db, book["id"])
                if first and first["user_id"] != student["id"]:
                    problem = ("Other students are waiting in this book's borrow "
                               "queue. Serve them first (or remove their entries).")
                elif pending and pending["user_id"] != student["id"]:
                    problem = ("A pending reservation has priority for this book. "
                               "Process it first.")
        if problem:
            db.rollback()
            flash(problem, "error")
            return redirect(url_for("librarian_desk"))
        updated = db.execute(
            "UPDATE books SET available_copies=available_copies-1 "
            "WHERE id=? AND available_copies>0", (book["id"],))
        if updated.rowcount != 1:
            db.rollback()
            flash("No copy of this book is available right now.", "error")
            return redirect(url_for("librarian_desk"))
        now = ph_now()
        due = (now + timedelta(days=LOAN_DAYS)).date().isoformat()
        db.execute(
            "INSERT INTO transactions(book_id,user_id,borrow_date,due_date,status) "
            "VALUES (?,?,?,?,'borrowed')",
            (book["id"], student["id"], now.date().isoformat(), due))
        # The student's own waiting entry / pending reservation is now satisfied.
        db.execute(
            "UPDATE queue_entries SET status='done',served_at=?,served_by=? "
            "WHERE user_id=? AND book_id=? AND action='borrow' AND status='waiting'",
            (now_iso(), session["user_id"], student["id"], book["id"]))
        db.execute(
            "UPDATE reservations SET status='fulfilled' "
            "WHERE user_id=? AND book_id=? AND status='pending'",
            (student["id"], book["id"]))
        notify(db, student["id"],
               f"“{book['title']}” was issued to you. Due on {due}.",
               kind="success")
        audit(db, "loan.issue", f"user:{student['username']}",
              f"“{book['title']}” issued at the desk, due {due}")
        db.commit()
        flash(f"Issued “{book['title']}” to {student['full_name']} (due {due}).",
              "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("librarian_desk"))


@app.post("/librarian/loans/<int:tx_id>/return")
@role_required("librarian", "admin")
def desk_return(tx_id):
    """Check a book back in without the student having to join the queue."""
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        refresh_reservations(db)
        tx = db.execute(
            """SELECT t.*, b.title, u.full_name, u.username FROM transactions t
               JOIN books b ON b.id=t.book_id JOIN users u ON u.id=t.user_id
               WHERE t.id=? AND t.status IN ('borrowed','overdue')""",
            (tx_id,)).fetchone()
        if tx is None:
            db.rollback()
            flash("That loan is not active (already returned?).", "error")
            return redirect(url_for("librarian_desk"))
        late_fine = complete_return(db, tx, today_iso())
        if late_fine is None:
            db.rollback()
            flash("This return has already been processed.", "error")
            return redirect(url_for("librarian_desk"))
        # Close any return-queue request for the same loan.
        db.execute(
            "UPDATE queue_entries SET status='done',served_at=?,served_by=? "
            "WHERE transaction_id=? AND action='return' AND status='waiting'",
            (now_iso(), session["user_id"], tx_id))
        message = f"Returned “{tx['title']}” from {tx['full_name']}."
        if late_fine:
            message += f" Late fine due: ₱{late_fine} (see the Fines list)."
        # Tell the student the return was recorded.
        notify(db, tx["user_id"],
               f"Your return was recorded: “{tx['title']}” is back at the library. "
               "Thank you!",
               kind="success", dedupe=f"returned-{tx_id}")
        audit(db, "loan.return", f"user:{tx['username']}",
              f"“{tx['title']}” returned at the desk, fine ₱{late_fine}")
        db.commit()
        flash(message, "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("librarian_desk"))


# --------------------------------------------------------------------------
# Reports and CSV export
# --------------------------------------------------------------------------
def _csv_cell(value):
    """Stringify a value and defuse spreadsheet formula injection."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def csv_response(name, header, rows):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    for row in rows:
        writer.writerow([_csv_cell(c) for c in row])
    return Response(
        "\ufeff" + buf.getvalue(), mimetype="text/csv",
        headers={"Content-Disposition":
                 f"attachment; filename={name}-{today_iso()}.csv"})


@app.route("/reports")
@role_required("librarian", "admin")
def reports():
    db = get_db()
    run_maintenance(db)
    monthly = db.execute(
        "SELECT substr(borrow_date,1,7) AS month, COUNT(*) AS loans "
        "FROM transactions GROUP BY substr(borrow_date,1,7) "
        "ORDER BY month DESC LIMIT 12").fetchall()
    top_books = db.execute(
        """SELECT b.title, b.author, COUNT(*) AS loans FROM transactions t
           JOIN books b ON b.id=t.book_id GROUP BY b.id, b.title, b.author
           ORDER BY loans DESC, b.title LIMIT 10""").fetchall()
    overdue = [{**dict(r), "fine": fine_for(r["due_date"])} for r in db.execute(
        """SELECT t.id, t.due_date, b.title, u.full_name, u.student_id
           FROM transactions t JOIN books b ON b.id=t.book_id
           JOIN users u ON u.id=t.user_id
           WHERE t.return_date IS NULL AND t.due_date < ?
           ORDER BY t.due_date""", (today_iso(),)).fetchall()]
    collected = db.execute(
        "SELECT COALESCE(SUM(fine_amount),0) AS c FROM transactions "
        "WHERE fine_paid=1 AND fine_waived=0 AND return_date IS NOT NULL"
    ).fetchone()["c"]
    waived = db.execute(
        "SELECT COALESCE(SUM(fine_amount),0) AS c FROM transactions "
        "WHERE fine_waived=1").fetchone()["c"]
    outstanding = sum(loan_fine(r) for r in db.execute(
        "SELECT due_date, return_date, fine_amount, fine_waived FROM transactions "
        "WHERE " + _UNPAID_CONDITION, (today_iso(),)).fetchall())
    return render_template("reports.html", monthly=monthly, top_books=top_books,
                           overdue=overdue, collected=collected, waived=waived,
                           outstanding=outstanding)


@app.route("/reports/export/<kind>")
@role_required("librarian", "admin")
def reports_export(kind):
    db = get_db()
    if kind == "loans":
        rows = db.execute(
            """SELECT t.*, b.title, u.username, u.full_name, u.student_id
               FROM transactions t JOIN books b ON b.id=t.book_id
               JOIN users u ON u.id=t.user_id ORDER BY t.id""").fetchall()
        return csv_response("loans", [
            "Loan ID", "Username", "Full name", "Student ID", "Book", "Borrowed",
            "Due", "Returned", "Status", "Renewals", "Fine (PHP)", "Fine paid",
            "Fine waived"],
            [(r["id"], r["username"], r["full_name"], r["student_id"], r["title"],
              r["borrow_date"], r["due_date"], r["return_date"], r["status"],
              r["renewals"], loan_fine(r), "yes" if r["fine_paid"] else "no",
              "yes" if r["fine_waived"] else "no") for r in rows])
    if kind == "overdue":
        rows = db.execute(
            """SELECT t.id, t.due_date, b.title, u.username, u.full_name, u.student_id
               FROM transactions t JOIN books b ON b.id=t.book_id
               JOIN users u ON u.id=t.user_id
               WHERE t.return_date IS NULL AND t.due_date < ?
               ORDER BY t.due_date""", (today_iso(),)).fetchall()
        return csv_response("overdue", [
            "Loan ID", "Username", "Full name", "Student ID", "Book", "Due",
            "Days late", "Fine so far (PHP)"],
            [(r["id"], r["username"], r["full_name"], r["student_id"], r["title"],
              r["due_date"], fine_for(r["due_date"]) // FINE_PER_DAY,
              fine_for(r["due_date"])) for r in rows])
    if kind == "fines":
        rows = db.execute(
            """SELECT t.*, b.title, u.username, u.full_name
               FROM transactions t JOIN books b ON b.id=t.book_id
               JOIN users u ON u.id=t.user_id
               WHERE t.fine_amount>0 OR (t.return_date IS NULL AND t.due_date < ?)
               ORDER BY t.due_date""", (today_iso(),)).fetchall()
        return csv_response("fines", [
            "Loan ID", "Username", "Full name", "Book", "Due", "Returned",
            "Fine (PHP)", "State"],
            [(r["id"], r["username"], r["full_name"], r["title"], r["due_date"],
              r["return_date"], loan_fine(r) if not r["fine_waived"] else r["fine_amount"],
              "waived" if r["fine_waived"] else
              ("paid" if r["fine_paid"] else "unpaid")) for r in rows])
    if kind == "books":
        rows = db.execute("SELECT * FROM books ORDER BY title").fetchall()
        return csv_response("books", [
            "ID", "Title", "Author", "ISBN", "Category", "Total copies",
            "Available"],
            [(r["id"], r["title"], r["author"], r["isbn"], r["category"],
              r["total_copies"], r["available_copies"]) for r in rows])
    abort(404)


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
def read_book_form():
    """One shared parser/validator for add + edit.

    Returns (values, error). Also enforces length limits.
    """
    values = {
        "title": request.form.get("title", "").strip(),
        "author": request.form.get("author", "").strip(),
        "isbn": request.form.get("isbn", "").strip() or None,
        "category": request.form.get("category", "").strip() or None,
        "total_copies": parse_int(request.form.get("total_copies", "1"),
                                  default=None, min_val=1, max_val=10000),
    }
    if not values["title"] or not values["author"]:
        return values, "Title and author are required."
    if len(values["title"]) > 200 or len(values["author"]) > 200:
        return values, "Title and author must be 200 characters or fewer."
    if values["isbn"] and len(values["isbn"]) > 32:
        return values, "ISBN is too long."
    if values["category"] and len(values["category"]) > 100:
        return values, "Category is too long."
    if values["total_copies"] is None:
        return values, "Copies must be a whole number from 1 to 10,000."
    return values, None


@app.route("/admin/books", methods=["GET", "POST"])
@role_required("admin")
def admin_books():
    db = get_db()
    form = {}
    if request.method == "POST":
        form, error = read_book_form()
        if error:
            flash(error, "error")
        else:
            db.execute(
                "INSERT INTO books(isbn, title, author, category, total_copies, "
                "available_copies) VALUES (?,?,?,?,?,?)",
                (form["isbn"], form["title"], form["author"], form["category"],
                 form["total_copies"], form["total_copies"]))
            audit(db, "book.add", form["title"], f"{form['total_copies']} copies")
            db.commit()
            flash(f"“{form['title']}” added to the inventory.", "success")
            return redirect(url_for("admin_books"))

    total = db.execute("SELECT COUNT(*) AS c FROM books").fetchone()["c"]
    pg = page_info(total)
    rows = db.execute("SELECT * FROM books ORDER BY title LIMIT ? OFFSET ?",
                      (pg["per_page"], pg["offset"])).fetchall()
    return render_template("admin_books.html", books=rows, form=form, pg=pg)


@app.route("/admin/books/<int:book_id>/edit", methods=["GET", "POST"])
@role_required("admin")
def admin_book_edit(book_id):
    db = get_db()
    book = db.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
    if book is None:
        abort(404)
    form = dict(book)

    if request.method == "POST":
        form, error = read_book_form()
        try:
            # Re-read stock inside a write transaction so a concurrent borrow
            # cannot push available_copies out of sync.
            db.execute("BEGIN IMMEDIATE")
            book = db.execute("SELECT * FROM books WHERE id=?",
                              (book_id,)).fetchone()
            if book is None:
                db.rollback()
                abort(404)
            unavailable = book["total_copies"] - book["available_copies"]
            if error is None and form["total_copies"] < unavailable:
                error = (f"{unavailable} copy(ies) are currently unavailable (on "
                         f"loan or held); total copies cannot be lower than that.")
            if error:
                db.rollback()
                flash(error, "error")
            else:
                db.execute(
                    "UPDATE books SET isbn=?, title=?, author=?, category=?, "
                    "total_copies=?, available_copies=? WHERE id=?",
                    (form["isbn"], form["title"], form["author"], form["category"],
                     form["total_copies"], form["total_copies"] - unavailable,
                     book_id))
                allocate_reservations(db, book_id)
                audit(db, "book.edit", form["title"], f"book#{book_id}")
                db.commit()
                flash("Book updated.", "success")
                return redirect(url_for("admin_books"))
        except Exception:
            db.rollback()
            raise

    unavailable = book["total_copies"] - book["available_copies"]
    # On a validation error the form keeps what the admin typed.
    return render_template("book_form.html", book=book, form=form,
                           unavailable=unavailable)


@app.post("/admin/books/<int:book_id>/delete")
@role_required("admin")
def admin_book_delete(book_id):
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")  # check + delete atomically.
        title_row = db.execute("SELECT title FROM books WHERE id=?",
                               (book_id,)).fetchone()
        history = db.execute(
            "SELECT COUNT(*) AS c FROM transactions WHERE book_id=?", (book_id,)
        ).fetchone()["c"]
        active_holds = db.execute(
            "SELECT COUNT(*) AS c FROM reservations WHERE book_id=? "
            "AND status IN ('pending','ready')", (book_id,)
        ).fetchone()["c"]
        active_queue = db.execute(
            "SELECT COUNT(*) AS c FROM queue_entries WHERE book_id=? "
            "AND status='waiting'", (book_id,)
        ).fetchone()["c"]
        if history or active_holds or active_queue:
            db.rollback()
            flash("This book has transaction history, active holds or queued "
                  "requests and cannot be deleted. Edit it instead.", "error")
        else:
            deleted = db.execute("DELETE FROM books WHERE id=?", (book_id,))
            if deleted.rowcount:
                audit(db, "book.delete", title_row["title"] if title_row else None,
                      f"book#{book_id}")
            db.commit()
            if deleted.rowcount:
                flash("Book removed from the inventory.", "info")
            else:
                flash("That book no longer exists.", "error")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("admin_books"))


@app.route("/admin/users", methods=["GET", "POST"])
@role_required("admin")
def admin_users():
    db = get_db()
    if request.method == "POST":
        user_id = request.form.get("user_id", type=int)
        role = request.form.get("role")
        if (role in ("student", "librarian", "admin")
                and user_id is not None
                and user_id != session["user_id"]):
            target = db.execute("SELECT username, role FROM users WHERE id=?",
                                (user_id,)).fetchone()
            changed = db.execute("UPDATE users SET role=? WHERE id=?",
                                 (role, user_id))
            if changed.rowcount and target:
                audit(db, "user.role_change", f"user:{target['username']}",
                      f"{target['role']} -> {role}")
            db.commit()
            # Don't report success if no such user exists.
            if changed.rowcount:
                flash("User role updated.", "success")
            else:
                flash("User not found.", "error")
        else:
            flash("That role change is not allowed.", "error")
        return redirect(url_for("admin_users"))

    total = db.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
    pg = page_info(total, per_page=25)
    rows = db.execute(
        """SELECT u.*,
                  (SELECT COUNT(*) FROM transactions t
                   WHERE t.user_id = u.id
                     AND t.status IN ('borrowed','overdue')) AS on_loan
           FROM users u ORDER BY u.role, u.full_name LIMIT ? OFFSET ?""",
        (pg["per_page"], pg["offset"])).fetchall()
    return render_template("admin_users.html", users=rows, pg=pg)


@app.post("/admin/users/<int:user_id>/reset-password")
@role_required("admin")
def admin_user_reset_password(user_id):
    """Give a user a temporary password; they must change it at next sign-in."""
    if user_id == session["user_id"]:
        flash("Use the Password page to change your own password.", "error")
        return redirect(url_for("admin_users"))
    db = get_db()
    user = db.execute("SELECT id, username FROM users WHERE id=?",
                      (user_id,)).fetchone()
    if user is None:
        flash("User not found.", "error")
        return redirect(url_for("admin_users"))
    temp = secrets.token_urlsafe(9)
    db.execute("UPDATE users SET password_hash=?, must_change_password=1 WHERE id=?",
               (generate_password_hash(temp), user_id))
    audit(db, "user.reset_password", f"user:{user['username']}")
    db.commit()
    flash(f"Temporary password for “{user['username']}”: {temp} — give it to them "
          "privately. They must change it at next sign-in.", "success")
    return redirect(url_for("admin_users"))


@app.post("/admin/users/<int:user_id>/delete")
@role_required("admin")
def admin_user_delete(user_id):
    """Permanently delete an account (admin only).

    Blocked for your own account, for users who still have books on loan and
    for users with unpaid fines (mark them paid or waive them first). Copies
    held for the user's 'ready' reservations go back on the shelf, and their
    reservations, queue entries and returned-loan history are removed.
    """
    if user_id == session["user_id"]:
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("admin_users"))
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        user = db.execute("SELECT id, username FROM users WHERE id=?",
                          (user_id,)).fetchone()
        if user is None:
            db.rollback()
            flash("User not found.", "error")
            return redirect(url_for("admin_users"))
        on_loan = db.execute(
            "SELECT COUNT(*) AS c FROM transactions WHERE user_id=? "
            "AND status IN ('borrowed','overdue')", (user_id,)).fetchone()["c"]
        if on_loan:
            db.rollback()
            flash(f"“{user['username']}” still has {on_loan} book(s) on loan. "
                  "Process their return before deleting the account.", "error")
            return redirect(url_for("admin_users"))
        owed = unpaid_fines(db, user_id)
        if owed:
            db.rollback()
            flash(f"“{user['username']}” has ₱{owed} in unpaid fines. Mark them "
                  "paid or waive them before deleting the account.", "error")
            return redirect(url_for("admin_users"))

        # A 'ready' reservation holds a copy off the shelf: give it back.
        held_books = set()
        for r in db.execute("SELECT book_id FROM reservations "
                            "WHERE user_id=? AND status='ready'",
                            (user_id,)).fetchall():
            db.execute(
                "UPDATE books SET available_copies=MIN(total_copies,available_copies+1) "
                "WHERE id=?", (r["book_id"],))
            held_books.add(r["book_id"])
        # Keep the audit trail of who served what, minus the deleted person.
        db.execute("UPDATE queue_entries SET served_by=NULL WHERE served_by=?",
                   (user_id,))
        db.execute("DELETE FROM transactions WHERE user_id=?", (user_id,))
        db.execute("DELETE FROM users WHERE id=?", (user_id,))  # cascades holds/queue
        for book_id in held_books:
            allocate_reservations(db, book_id)
        audit(db, "user.delete", f"user:{user['username']}")
        db.commit()
        flash(f"Account “{user['username']}” was deleted.", "info")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("admin_users"))


@app.route("/admin/audit")
@role_required("admin")
def admin_audit():
    db = get_db()
    q = request.args.get("q", "").strip()[:100]
    where = ""
    params = []
    if q:
        where = (" WHERE action LIKE ? ESCAPE '\\' OR actor_name LIKE ? ESCAPE '\\' "
                 "OR target LIKE ? ESCAPE '\\' OR details LIKE ? ESCAPE '\\'")
        like = like_pattern(q)
        params = [like, like, like, like]
    total = db.execute("SELECT COUNT(*) AS c FROM audit_log" + where,
                       params).fetchone()["c"]
    pg = page_info(total, per_page=30)
    rows = db.execute(
        "SELECT * FROM audit_log" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [pg["per_page"], pg["offset"]]).fetchall()
    return render_template("admin_audit.html", rows=rows, q=q, pg=pg)


# --------------------------------------------------------------------------
# Error handlers
# --------------------------------------------------------------------------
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


# --------------------------------------------------------------------------
# Templates (kept inline so the app is a single file)
#
# Design notes: academic, white-first interface. Serif headings (Source Serif 4)
# over a clean sans body (Source Sans 3); both fall back to Georgia / system
# fonts when offline. One calm blue accent; status colours are muted and used
# only for state. Square-ish corners, hairline rules, no emoji, no dark panels.
# --------------------------------------------------------------------------
TEMPLATES = {
    "_pager.html": """
{% macro pager(endpoint, pg, args={}) %}
{% if pg.pages > 1 %}
<div class="pager" role="navigation" aria-label="Pages">
  {% if pg.page > 1 %}<a class="btn small ghost" href="{{ url_for(endpoint, page=pg.page - 1, **args) }}">Previous</a>{% endif %}
  <span class="muted">Page {{ pg.page }} of {{ pg.pages }} · {{ pg.total }} total</span>
  {% if pg.page < pg.pages %}<a class="btn small ghost" href="{{ url_for(endpoint, page=pg.page + 1, **args) }}">Next</a>{% endif %}
</div>
{% endif %}
{% endmacro %}
""",

    "base.html": """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}Library Queue System{% endblock %}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Source+Sans+3:wght@400;500;600;700&family=Source+Serif+4:wght@500;600;700&display=swap" rel="stylesheet">
{% block head %}{% endblock %}
<style>
  :root{
    --bg:#ffffff; --paper:#f7f8fa; --line:#e1e5ec; --line-strong:#cdd3de;
    --ink:#2a3342; --muted:#667085;
    --brand:#2f6fa8; --brand-hover:#265d8f; --brand-soft:#eef4fa; --brand-line:#c9dcee;
    --ok:#2e7d5b; --ok-soft:#eaf5ef;
    --warn:#a8741a; --warn-soft:#fbf3e3;
    --err:#b4413c; --err-soft:#fbeeed;
    --plum:#6b5b95; --plum-soft:#f1eff7;
    --radius:6px;
    --serif:"Source Serif 4",Georgia,"Times New Roman",serif;
    --sans:"Source Sans 3",system-ui,"Segoe UI",Roboto,sans-serif;
  }
  *{box-sizing:border-box}
  html{-webkit-text-size-adjust:100%}
  body{margin:0;font-family:var(--sans);background:var(--bg);color:var(--ink);font-size:15.5px;line-height:1.6}
  a{color:var(--brand);text-decoration:none}
  a:hover{text-decoration:underline}
  :focus-visible{outline:3px solid #b9d3ec;outline-offset:2px}

  /* ---------- masthead ---------- */
  .topbar{background:#fff;border-top:4px solid var(--brand);border-bottom:1px solid var(--line);
          position:sticky;top:0;z-index:20}
  .topbar-inner{max-width:1160px;margin:0 auto;padding:0 24px;display:flex;align-items:center;
                gap:32px;flex-wrap:wrap}
  .brand{display:flex;align-items:center;gap:12px;padding:12px 0;color:var(--ink)}
  .brand:hover{text-decoration:none}
  .brand-mark{width:38px;height:38px;border:1px solid var(--brand-line);background:var(--brand-soft);
              border-radius:4px;display:grid;place-items:center;color:var(--brand)}
  .brand-text{line-height:1.15}
  .brand-text b{display:block;font-family:var(--serif);font-size:18px;font-weight:600}
  .brand-text span{font-size:12.5px;color:var(--muted)}
  nav{display:flex;gap:6px;flex-wrap:wrap;align-items:stretch;flex:1;align-self:stretch}
  nav a{display:flex;align-items:center;padding:0 12px;color:var(--muted);font-weight:600;font-size:14.5px;
        border-bottom:3px solid transparent;margin-bottom:-1px}
  nav a:hover{color:var(--ink);text-decoration:none;border-bottom-color:var(--line-strong)}
  nav a.active{color:var(--brand);border-bottom-color:var(--brand)}
  .badge{display:inline-block;min-width:18px;padding:0 6px;margin-left:6px;border-radius:9px;background:var(--err);
         color:#fff;font-size:12px;font-weight:700;line-height:18px;text-align:center}
  .user-box{display:flex;align-items:center;gap:12px;margin-left:auto;padding:8px 0}
  .user-meta{line-height:1.2;text-align:right}
  .user-meta b{display:block;font-size:14px}
  .user-meta span{font-size:12.5px;color:var(--muted);text-transform:capitalize}
  .user-box form{margin:0}

  /* ---------- layout ---------- */
  main{max-width:1160px;margin:0 auto;padding:32px 24px 64px}
  .page-head{margin-bottom:26px;padding-bottom:16px;border-bottom:1px solid var(--line)}
  .page-head h1{font-family:var(--serif);font-size:30px;line-height:1.2;margin:0 0 6px;font-weight:600}
  .page-head p{margin:0;color:var(--muted);max-width:72ch}
  .crumbs{font-size:13.5px;margin-bottom:12px;color:var(--muted)}
  .card{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:22px;margin-bottom:24px}
  .card-head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;
             flex-wrap:wrap;margin-bottom:16px}
  .card h2{margin:0;font-family:var(--serif);font-size:20px;font-weight:600}
  .card-head p{margin:2px 0 0;color:var(--muted);font-size:14px}
  h3{margin:24px 0 10px;font-family:var(--serif);font-size:17px;font-weight:600}
  .table-wrap{overflow-x:auto}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
  .row form{margin:0}
  .muted{color:var(--muted);font-size:13.5px}
  .pager{display:flex;gap:14px;align-items:center;justify-content:center;margin-top:18px;flex-wrap:wrap}

  /* ---------- tables ---------- */
  table{width:100%;border-collapse:collapse;font-size:14.5px}
  th{text-align:left;padding:10px 14px;background:var(--paper);color:var(--muted);font-size:13px;
     font-weight:700;border-top:1px solid var(--line);border-bottom:1px solid var(--line-strong);white-space:nowrap}
  td{padding:13px 14px;border-bottom:1px solid var(--line);vertical-align:middle}
  tbody tr:hover td{background:#fbfcfd}
  tbody tr:last-child td{border-bottom:0}
  td .muted{display:block}
  td.empty{text-align:center;padding:36px 14px;color:var(--muted)}
  td.empty b{display:block;color:var(--ink);font-family:var(--serif);font-size:16px;margin-bottom:2px}

  /* ---------- buttons ---------- */
  .btn,button{font-family:var(--sans);background:var(--brand);color:#fff;border:1px solid var(--brand);
              padding:8px 18px;border-radius:var(--radius);font-size:14.5px;font-weight:600;cursor:pointer;
              text-decoration:none;display:inline-flex;align-items:center;justify-content:center;
              transition:background .15s,border-color .15s}
  .btn:hover,button:hover{background:var(--brand-hover);border-color:var(--brand-hover);text-decoration:none}
  .btn.ghost{background:#fff;color:var(--ink);border-color:var(--line-strong)}
  .btn.ghost:hover{background:var(--paper);border-color:#b8c0cf}
  .btn.ok{background:var(--ok);border-color:var(--ok)}
  .btn.ok:hover{background:#266a4c;border-color:#266a4c}
  .btn.danger{background:#fff;color:var(--err);border-color:#e3b9b6}
  .btn.danger:hover{background:var(--err-soft);border-color:#d79b97}
  .btn.small{padding:5px 12px;font-size:13.5px}
  .btn.block{width:100%;padding:10px 16px}
  .btn[disabled],button[disabled]{opacity:.45;cursor:not-allowed}

  /* ---------- forms ---------- */
  input,select{font-family:var(--sans);padding:9px 12px;border:1px solid var(--line-strong);
               border-radius:var(--radius);font-size:15px;width:100%;background:#fff;color:var(--ink)}
  input:focus,select:focus{outline:none;border-color:var(--brand);box-shadow:0 0 0 3px #d9e8f6}
  label{font-size:14px;font-weight:600;display:block;margin:16px 0 5px}
  .hint{font-size:13px;color:var(--muted);margin-top:4px}
  .search{display:flex;gap:10px;flex-wrap:wrap}
  .search input{flex:1;min-width:220px}
  .form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:2px 18px;align-items:end}

  /* ---------- notices ---------- */
  .flash{list-style:none;padding:0;margin:0 0 22px}
  .flash li{display:flex;gap:12px;align-items:flex-start;padding:12px 16px;border-radius:var(--radius);
            margin-bottom:8px;font-size:15px;border:1px solid var(--line);border-left-width:4px}
  .flash li span.msg{flex:1}
  .flash li button{background:transparent;border:0;color:inherit;padding:0 4px;font-size:20px;line-height:1;opacity:.55}
  .flash li button:hover{background:transparent;opacity:1}
  .flash .success{background:var(--ok-soft);color:#1f5a41;border-color:#cfe6da;border-left-color:var(--ok)}
  .flash .error{background:var(--err-soft);color:#8a2f2b;border-color:#f0d3d1;border-left-color:var(--err)}
  .flash .info{background:var(--brand-soft);color:#1f4d7a;border-color:var(--brand-line);border-left-color:var(--brand)}

  .notif{display:flex;gap:12px;justify-content:space-between;align-items:flex-start;padding:12px 16px;
         border:1px solid var(--line);border-left:4px solid var(--brand);border-radius:var(--radius);margin-bottom:10px}
  .notif.success{border-left-color:var(--ok)}.notif.warn{border-left-color:var(--warn)}
  .notif.error{border-left-color:var(--err)}
  .notif.is-new{background:var(--brand-soft)}
  .notif .when{font-size:13px;color:var(--muted)}

  /* ---------- status labels ---------- */
  .tag{font-size:12.5px;font-weight:600;padding:2px 9px;border-radius:3px;background:var(--paper);
       color:var(--muted);text-transform:capitalize;white-space:nowrap;display:inline-block;
       border:1px solid var(--line)}
  .tag.waiting,.tag.ready{background:var(--warn-soft);color:#7d5410;border-color:#efdcb6}
  .tag.done,.tag.returned,.tag.fulfilled{background:var(--ok-soft);color:#1f5a41;border-color:#cfe6da}
  .tag.borrowed{background:var(--brand-soft);color:#1f4d7a;border-color:var(--brand-line)}
  .tag.overdue,.tag.cancelled,.tag.expired,.tag.error{background:var(--err-soft);color:#8a2f2b;border-color:#f0d3d1}
  .tag.pending{background:var(--plum-soft);color:#4f4177;border-color:#dcd6ec}

  /* ---------- summary figures ---------- */
  .stat{border:1px solid var(--line);border-left:4px solid var(--brand);border-radius:var(--radius);
        padding:14px 16px;background:#fff}
  .stat b{display:block;font-family:var(--serif);font-size:28px;line-height:1.1;font-weight:600}
  .stat span.lbl{font-size:13.5px;color:var(--muted)}
  .stat.green{border-left-color:var(--ok)}.stat.amber{border-left-color:var(--warn)}
  .stat.red{border-left-color:var(--err)}.stat.plum{border-left-color:var(--plum)}

  /* ---------- filter tabs ---------- */
  .seg{display:inline-flex;border:1px solid var(--line-strong);border-radius:var(--radius);overflow:hidden}
  .seg a{padding:6px 16px;color:var(--muted);font-weight:600;font-size:14px;background:#fff;
         border-right:1px solid var(--line-strong)}
  .seg a:last-child{border-right:0}
  .seg a:hover{text-decoration:none;background:var(--paper);color:var(--ink)}
  .seg a.on{background:var(--brand-soft);color:var(--brand)}

  /* ---------- catalogue ---------- */
  .title-link{font-family:var(--serif);font-size:16.5px;font-weight:600;color:var(--ink)}
  .title-link:hover{color:var(--brand)}
  .meter{height:6px;background:var(--paper);border:1px solid var(--line);border-radius:3px;overflow:hidden;
         margin-top:6px;min-width:110px}
  .meter i{display:block;height:100%;background:var(--ok)}
  .meter.low i{background:var(--warn)}
  .meter.none i{background:var(--err)}

  /* ---------- sign in / register ---------- */
  .auth{max-width:920px;margin:20px auto 0;display:grid;grid-template-columns:1fr 1fr;
        border:1px solid var(--line);border-radius:var(--radius);overflow:hidden}
  .auth-side{background:var(--brand-soft);padding:40px 34px;border-right:1px solid var(--brand-line)}
  .auth-side h1{margin:0 0 12px;font-family:var(--serif);font-size:27px;line-height:1.25;font-weight:600}
  .auth-side p{margin:0 0 20px;color:#44546b}
  .auth-side dl{margin:0}
  .auth-side dt{font-weight:700;font-size:14.5px;padding-top:12px;border-top:1px solid var(--brand-line)}
  .auth-side dd{margin:2px 0 12px;color:#44546b;font-size:14px}
  .auth-form{padding:40px 34px;background:#fff}
  .auth-form h2{margin:0 0 4px;font-family:var(--serif);font-size:23px;font-weight:600}
  .auth.single{grid-template-columns:1fr;max-width:540px}

  /* ---------- "See password" toggle ---------- */
  .show-pw{display:flex;align-items:center;gap:8px;margin:10px 0 0}
  .show-pw input{width:18px;height:18px;min-height:0;padding:0;margin:0;accent-color:var(--brand);cursor:pointer}
  .show-pw label{display:inline;margin:0;font-size:14px;font-weight:500;color:var(--muted);cursor:pointer}

  /* ---------- misc ---------- */
  .callout{background:var(--paper);border:1px solid var(--line);border-left:4px solid var(--brand-line);
           border-radius:var(--radius);padding:12px 16px;font-size:14.5px;color:#46546a}
  .detail-meta{display:flex;gap:16px;flex-wrap:wrap;align-items:center;margin-top:6px;color:var(--muted)}
  .error-page{text-align:center;padding:60px 20px}
  .error-page .code{font-family:var(--serif);font-size:56px;font-weight:600;color:var(--brand);line-height:1}
  footer{max-width:1160px;margin:0 auto;padding:16px 24px 32px;color:var(--muted);font-size:13.5px;
         border-top:1px solid var(--line)}

  /* ================= MOBILE ================= */
  @media (max-width:760px){
    body{font-size:16px}
    .topbar{position:static}
    .topbar-inner{padding:0 16px;gap:2px 12px}
    .brand{padding:10px 0}
    .brand-text b{font-size:17px}
    .brand-text span{display:none}
    .brand-mark{width:34px;height:34px}
    .user-box{margin-left:auto;padding:6px 0}
    .user-meta b{font-size:13.5px}
    nav{order:3;flex-basis:100%;flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;
        margin:0 -16px;padding:0 8px;border-top:1px solid var(--line)}
    nav a{padding:13px 12px;white-space:nowrap;margin-bottom:0}
    main{padding:20px 16px 48px}
    .page-head{margin-bottom:18px;padding-bottom:12px}
    .page-head h1{font-size:25px}
    .card{padding:16px;margin-bottom:18px}
    .card-head{flex-direction:column;align-items:stretch;gap:10px}
    .card-head .btn,.card-head .seg{align-self:flex-start}
    .grid{grid-template-columns:repeat(2,1fr);gap:12px}
    .stat{padding:12px}
    .stat b{font-size:24px}
    .form-grid{grid-template-columns:1fr}

    /* touch-friendly controls (16px inputs also stop iOS zoom-on-focus) */
    input,select{font-size:16px;min-height:46px}
    .btn,button{min-height:44px}
    .btn.small{min-height:40px;padding:8px 14px}
    .search input{flex:1 1 100%}
    .search .btn,.search button{flex:1}
    .seg{display:flex;width:100%}
    .card-head .seg{align-self:stretch}
    .seg a{flex:1;text-align:center;padding:10px 8px}
    .actions>form,.actions>a{flex:1 1 100%}
    .actions .btn,.actions button{width:100%}
    .flash li{padding:12px}

    /* tables become stacked cards, one per record */
    .table-wrap{overflow:visible}
    table,tbody,tr,td{display:block;width:100%}
    thead{position:absolute;left:-9999px;top:-9999px}
    tbody tr{border:1px solid var(--line);border-radius:var(--radius);margin-bottom:12px;overflow:hidden;background:#fff}
    tbody tr:hover td{background:transparent}
    td{position:relative;padding:10px 14px 10px 42%;min-height:44px;border-bottom:1px solid var(--line);
       text-align:left;word-break:break-word}
    td{max-width:none!important}
    td:last-child{border-bottom:0}
    td::before{content:attr(data-label);position:absolute;left:14px;top:10px;width:34%;
               font-size:13px;font-weight:700;color:var(--muted);line-height:1.5}
    td[data-label=""],td.primary,td.empty{padding-left:14px}
    td[data-label=""]::before,td.primary::before,td.empty::before{display:none}
    td.primary{background:var(--paper)}
    td.empty{padding-top:28px;padding-bottom:28px}
    td .row{flex-wrap:nowrap}
    td .row form{flex:1}
    td .row .btn,td .row button,td[data-label=""] .btn,td[data-label=""] button{width:100%}
    td .row select{flex:1;width:100%}
    td[data-label=""] form{display:block}
    .meter{min-width:0}

    /* sign in / register */
    .auth{grid-template-columns:1fr;margin-top:0}
    .auth-side{padding:22px 18px;border-right:0;border-bottom:1px solid var(--brand-line)}
    .auth-side h1{font-size:23px}
    .auth-form{padding:22px 18px}
    footer{padding:14px 16px 28px}
  }
  @media (max-width:480px){
    .user-meta{display:none}
    .page-head h1{font-size:23px}
    .stat b{font-size:22px}
  }
  @media (prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
</head>
<body>
{% set ep = request.endpoint %}
<header class="topbar">
  <div class="topbar-inner">
    <a class="brand" href="{{ url_for('home') }}">
      <span class="brand-mark" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5.5C4 4.7 4.7 4 5.5 4H11v15H5.5A1.5 1.5 0 0 0 4 20.5z"/><path d="M20 5.5c0-.8-.7-1.5-1.5-1.5H13v15h5.5a1.5 1.5 0 0 1 1.5 1.5z"/></svg>
      </span>
      <span class="brand-text"><b>Library Queue System</b><span>Book reservations and borrowing</span></span>
    </a>
    <nav aria-label="Main">
    {% if session.get('user_id') %}
      <a href="{{ url_for('books') }}" class="{{ 'active' if ep in ('books','book_detail') }}">Catalogue</a>
      {% if session.get('role') == 'student' %}
        <a href="{{ url_for('my_queue') }}" class="{{ 'active' if ep == 'my_queue' }}">My Queue</a>
      {% endif %}
      {% if session.get('role') in ('librarian','admin') %}
        <a href="{{ url_for('librarian_dashboard') }}" class="{{ 'active' if ep == 'librarian_dashboard' }}">Service Desk</a>
        <a href="{{ url_for('librarian_desk') }}" class="{{ 'active' if ep == 'librarian_desk' }}">Issue &amp; Return</a>
        <a href="{{ url_for('reports') }}" class="{{ 'active' if ep == 'reports' }}">Reports</a>
      {% endif %}
      {% if session.get('role') == 'admin' %}
        <a href="{{ url_for('admin_books') }}" class="{{ 'active' if ep in ('admin_books','admin_book_edit') }}">Manage Books</a>
        <a href="{{ url_for('admin_users') }}" class="{{ 'active' if ep == 'admin_users' }}">Users</a>
        <a href="{{ url_for('admin_audit') }}" class="{{ 'active' if ep == 'admin_audit' }}">Audit Log</a>
      {% endif %}
      <a href="{{ url_for('notifications') }}" class="{{ 'active' if ep == 'notifications' }}">Notifications{% if unread_count %}<span class="badge" aria-label="{{ unread_count }} unread">{{ unread_count }}</span>{% endif %}</a>
    {% else %}
      <a href="{{ url_for('login') }}" class="{{ 'active' if ep == 'login' }}">Sign in</a>
      <a href="{{ url_for('register') }}" class="{{ 'active' if ep == 'register' }}">Register</a>
    {% endif %}
    </nav>
    {% if session.get('user_id') %}
    <div class="user-box">
      <div class="user-meta"><b>{{ session.get('full_name') }}</b><span>{{ session.get('role') }}</span></div>
      <a class="btn small ghost" href="{{ url_for('change_password') }}">Password</a>
      <form method="post" action="{{ url_for('logout') }}">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <button class="btn small ghost">Sign out</button>
      </form>
    </div>
    {% endif %}
  </div>
</header>
<main>
  {% with msgs = get_flashed_messages(with_categories=true) %}
    {% if msgs %}
      <ul class="flash" role="status">
        {% for category, msg in msgs %}
        <li class="{{ category }}">
          <span class="msg">{{ msg }}</span>
          <button type="button" aria-label="Dismiss" onclick="this.parentNode.remove()">&times;</button>
        </li>
        {% endfor %}
      </ul>
    {% endif %}
  {% endwith %}
  {% block content %}{% endblock %}
</main>
<footer>Loans are for {{ loan_days }} days. Reserved books are held for {{ hold_hours }} hours once a copy is ready. Overdue books are fined ₱{{ fine_per_day }} per day. All times are Philippine time (UTC+8).</footer>
<script>
  // "See password" checkbox for every form that has password fields.
  document.querySelectorAll('form').forEach(function (form, n) {
    var fields = form.querySelectorAll('input[type="password"]');
    if (!fields.length) return;
    var wrap = document.createElement('div');
    wrap.className = 'show-pw';
    var box = document.createElement('input');
    box.type = 'checkbox';
    box.id = 'show-pw-' + n;
    var label = document.createElement('label');
    label.htmlFor = box.id;
    label.textContent = 'See password';
    wrap.appendChild(box);
    wrap.appendChild(label);
    fields[fields.length - 1].insertAdjacentElement('afterend', wrap);
    box.addEventListener('change', function () {
      fields.forEach(function (f) { f.type = box.checked ? 'text' : 'password'; });
    });
  });
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault();
    });
  });
</script>
{% block scripts %}{% endblock %}
</body>
</html>
""",

    "login.html": """
{% extends "base.html" %}
{% block title %}Sign in · Library Queue System{% endblock %}
{% block content %}
<div class="auth">
  <div class="auth-side">
    <h1>Library queue and reservation service</h1>
    <p>Reserve books, join the borrow or return queue and follow your place in line without waiting at the desk.</p>
    <dl>
      <dt>Reservations</dt>
      <dd>A reserved copy is held for you for {{ hold_hours }} hours once it is ready.</dd>
      <dt>Queue position</dt>
      <dd>See where you stand and an estimate of the wait.</dd>
      <dt>Fair service</dt>
      <dd>Requests are served in the order they were made.</dd>
    </dl>
  </div>
  <div class="auth-form">
    <h2>Sign in</h2>
    <p class="muted">Use your library account. After 3 failed attempts, sign-in is locked for a few minutes.</p>
    <form method="post" id="login-form">
      <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <label for="username">Username</label>
      <input id="username" name="username" autocomplete="username" required autofocus>
      <label for="password">Password</label>
      <input id="password" type="password" name="password" autocomplete="current-password" required>
      <div style="margin-top:22px"><button class="btn block">Sign in</button></div>
    </form>
    <p class="muted" style="margin-top:18px">New student? <a href="{{ url_for('register') }}">Create an account</a></p>
  </div>
</div>
{% endblock %}
""",

    "register.html": """
{% extends "base.html" %}
{% block title %}Register · Library Queue System{% endblock %}
{% block content %}
<div class="auth single">
  <div class="auth-form">
    <h2>Student registration</h2>
    <p class="muted">Fields marked * are required. Accounts created here are student accounts.</p>
    <form method="post">
      <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <label for="full_name">Full name *</label>
      <input id="full_name" name="full_name" maxlength="100"
             pattern="[A-Za-zÀ-ÖØ-öø-ÿ]+( [A-Za-zÀ-ÖØ-öø-ÿ]+)*"
             title="Letters and spaces only. No numbers or symbols." required autofocus>
      <div class="hint">Letters and spaces only. No numbers or symbols.</div>
      <label for="username">Username *</label>
      <input id="username" name="username" minlength="3" maxlength="30" pattern="[A-Za-z]{3,30}" title="Use 3–30 letters only; no numbers or symbols." required>
      <div class="hint">3–30 letters only. No numbers, spaces or symbols.</div>
      <label for="password">Password *</label>
      <input id="password" type="password" name="password" minlength="8" maxlength="128" autocomplete="new-password"
             pattern="(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9]).{8,128}"
             title="At least 8 characters, with an uppercase letter, a lowercase letter, a number and a special character." required>
      <div class="hint">At least 8 characters, including an uppercase letter, a lowercase letter, a number and a special character.</div>
      <label for="confirm_password">Confirm password *</label>
      <input id="confirm_password" type="password" name="confirm_password" maxlength="128" autocomplete="new-password" required>
      <label for="student_id">Student ID</label>
      <input id="student_id" name="student_id" maxlength="30"
             pattern="[0-9]+(-[0-9]+)*" title="Numbers and dashes only, for example 2021-00123."
             placeholder="e.g. 2021-00123">
      <div class="hint">Numbers and dashes only. No letters, spaces or other symbols.</div>
      <div style="margin-top:22px"><button class="btn block">Create account</button></div>
    </form>
    <p class="muted" style="margin-top:18px">Already registered? <a href="{{ url_for('login') }}">Sign in</a></p>
  </div>
</div>
{% endblock %}
{% block scripts %}
<script>
  (function () {
    var p = document.getElementById('password');
    var c = document.getElementById('confirm_password');
    function check() {
      c.setCustomValidity(c.value && c.value !== p.value ? 'Passwords do not match.' : '');
    }
    p.addEventListener('input', check);
    c.addEventListener('input', check);

    // Remove disallowed characters as the user types or pastes.
    function restrict(id, pattern) {
      var el = document.getElementById(id);
      el.addEventListener('input', function () {
        var cleaned = el.value.replace(pattern, '');
        if (cleaned !== el.value) el.value = cleaned;
      });
    }
    restrict('full_name', /[^A-Za-zÀ-ÖØ-öø-ÿ ]/g);  // letters and spaces
    restrict('username', /[^A-Za-z]/g);              // letters only
    restrict('student_id', /[^0-9-]/g);              // digits and dashes
  })();
</script>
{% endblock %}
""",

    "change_password.html": """
{% extends "base.html" %}
{% block title %}Change password · Library Queue System{% endblock %}
{% block content %}
<div class="auth single">
  <div class="auth-form">
    <h2>Change password</h2>
    <p class="muted">Choose a new password for your account.</p>
    <form method="post">
      <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <label for="current_password">Current password</label>
      <input id="current_password" type="password" name="current_password" autocomplete="current-password" required autofocus>
      <label for="new_password">New password</label>
      <input id="new_password" type="password" name="new_password" minlength="8" maxlength="128" autocomplete="new-password"
             pattern="(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[^A-Za-z0-9]).{8,128}"
             title="At least 8 characters, with an uppercase letter, a lowercase letter, a number and a special character." required>
      <div class="hint">At least 8 characters, including an uppercase letter, a lowercase letter, a number and a special character.</div>
      <label for="confirm_password">Confirm new password</label>
      <input id="confirm_password" type="password" name="confirm_password" maxlength="128" autocomplete="new-password" required>
      <div style="margin-top:22px"><button class="btn block">Update password</button></div>
    </form>
  </div>
</div>
{% endblock %}
{% block scripts %}
<script>
  (function () {
    var p = document.getElementById('new_password');
    var c = document.getElementById('confirm_password');
    function check() {
      c.setCustomValidity(c.value && c.value !== p.value ? 'Passwords do not match.' : '');
    }
    p.addEventListener('input', check);
    c.addEventListener('input', check);
  })();
</script>
{% endblock %}
""",

    "notifications.html": """
{% extends "base.html" %}
{% block title %}Notifications · Library Queue System{% endblock %}
{% block content %}
<div class="page-head">
  <h1>Notifications</h1>
  <p>{% if session.get('role') in ('librarian','admin') %}New reservations, queue requests and cancellations from students.{% else %}Reservation updates, books issued or returned, due dates and fines.{% endif %} Items are marked as read when you open this page.</p>
</div>
{% for n in items %}
<div class="notif {{ n.kind }} {{ 'is-new' if n.is_new }}">
  <div>
    {{ n.message }}
    {% if n.link %}<div><a href="{{ n.link }}">{{ 'Open Service Desk' if n.link.startswith('/librarian') else 'Open My Queue' }}</a></div>{% endif %}
  </div>
  <div class="when">{% if n.is_new %}<span class="tag pending">New</span> {% endif %}{{ n.created_at.replace('T', ' ') }}</div>
</div>
{% else %}
<div class="card"><div class="empty" style="text-align:center;padding:24px;color:var(--muted)">
  <b style="display:block;color:var(--ink);font-family:var(--serif);font-size:16px">You are all caught up</b>
  New notices will appear here.</div></div>
{% endfor %}
{% endblock %}
""",

    "books.html": """
{% extends "base.html" %}
{% from "_pager.html" import pager %}
{% block title %}Catalogue · Library Queue System{% endblock %}
{% block content %}
<div class="page-head">
  <h1>Library catalogue</h1>
  <p>Search by title, author, ISBN or category. Open a record to reserve a book or join its borrow queue.</p>
</div>
<div class="card">
  <form class="search" method="get" role="search">
    <input name="q" value="{{ q or '' }}" maxlength="100" aria-label="Search the catalogue"
           placeholder="Title, author, ISBN or category">
    <button class="btn">Search</button>
    {% if q %}<a class="btn ghost" href="{{ url_for('books') }}">Clear</a>{% endif %}
  </form>
  <p class="muted" style="margin:14px 0 4px">
    {% if q %}{{ pg.total }} result(s) for “{{ q }}”.{% else %}{{ pg.total }} title(s) in the catalogue.{% endif %}
  </p>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Title</th><th>Category</th><th>ISBN</th><th>Availability</th><th>Holds</th><th></th></tr></thead>
    <tbody>
      {% for b in books %}
      {% set pct = ((b.available_copies / b.total_copies) * 100)|round|int %}
      <tr>
        <td class="primary" data-label="Title"><a class="title-link" href="{{ url_for('book_detail', book_id=b.id) }}">{{ b.title }}</a>
            <span class="muted">{{ b.author }}</span></td>
        <td data-label="Category">{{ b.category or '—' }}</td>
        <td data-label="ISBN" class="muted">{{ b.isbn or '—' }}</td>
        <td data-label="Availability" style="min-width:160px">
          {% if b.available_copies > 0 %}{{ b.available_copies }} of {{ b.total_copies }} available{% else %}All copies on loan{% endif %}
          <div class="meter {{ 'none' if b.available_copies == 0 else ('low' if pct < 35) }}"><i style="width:{{ pct }}%"></i></div>
        </td>
        <td data-label="Holds">{{ b.pending_reservations }}</td>
        <td data-label=""><a class="btn small ghost" href="{{ url_for('book_detail', book_id=b.id) }}">View record</a></td>
      </tr>
      {% else %}
      <tr><td colspan="6" class="empty"><b>No matching titles</b>Try a shorter keyword or check the spelling.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
  {{ pager('books', pg, {'q': q} if q else {}) }}
</div>
{% endblock %}
""",

    "book_detail.html": """
{% extends "base.html" %}
{% block title %}{{ book.title }} · Library Queue System{% endblock %}
{% block content %}
<div class="crumbs"><a href="{{ url_for('books') }}">Catalogue</a> / {{ book.title }}</div>
<div class="page-head">
  <h1>{{ book.title }}</h1>
  <div class="detail-meta">
    <span>{{ book.author }}</span>
    {% if book.category %}<span>{{ book.category }}</span>{% endif %}
    <span>ISBN {{ book.isbn or 'not listed' }}</span>
  </div>
</div>

<div class="card">
  <div class="grid">
    <div class="stat {{ 'green' if book.available_copies > 0 else 'red' }}"><b>{{ book.available_copies }} / {{ book.total_copies }}</b><span class="lbl">Copies available</span></div>
    <div class="stat plum"><b>{{ pending_reservations }}</b><span class="lbl">Active holds</span></div>
    <div class="stat amber"><b>{{ queue_len }}</b><span class="lbl">In borrow queue</span></div>
  </div>

  {% if session.get('role') == 'student' %}
  <h3>Request this book</h3>
  <div class="row actions">
    <form method="post" action="{{ url_for('reserve', book_id=book.id) }}">
      <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <button class="btn">Reserve this book</button>
    </form>
    <form method="post" action="{{ url_for('queue_join') }}">
      <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <input type="hidden" name="action" value="borrow">
      <input type="hidden" name="book_id" value="{{ book.id }}">
      <button class="btn ghost">Join borrow queue</button>
    </form>
    <a class="btn ghost" href="{{ url_for('books') }}">Back to catalogue</a>
  </div>
  <div class="callout" style="margin-top:16px">
    <b>Reserve</b> asks the library to hold a copy for you at the desk for {{ hold_hours }} hours once one is free.
    <b>Join borrow queue</b> places you in line for the next copy when you are at the library.
    Reservations are served before ordinary borrowing. You may hold up to {{ max_loans }} books at once.
  </div>
  {% endif %}
</div>

<div class="card">
  <div class="card-head">
    <div><h2>Borrow queue for this book</h2>
    <p>Students waiting for a copy, in order.</p></div>
  </div>
  <div class="table-wrap">
  <table>
    <thead><tr><th style="width:80px">Place</th><th>Student</th><th>Joined</th></tr></thead>
    <tbody>
      {% for q in queue %}
      <tr><td data-label="Place"><b>{{ loop.index }}</b></td><td data-label="Student">{{ q.full_name }}</td>
          <td data-label="Joined" class="muted">{{ q.created_at.replace('T', ' ') }}</td></tr>
      {% else %}
      <tr><td colspan="3" class="empty"><b>No one is waiting</b>This book has no borrow queue at the moment.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>
{% endblock %}
""",

    "my_queue.html": """
{% extends "base.html" %}
{% block title %}My Queue · Library Queue System{% endblock %}
{% block content %}
<div class="page-head">
  <h1>My Queue</h1>
  <p>Your place in line, your reservations and the books you currently have on loan.</p>
</div>

<div class="callout" style="margin-bottom:24px">
  Active loans: <b>{{ active_loans }} / {{ max_loans }}</b>.
  Unpaid fines: <b>₱{{ unpaid }}</b> (₱{{ fine_per_day }} per day overdue;
  borrowing is blocked above ₱{{ max_fine }}). Pay fines at the service desk.
</div>

<div class="card">
  <div class="card-head">
    <div><h2>Current queue requests</h2>
    <p>{{ queue_len }} student(s) are waiting in total. Each book has its own borrow line; all returns share one line.</p></div>
    <a class="btn small ghost" href="{{ url_for('books') }}">Browse catalogue</a>
  </div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Position</th><th>Request</th><th>Book</th><th>Joined</th><th></th></tr></thead>
    <tbody>
      {% for e in my_entries %}
      <tr>
        <td data-label="Position"><b style="font-family:var(--serif);font-size:20px">{{ e.position }}</b>
            <span class="muted">{{ 'in this book’s line' if e.action == 'borrow' else 'in the return line' }} · est. wait {{ e.eta }}</span></td>
        <td data-label="Request"><span class="tag {{ 'borrowed' if e.action == 'borrow' else 'returned' }}">{{ e.action }}</span></td>
        <td data-label="Book">{{ e.title or '—' }}<span class="muted">{{ e.waiting_reason }}</span></td>
        <td data-label="Joined" class="muted">{{ e.created_at.replace('T', ' ') }}</td>
        <td data-label="">
          <form method="post" action="{{ url_for('queue_cancel', entry_id=e.id) }}"
                data-confirm="Leave this queue? You will lose your place.">
            <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <button class="btn small danger">Leave queue</button>
          </form>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="5" class="empty"><b>You are not in any queue</b>Open a catalogue record to reserve a book or join its borrow queue.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Reservations</h2>
    <p>Collect a book marked “ready” from the desk before its deadline. You can cancel a reservation you no longer need.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Book</th><th>Placed</th><th>Status</th><th></th></tr></thead>
    <tbody>
      {% for r in reservations %}
      <tr>
        <td data-label="Book">{{ r.title }}<span class="muted">{{ r.author }}</span></td>
        <td data-label="Placed" class="muted">{{ r.created_at.replace('T', ' ') }}</td>
        <td data-label="Status"><span class="tag {{ r.status }}">{{ r.status }}</span>
            {% if r.expires_at and r.status == 'ready' %}<span class="muted">Collect by {{ r.expires_at.replace('T', ' ') }}</span>{% endif %}</td>
        <td data-label="">
          {% if r.status in ('pending', 'ready') %}
          <form method="post" action="{{ url_for('reservation_cancel', res_id=r.id) }}"
                data-confirm="Cancel this reservation?">
            <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <button class="btn small danger">Cancel reservation</button>
          </form>
          {% endif %}
        </td>
      </tr>
      {% else %}
      <tr><td colspan="4" class="empty"><b>No reservations</b>Reservations you place will appear here.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Loans</h2>
    <p>To return a book, join the return queue and bring it to the desk. A loan can be renewed {{ max_renewals }} time(s) unless it is overdue or reserved by someone else.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Book</th><th>Borrowed</th><th>Due</th><th>Fine</th><th>Status</th><th></th></tr></thead>
    <tbody>
      {% for t in transactions %}
      <tr>
        <td data-label="Book">{{ t.title }}</td>
        <td data-label="Borrowed" class="muted">{{ t.borrow_date }}</td>
        <td data-label="Due" class="muted">{{ t.due_date }}{% if t.renewals %}<span class="muted">renewed {{ t.renewals }}×</span>{% endif %}</td>
        <td data-label="Fine">
          {% if t.fine_waived %}<span class="muted">₱{{ t.fine_amount }} waived</span>
          {% else %}{% set f = loan_fine(t) %}
          {% if f %}₱{{ f }}{% if t.fine_paid %} <span class="muted">paid</span>{% endif %}{% else %}—{% endif %}{% endif %}</td>
        <td data-label="Status"><span class="tag {{ t.status }}">{{ t.status }}</span></td>
        <td data-label="">
          {% if t.status in ('borrowed', 'overdue') %}
          <div class="row">
            <form method="post" action="{{ url_for('queue_join') }}">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <input type="hidden" name="action" value="return">
              <input type="hidden" name="transaction_id" value="{{ t.id }}">
              <button class="btn small">Join return queue</button>
            </form>
            {% if t.status == 'borrowed' and t.renewals < max_renewals %}
            <form method="post" action="{{ url_for('renew_loan', tx_id=t.id) }}">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small ghost">Renew</button>
            </form>
            {% endif %}
          </div>
          {% else %}
            <span class="muted">Returned {{ t.return_date or '' }}</span>
          {% endif %}
        </td>
      </tr>
      {% else %}
      <tr><td colspan="6" class="empty"><b>No loans yet</b>Books you borrow will be listed here.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>
{% endblock %}
""",

    "librarian.html": """
{% extends "base.html" %}
{% block title %}Service Desk · Library Queue System{% endblock %}
{% block head %}<meta http-equiv="refresh" content="{{ refresh_seconds }}">{% endblock %}
{% block content %}
<div class="page-head">
  <h1>Service desk</h1>
  <p>Live view of the queue, reservations and loans. This page refreshes every {{ refresh_seconds }} seconds. To issue or return a book for a walk-in student, use <a href="{{ url_for('librarian_desk') }}">Issue &amp; Return</a>.</p>
</div>

<div class="grid" style="margin-bottom:24px">
  <div class="stat"><b>{{ stats.titles }}</b><span class="lbl">Titles</span></div>
  <div class="stat green"><b>{{ stats.available }}</b><span class="lbl">Copies on shelf</span></div>
  <div class="stat plum"><b>{{ stats.borrowed }}</b><span class="lbl">Books on loan</span></div>
  <div class="stat {{ 'red' if stats.overdue else 'green' }}"><b>{{ stats.overdue }}</b><span class="lbl">Overdue</span></div>
  <div class="stat amber"><b>{{ stats.waiting }}</b><span class="lbl">Waiting in queue</span></div>
  <div class="stat"><b>{{ stats.reservations }}</b><span class="lbl">Active reservations</span></div>
</div>

<div class="card">
  <div class="card-head">
    <div><h2>Queue monitor</h2>
    <p>Serve the oldest request first. Wait times are estimates.</p></div>
    <div class="seg" aria-label="Filter queue">
      <a class="{{ 'on' if queue_filter == 'all' }}" href="{{ url_for('librarian_dashboard', filter='all') }}">All</a>
      <a class="{{ 'on' if queue_filter == 'borrow' }}" href="{{ url_for('librarian_dashboard', filter='borrow') }}">Borrow</a>
      <a class="{{ 'on' if queue_filter == 'return' }}" href="{{ url_for('librarian_dashboard', filter='return') }}">Return</a>
    </div>
  </div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Place</th><th>Student</th><th>Request</th><th>Book</th><th>Waiting</th><th>Note</th><th></th></tr></thead>
    <tbody>
      {% for q in queue %}
      <tr>
        <td data-label="Place"><b style="font-family:var(--serif);font-size:18px">{{ q.position }}</b><span class="muted">{{ 'per book' if q.action == 'borrow' else 'returns' }}</span></td>
        <td data-label="Student">{{ q.full_name }}<span class="muted">{{ q.student_id or 'No student ID' }}</span></td>
        <td data-label="Request"><span class="tag {{ 'borrowed' if q.action == 'borrow' else 'returned' }}">{{ q.action }}</span></td>
        <td data-label="Book">{{ q.title or '—' }}</td>
        <td data-label="Waiting">{{ q.waiting_for }}<span class="muted">est. {{ q.eta }}</span></td>
        <td data-label="Note" class="muted" style="max-width:200px">{{ q.waiting_reason }}</td>
        <td data-label="">
          <div class="row">
            <form method="post" action="{{ url_for('serve_queue', entry_id=q.id) }}">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small ok">Serve</button>
            </form>
            <form method="post" action="{{ url_for('queue_cancel', entry_id=q.id) }}"
                  data-confirm="Remove this student from the queue?">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small danger">Remove</button>
            </form>
          </div>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="7" class="empty"><b>The queue is empty</b>No one is waiting at the moment.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Reservations</h2>
    <p>Books marked “ready” are on hold at the desk. Issue them when the student arrives.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Student</th><th>Book</th><th>Placed</th><th>Status</th><th></th></tr></thead>
    <tbody>
      {% for r in reservations %}
      <tr>
        <td data-label="Student">{{ r.full_name }}<span class="muted">{{ r.student_id or 'No student ID' }}</span></td>
        <td data-label="Book">{{ r.title }}</td>
        <td data-label="Placed" class="muted">{{ r.created_at.replace('T', ' ') }}</td>
        <td data-label="Status"><span class="tag {{ r.status }}">{{ r.status }}</span>
            {% if r.expires_at and r.status == 'ready' %}<span class="muted">Collect by {{ r.expires_at.replace('T', ' ') }}</span>{% endif %}</td>
        <td data-label="">
          <div class="row">
            <form method="post" action="{{ url_for('handle_reservation', res_id=r.id, decision='fulfill') }}">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small ok" {{ 'disabled' if r.status != 'ready' }}>Issue book</button>
            </form>
            <form method="post" action="{{ url_for('handle_reservation', res_id=r.id, decision='cancel') }}"
                  data-confirm="Cancel this reservation?">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small danger">Cancel</button>
            </form>
          </div>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="5" class="empty"><b>No active reservations</b>New reservations will appear here.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Fines</h2>
    <p>₱{{ fine_per_day }} per day overdue. Collect payment, then mark it paid once the book is returned. Fines are fixed when the book is returned. Only an admin can waive a fine.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Student</th><th>Book</th><th>Due</th><th>Fine</th><th></th></tr></thead>
    <tbody>
      {% for f in fines %}
      <tr>
        <td data-label="Student">{{ f.full_name }}<span class="muted">{{ f.student_id or 'No student ID' }}</span></td>
        <td data-label="Book">{{ f.title }}</td>
        <td data-label="Due" class="muted">{{ f.due_date }}</td>
        <td data-label="Fine"><b>₱{{ f.fine }}</b>
          <span class="muted">{{ 'still on loan, growing' if not f.return_date else 'returned ' ~ f.return_date }}</span></td>
        <td data-label="">
          {% if f.return_date %}
          <div class="row">
            <form method="post" action="{{ url_for('mark_fine_paid', tx_id=f.id) }}"
                  data-confirm="Mark this ₱{{ f.fine }} fine as paid?">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small ok">Mark paid</button>
            </form>
            {% if session.get('role') == 'admin' %}
            <form method="post" action="{{ url_for('waive_fine', tx_id=f.id) }}"
                  data-confirm="Waive this ₱{{ f.fine }} fine? The student will no longer owe it.">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small ghost">Waive</button>
            </form>
            {% endif %}
          </div>
          {% else %}<span class="muted">Return first</span>{% endif %}
        </td>
      </tr>
      {% else %}
      <tr><td colspan="5" class="empty"><b>No unpaid fines</b>Overdue fines will appear here.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Recent transactions</h2><p>The latest 15 loans.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Student</th><th>Book</th><th>Borrowed</th><th>Due</th><th>Returned</th><th>Status</th></tr></thead>
    <tbody>
      {% for t in recent %}
      <tr>
        <td data-label="Student">{{ t.full_name }}</td>
        <td data-label="Book">{{ t.title }}</td>
        <td data-label="Borrowed" class="muted">{{ t.borrow_date }}</td>
        <td data-label="Due" class="muted">{{ t.due_date }}</td>
        <td data-label="Returned" class="muted">{{ t.return_date or '—' }}</td>
        <td data-label="Status"><span class="tag {{ t.status }}">{{ t.status }}</span></td>
      </tr>
      {% else %}
      <tr><td colspan="6" class="empty"><b>No transactions yet</b>Loans will be recorded here.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>
{% endblock %}
""",

    "desk.html": """
{% extends "base.html" %}
{% block title %}Issue &amp; Return · Library Queue System{% endblock %}
{% block content %}
<div class="page-head">
  <h1>Issue &amp; return</h1>
  <p>Check a book out to a student at the desk, or check a returned book back in, without the student joining the queue. This page does not auto-refresh, so what you type is kept.</p>
</div>

<div class="card">
  <div class="card-head"><div><h2>Issue a book</h2>
    <p>Enter the student’s username or student ID. The usual limits (loan limit, unpaid fines, reservations and queue order) still apply.</p></div></div>
  <form method="post" action="{{ url_for('desk_issue') }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <div class="form-grid">
      <div><label for="student">Student username or ID *</label>
        <input id="student" name="student" maxlength="60" autocomplete="off" required></div>
      <div><label for="book_id">Book *</label>
        <select id="book_id" name="book_id" required>
          <option value="">Choose a book…</option>
          {% for b in book_list %}
          <option value="{{ b.id }}" {{ 'disabled' if b.available_copies < 1 }}>{{ b.title }} — {{ b.author }} ({{ b.available_copies }} available)</option>
          {% endfor %}
        </select></div>
      <div><button class="btn block">Issue book</button></div>
    </div>
  </form>
</div>

<div class="card">
  <div class="card-head"><div><h2>Active loans</h2>
    <p>Search by student name, username, student ID or book title, then check the book in.</p></div></div>
  <form class="search" method="get" role="search">
    <input name="loan_q" value="{{ q or '' }}" maxlength="100" aria-label="Search active loans"
           placeholder="Student or book">
    <button class="btn">Search</button>
    {% if q %}<a class="btn ghost" href="{{ url_for('librarian_desk') }}">Clear</a>{% endif %}
  </form>
  <p class="muted" style="margin:14px 0 4px">Showing up to 50 loans, earliest due date first.</p>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Student</th><th>Book</th><th>Due</th><th>Fine now</th><th>Status</th><th></th></tr></thead>
    <tbody>
      {% for t in loans %}
      <tr>
        <td data-label="Student">{{ t.full_name }}<span class="muted">{{ t.username }}{% if t.student_id %} · {{ t.student_id }}{% endif %}</span></td>
        <td data-label="Book">{{ t.title }}</td>
        <td data-label="Due" class="muted">{{ t.due_date }}</td>
        <td data-label="Fine now">{% if t.fine %}₱{{ t.fine }}{% else %}—{% endif %}</td>
        <td data-label="Status"><span class="tag {{ t.status }}">{{ t.status }}</span></td>
        <td data-label="">
          <form method="post" action="{{ url_for('desk_return', tx_id=t.id) }}"
                data-confirm="Check in “{{ t.title }}” from {{ t.full_name }}?">
            <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <button class="btn small ok">Return</button>
          </form>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="6" class="empty"><b>No active loans</b>Nothing matches, or no books are on loan.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>
{% endblock %}
""",

    "reports.html": """
{% extends "base.html" %}
{% block title %}Reports · Library Queue System{% endblock %}
{% block content %}
<div class="page-head">
  <h1>Reports</h1>
  <p>Borrowing activity, overdue books and fines. Use the CSV buttons to open the data in a spreadsheet.</p>
</div>

<div class="grid" style="margin-bottom:24px">
  <div class="stat green"><b>₱{{ collected }}</b><span class="lbl">Fines collected</span></div>
  <div class="stat red"><b>₱{{ outstanding }}</b><span class="lbl">Fines outstanding</span></div>
  <div class="stat plum"><b>₱{{ waived }}</b><span class="lbl">Fines waived</span></div>
  <div class="stat {{ 'red' if overdue else 'green' }}"><b>{{ overdue|length }}</b><span class="lbl">Books overdue now</span></div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Export data</h2><p>Downloads a CSV file.</p></div></div>
  <div class="row actions">
    <a class="btn ghost" href="{{ url_for('reports_export', kind='loans') }}">All loans</a>
    <a class="btn ghost" href="{{ url_for('reports_export', kind='overdue') }}">Overdue books</a>
    <a class="btn ghost" href="{{ url_for('reports_export', kind='fines') }}">Fines</a>
    <a class="btn ghost" href="{{ url_for('reports_export', kind='books') }}">Book inventory</a>
  </div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Loans per month</h2><p>The last 12 months with activity.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Month</th><th>Loans</th></tr></thead>
    <tbody>
      {% for m in monthly %}
      <tr><td data-label="Month">{{ m.month }}</td><td data-label="Loans">{{ m.loans }}</td></tr>
      {% else %}
      <tr><td colspan="2" class="empty"><b>No loans yet</b>Monthly totals will appear here.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Most borrowed titles</h2><p>Top 10 of all time.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Title</th><th>Author</th><th>Loans</th></tr></thead>
    <tbody>
      {% for b in top_books %}
      <tr><td data-label="Title">{{ b.title }}</td><td data-label="Author" class="muted">{{ b.author }}</td><td data-label="Loans">{{ b.loans }}</td></tr>
      {% else %}
      <tr><td colspan="3" class="empty"><b>No loans yet</b>Popular titles will appear here.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>

<div class="card">
  <div class="card-head"><div><h2>Overdue books</h2><p>Not yet returned and past the due date.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Student</th><th>Book</th><th>Due</th><th>Fine so far</th></tr></thead>
    <tbody>
      {% for o in overdue %}
      <tr>
        <td data-label="Student">{{ o.full_name }}<span class="muted">{{ o.student_id or 'No student ID' }}</span></td>
        <td data-label="Book">{{ o.title }}</td>
        <td data-label="Due" class="muted">{{ o.due_date }}</td>
        <td data-label="Fine so far">₱{{ o.fine }}</td>
      </tr>
      {% else %}
      <tr><td colspan="4" class="empty"><b>Nothing is overdue</b>All borrowed books are within their loan period.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
</div>
{% endblock %}
""",

    "admin_books.html": """
{% extends "base.html" %}
{% from "_pager.html" import pager %}
{% block title %}Manage books · Library Queue System{% endblock %}
{% block content %}
<div class="page-head">
  <h1>Manage books</h1>
  <p>Add new titles and keep the inventory up to date.</p>
</div>

<div class="card">
  <div class="card-head"><div><h2>Add a book</h2><p>Title and author are required.</p></div></div>
  <form method="post">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <div class="form-grid">
      <div><label for="title">Title *</label><input id="title" name="title" maxlength="200" value="{{ form.get('title') or '' }}" required></div>
      <div><label for="author">Author *</label><input id="author" name="author" maxlength="200" value="{{ form.get('author') or '' }}" required></div>
      <div><label for="isbn">ISBN</label><input id="isbn" name="isbn" maxlength="32" value="{{ form.get('isbn') or '' }}"></div>
      <div><label for="category">Category</label><input id="category" name="category" maxlength="100" value="{{ form.get('category') or '' }}"></div>
      <div><label for="copies">Copies</label>
        <input id="copies" type="number" name="total_copies" value="{{ form.get('total_copies') or 1 }}" min="1" max="10000"></div>
      <div><button class="btn block">Add book</button></div>
    </div>
  </form>
</div>

<div class="card">
  <div class="card-head"><div><h2>Inventory</h2><p>{{ pg.total }} title(s) in the library.</p></div></div>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Title</th><th>Category</th><th>ISBN</th><th>Available</th><th></th></tr></thead>
    <tbody>
      {% for b in books %}
      <tr>
        <td class="primary" data-label="Title"><b>{{ b.title }}</b><span class="muted">{{ b.author }}</span></td>
        <td data-label="Category">{{ b.category or '—' }}</td>
        <td data-label="ISBN" class="muted">{{ b.isbn or '—' }}</td>
        <td data-label="Available"><span class="tag {{ 'done' if b.available_copies > 0 else 'cancelled' }}">{{ b.available_copies }} / {{ b.total_copies }}</span></td>
        <td data-label="">
          <div class="row">
            <a class="btn small ghost" href="{{ url_for('admin_book_edit', book_id=b.id) }}">Edit</a>
            <form method="post" action="{{ url_for('admin_book_delete', book_id=b.id) }}"
                  data-confirm="Delete “{{ b.title }}”? This cannot be undone.">
              <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small danger">Delete</button>
            </form>
          </div>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="5" class="empty"><b>The inventory is empty</b>Add the first title using the form above.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
  {{ pager('admin_books', pg) }}
</div>
{% endblock %}
""",

    "book_form.html": """
{% extends "base.html" %}
{% block title %}Edit book · Library Queue System{% endblock %}
{% block content %}
<div class="crumbs"><a href="{{ url_for('admin_books') }}">Manage books</a> / Edit</div>
<div class="page-head"><h1>Edit book</h1><p>Update the record for “{{ book.title }}”.</p></div>
<div class="card" style="max-width:640px">
  <form method="post">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <label for="title" style="margin-top:0">Title *</label>
    <input id="title" name="title" maxlength="200" value="{{ form.title or '' }}" required>
    <label for="author">Author *</label>
    <input id="author" name="author" maxlength="200" value="{{ form.author or '' }}" required>
    <label for="isbn">ISBN</label>
    <input id="isbn" name="isbn" maxlength="32" value="{{ form.isbn or '' }}">
    <label for="category">Category</label>
    <input id="category" name="category" maxlength="100" value="{{ form.category or '' }}">
    <label for="copies">Total copies</label>
    <input id="copies" type="number" name="total_copies" min="1" max="10000" value="{{ form.total_copies or book.total_copies }}">
    <div class="hint">{{ unavailable }} copy(ies) are on loan or on hold, so the total cannot go below that.</div>
    <div class="row actions" style="margin-top:24px">
      <button class="btn">Save changes</button>
      <a class="btn ghost" href="{{ url_for('admin_books') }}">Cancel</a>
    </div>
  </form>
</div>
{% endblock %}
""",

    "admin_users.html": """
{% extends "base.html" %}
{% from "_pager.html" import pager %}
{% block title %}Users · Library Queue System{% endblock %}
{% block content %}
<div class="page-head">
  <h1>Users</h1>
  <p>Set the role for each account, reset a forgotten password or delete accounts. You cannot change or delete your own account here. Students register themselves; promote a user to librarian or admin here. Accounts with books on loan or unpaid fines cannot be deleted.</p>
</div>
<div class="card">
  <div class="table-wrap">
  <table>
    <thead><tr><th>Name</th><th>Student ID</th><th>On loan</th><th>Role</th></tr></thead>
    <tbody>
      {% for u in users %}
      <tr>
        <td class="primary" data-label="Name"><b>{{ u.full_name }}</b>{% if u.id == session.get('user_id') %} <span class="tag">You</span>{% endif %}
            <span class="muted">{{ u.username }}</span></td>
        <td data-label="Student ID" class="muted">{{ u.student_id or '—' }}</td>
        <td data-label="On loan">{{ u.on_loan }}</td>
        <td data-label="Role">
          {% if u.id == session.get('user_id') %}
            <span class="tag pending">{{ u.role }}</span>
          {% else %}
            <div class="row">
              <form method="post" class="row">
                <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
                <input type="hidden" name="user_id" value="{{ u.id }}">
                <select name="role" style="width:auto" aria-label="Role for {{ u.full_name }}">
                  {% for role in ['student', 'librarian', 'admin'] %}
                  <option value="{{ role }}" {{ 'selected' if u.role == role }}>{{ role|capitalize }}</option>
                  {% endfor %}
                </select>
                <button class="btn small">Save</button>
              </form>
              <form method="post" action="{{ url_for('admin_user_reset_password', user_id=u.id) }}"
                    data-confirm="Reset the password for “{{ u.username }}”? A temporary password will be shown once.">
                <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
                <button class="btn small ghost">Reset password</button>
              </form>
              <form method="post" action="{{ url_for('admin_user_delete', user_id=u.id) }}"
                    data-confirm="Delete the account “{{ u.username }}”? This permanently removes the user, their reservations, queue entries and loan history. This cannot be undone.">
                <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
                <button class="btn small danger" {{ 'disabled' if u.on_loan }}
                        {% if u.on_loan %}title="Has books on loan. Process their return first."{% endif %}>Delete</button>
              </form>
            </div>
          {% endif %}
        </td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
  {{ pager('admin_users', pg) }}
</div>
{% endblock %}
""",

    "admin_audit.html": """
{% extends "base.html" %}
{% from "_pager.html" import pager %}
{% block title %}Audit log · Library Queue System{% endblock %}
{% block content %}
<div class="page-head">
  <h1>Audit log</h1>
  <p>A record of staff and administrator actions: who did what, and when. Entries cannot be edited from the app.</p>
</div>
<div class="card">
  <form class="search" method="get" role="search">
    <input name="q" value="{{ q or '' }}" maxlength="100" aria-label="Search the audit log"
           placeholder="Action, person, target or details">
    <button class="btn">Search</button>
    {% if q %}<a class="btn ghost" href="{{ url_for('admin_audit') }}">Clear</a>{% endif %}
  </form>
  <div class="table-wrap" style="margin-top:14px">
  <table>
    <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
    <tbody>
      {% for r in rows %}
      <tr>
        <td data-label="When" class="muted">{{ r.created_at.replace('T', ' ') }}</td>
        <td data-label="Who">{{ r.actor_name or '—' }}</td>
        <td data-label="Action"><span class="tag">{{ r.action }}</span></td>
        <td data-label="Target">{{ r.target or '—' }}</td>
        <td data-label="Details" class="muted">{{ r.details or '—' }}</td>
      </tr>
      {% else %}
      <tr><td colspan="5" class="empty"><b>No entries</b>Actions will be recorded here.</td></tr>
      {% endfor %}
    </tbody>
  </table>
  </div>
  {{ pager('admin_audit', pg, {'q': q} if q else {}) }}
</div>
{% endblock %}
""",

    "error.html": """
{% extends "base.html" %}
{% block title %}{{ code }} · Library Queue System{% endblock %}
{% block content %}
<div class="card error-page">
  <div class="code">{{ code }}</div>
  <h2 style="margin:12px 0 6px">{{ 'Page not found' if code == 404 else 'Unable to complete the request' }}</h2>
  <p class="muted" style="font-size:15px;margin-bottom:20px">{{ message }}</p>
  <a class="btn" href="{{ url_for('home') }}">Return to home</a>
</div>
{% endblock %}
""",
}

app.jinja_loader = DictLoader(TEMPLATES)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes"))
