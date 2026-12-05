"""
Library Queue Monitoring and Book Reservation System
----------------------------------------------------
A single-file Flask + SQLite web application.

Features
  * Student / Librarian / Admin accounts (hashed passwords)
  * Book inventory: search, view availability, admin CRUD
  * Book reservations (pending -> ready -> fulfilled / cancelled / expired)
  * Virtual first-come-first-served queue for BORROW and RETURN transactions
  * Librarian dashboard: live queue monitor, serve / cancel entries,
    confirm reservations, overdue tracking, recent activity
  * Admin panel: manage books and user roles

Run:
    pip install flask
    python app.py
    open http://127.0.0.1:5000

Demo accounts:
    admin     / admin123
    librarian / lib123
    juan      / student123
    ana       / student123
"""

import functools
import hmac
import os
import re
import secrets
import shutil
import sqlite3
import time
import warnings
from datetime import datetime, timedelta
from urllib.parse import urlparse

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from jinja2 import DictLoader
from werkzeug.security import check_password_hash, generate_password_hash

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ORIGINAL_DB = os.path.join(BASE_DIR, "library.db")
ON_VERCEL = bool(os.environ.get("VERCEL"))

if ON_VERCEL:
    DATABASE = "/tmp/library.db"
    if not os.path.exists(DATABASE) and os.path.exists(ORIGINAL_DB):
        shutil.copy2(ORIGINAL_DB, DATABASE)
else:
    DATABASE = ORIGINAL_DB

LOAN_DAYS = 14           # borrowing period
AVG_SERVICE_MINUTES = 2  # used for wait-time estimates
RESERVATION_HOLD_HOURS = 48
DASHBOARD_REFRESH_SECONDS = 15

# REFINED: never run a public deployment with the well-known development key
# (anyone could forge an admin session with it).
_secret_key = os.environ.get("SECRET_KEY")
if not _secret_key:
    if ON_VERCEL or os.environ.get("COOKIE_SECURE") == "1":
        warnings.warn("SECRET_KEY is not set; using a random per-process key. "
                      "Sessions will not survive restarts or span instances.")
        _secret_key = secrets.token_hex(32)
    else:
        _secret_key = "development-only-change-this-key"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=_secret_key,
    SESSION_COOKIE_NAME="lqs_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # REFINED: secure cookies are the default on Vercel (always HTTPS).
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE",
                                         "1" if ON_VERCEL else "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

# Login throttling (in-memory; per-process. Good enough for a single-instance demo.)
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_ATTEMPTS = 5
_login_attempts = {}  # (ip, username) -> [timestamps]
_DUMMY_HASH = generate_password_hash("not-a-real-password")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --------------------------------------------------------------------------
# Database helpers
# --------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE, timeout=15)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 15000")
        # WAL reduces reader/writer contention.
        g.db.execute("PRAGMA journal_mode = WAL")
        g.db.execute("PRAGMA synchronous = NORMAL")
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name     TEXT NOT NULL,
    student_id    TEXT UNIQUE,
    email         TEXT UNIQUE,
    role          TEXT NOT NULL DEFAULT 'student'
                  CHECK (role IN ('student','librarian','admin'))
);

CREATE TABLE IF NOT EXISTS books (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    isbn             TEXT,
    title            TEXT NOT NULL,
    author           TEXT NOT NULL,
    category         TEXT,
    total_copies     INTEGER NOT NULL DEFAULT 1 CHECK (total_copies >= 1),
    available_copies INTEGER NOT NULL DEFAULT 1
                     CHECK (available_copies >= 0 AND available_copies <= total_copies)
);

CREATE TABLE IF NOT EXISTS transactions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    book_id     INTEGER NOT NULL REFERENCES books(id),
    user_id     INTEGER NOT NULL REFERENCES users(id),
    borrow_date TEXT NOT NULL,
    due_date    TEXT NOT NULL,
    return_date TEXT,
    status      TEXT NOT NULL DEFAULT 'borrowed'
                CHECK (status IN ('borrowed','returned','overdue'))
);

CREATE TABLE IF NOT EXISTS reservations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    book_id    INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status     TEXT NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending','ready','fulfilled','cancelled','expired')),
    created_at TEXT NOT NULL,
    ready_at   TEXT,
    expires_at TEXT
);

CREATE TABLE IF NOT EXISTS queue_entries (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    book_id        INTEGER REFERENCES books(id) ON DELETE SET NULL,
    transaction_id INTEGER REFERENCES transactions(id) ON DELETE SET NULL,
    action         TEXT NOT NULL CHECK (action IN ('borrow','return')),
    status         TEXT NOT NULL DEFAULT 'waiting'
                   CHECK (status IN ('waiting','done','cancelled')),
    created_at     TEXT NOT NULL,
    served_at      TEXT,
    served_by      INTEGER REFERENCES users(id)
);
"""


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def today_iso():
    return datetime.now().date().isoformat()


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
    """REFINED: escape LIKE wildcards so a search for '%' or '_' is literal."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def redirect_back(fallback="home"):
    """REFINED: only follow the Referer if it points back to this site."""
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


def humanize_since(iso_string):
    """Turn an ISO timestamp into a short 'how long ago' label."""
    try:
        then = datetime.fromisoformat(iso_string)
    except (TypeError, ValueError):
        return "—"
    seconds = max(0, (datetime.now() - then).total_seconds())
    if seconds < 60:
        return "just now"
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes} min"
    hours = minutes // 60
    if hours < 24:
        return f"{hours} hr {minutes % 60} min"
    return f"{hours // 24} day(s)"


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token}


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
            "SELECT id, username, full_name, role FROM users WHERE id=?", (uid,)
        ).fetchone()
        if user is None:
            session.clear()
        else:
            session.update(
                username=user["username"],
                full_name=user["full_name"],
                role=user["role"],
            )


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # REFINED: don't let browsers/proxies cache pages with personal data.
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
            "SELECT available_copies FROM books WHERE id=?", (book_id,)
        ).fetchone()
        if not stock or stock["available_copies"] < 1:
            break
        # REFINED: reuse the shared helper instead of a duplicated query.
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
        expiry = (datetime.now() + timedelta(hours=RESERVATION_HOLD_HOURS)
                  ).isoformat(timespec="seconds")
        db.execute(
            "UPDATE reservations SET status='ready',ready_at=?,expires_at=? "
            "WHERE id=? AND status='pending'", (ready, expiry, candidate["id"])
        )
        allocated.append(candidate["id"])
    return allocated


def refresh_reservations(db):
    """Expire holds, return their copies to stock, then allocate in FCFS order."""
    expired = db.execute(
        "SELECT id,book_id FROM reservations WHERE status='ready' "
        "AND expires_at IS NOT NULL AND expires_at<=?", (now_iso(),)
    ).fetchall()
    affected = set()
    for item in expired:
        # REFINED: only restore the copy if *this* call expired the hold, so two
        # concurrent refreshes can never return the same copy to stock twice.
        changed = db.execute(
            "UPDATE reservations SET status='expired' "
            "WHERE id=? AND status='ready'", (item["id"],))
        if changed.rowcount == 1:
            db.execute(
                "UPDATE books SET available_copies=MIN(total_copies,available_copies+1) "
                "WHERE id=?", (item["book_id"],)
            )
            affected.add(item["book_id"])
    pending_ids = {r["book_id"] for r in db.execute(
        "SELECT DISTINCT book_id FROM reservations WHERE status='pending'"
    )}
    for book_id in pending_ids | affected:
        allocate_reservations(db, book_id)


def run_maintenance(db):
    """REFINED: run overdue/expiry housekeeping inside one write transaction.

    Previously GET handlers did these writes in an implicit deferred
    transaction, which could race with other requests.
    """
    try:
        db.execute("BEGIN IMMEDIATE")
        refresh_overdue(db)
        refresh_reservations(db)
        db.commit()
    except Exception:
        db.rollback()
        raise


def annotate_queue(db, waiting):
    """REFINED: compute queue positions, ETAs and wait reasons in one pass.

    `waiting` must be ordered by (created_at, id). This replaces the old
    queue_position() helper, which ran 2 extra queries per row (N+1) and also
    counted *ready* reservations as "ahead" of a borrower even though a ready
    hold has already taken its copy out of stock and blocks nobody.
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


def init_db():
    """Create tables and seed demo data on first run."""
    conn = sqlite3.connect(DATABASE)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(SCHEMA)
        reservation_columns = {row["name"] for row in conn.execute(
            "PRAGMA table_info(reservations)")}
        if "ready_at" not in reservation_columns:
            conn.execute("ALTER TABLE reservations ADD COLUMN ready_at TEXT")
        if "expires_at" not in reservation_columns:
            conn.execute("ALTER TABLE reservations ADD COLUMN expires_at TEXT")
        conn.executescript("""
            CREATE INDEX IF NOT EXISTS idx_queue_waiting_order
                ON queue_entries(status, action, created_at, id);
            CREATE INDEX IF NOT EXISTS idx_queue_user_book
                ON queue_entries(user_id, book_id, action, status);
            CREATE INDEX IF NOT EXISTS idx_reservations_book_order
                ON reservations(book_id, status, created_at, id);
            CREATE INDEX IF NOT EXISTS idx_transactions_user_book_status
                ON transactions(user_id, book_id, status);
        """)

        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            users = [
                ("admin", generate_password_hash("admin123"),
                 "System Administrator", None, "admin@library.edu", "admin"),
                ("librarian", generate_password_hash("lib123"),
                 "Maria Santos", None, "librarian@library.edu", "librarian"),
                ("juan", generate_password_hash("student123"),
                 "Juan Dela Cruz", "2021-00123", "juan@uni.edu", "student"),
                ("ana", generate_password_hash("student123"),
                 "Ana Reyes", "2021-00456", "ana@uni.edu", "student"),
            ]
            conn.executemany(
                "INSERT INTO users(username, password_hash, full_name, student_id, email, role) "
                "VALUES (?,?,?,?,?,?)", users)

        if conn.execute("SELECT COUNT(*) FROM books").fetchone()[0] == 0:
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
                "INSERT INTO books(isbn, title, author, category, total_copies, available_copies) "
                "VALUES (?,?,?,?,?,?)", books)

        conn.commit()
    finally:
        conn.close()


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
# Login throttling helpers
# --------------------------------------------------------------------------
def _login_key(username):
    # REFINED: key on client + username so one attacker cannot lock a real
    # user out of their own account from a different address.
    return (request.remote_addr or "?", username.lower())


def _login_rate_limited(key):
    now = time.time()
    cutoff = now - LOGIN_WINDOW_SECONDS
    # REFINED: prune stale keys so the dict cannot grow without bound.
    if len(_login_attempts) > 5000:
        for k in [k for k, v in _login_attempts.items()
                  if not v or v[-1] <= cutoff]:
            _login_attempts.pop(k, None)
    attempts = [t for t in _login_attempts.get(key, []) if t > cutoff]
    if attempts:
        _login_attempts[key] = attempts
    else:
        _login_attempts.pop(key, None)
    return len(attempts) >= LOGIN_MAX_ATTEMPTS


def _record_login_attempt(key):
    _login_attempts.setdefault(key, []).append(time.time())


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
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        full_name = request.form.get("full_name", "").strip()
        student_id = request.form.get("student_id", "").strip() or None
        email = request.form.get("email", "").strip().lower() or None

        db = get_db()
        if not username or not password or not full_name:
            flash("Username, password and full name are required.", "error")
        elif not (3 <= len(username) <= 30 and username.isascii() and username.isalpha()):
            flash("Username must be 3–30 letters only. Numbers, spaces and symbols are not allowed.", "error")
        elif not (8 <= len(password) <= 128):
            flash("Password must be 8–128 characters.", "error")
        elif len(full_name) > 100:
            flash("Full name is too long.", "error")
        elif student_id and len(student_id) > 30:
            flash("Student ID is too long.", "error")
        elif email and (len(email) > 254 or not EMAIL_RE.match(email)):
            flash("Enter a valid email address.", "error")
        # REFINED: usernames/emails are compared case-insensitively.
        elif db.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)",
                        (username,)).fetchone():
            flash("That username is already taken.", "error")
        elif email and db.execute("SELECT 1 FROM users WHERE lower(email)=?",
                                  (email,)).fetchone():
            flash("That email address is already registered.", "error")
        elif student_id and db.execute("SELECT 1 FROM users WHERE student_id=?",
                                       (student_id,)).fetchone():
            flash("That student ID is already registered.", "error")
        else:
            try:
                db.execute(
                    "INSERT INTO users(username, password_hash, full_name, student_id, email, role) "
                    "VALUES (?,?,?,?,?,'student')",
                    (username, generate_password_hash(password),
                     full_name, student_id, email))
                db.commit()
            except sqlite3.IntegrityError:
                # REFINED: two simultaneous sign-ups used to cause a 500.
                db.rollback()
                flash("That username, email or student ID is already registered.", "error")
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
        key = _login_key(username)
        if _login_rate_limited(key):
            flash("Too many login attempts. Please wait a few minutes.", "error")
            return render_template("login.html")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?",
                          (username,)).fetchone()
        # REFINED: always do one hash check so response time does not reveal
        # whether the username exists.
        hash_to_check = user["password_hash"] if user else _DUMMY_HASH
        valid = check_password_hash(hash_to_check, password)
        if user and valid:
            _login_attempts.pop(key, None)
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]
            flash(f"Welcome back, {user['full_name']}!", "success")
            return redirect(url_for("home"))
        _record_login_attempt(key)
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Book catalogue
# --------------------------------------------------------------------------
@app.route("/books")
@login_required
def books():
    query = request.args.get("q", "").strip()[:100]
    db = get_db()
    sql = """
        SELECT b.*,
               (SELECT COUNT(*) FROM reservations r
                WHERE r.book_id = b.id AND r.status IN ('pending','ready')
               ) AS pending_reservations
        FROM books b
    """
    params = []
    if query:
        sql += (" WHERE b.title LIKE ? ESCAPE '\\' OR b.author LIKE ? ESCAPE '\\' "
                "OR b.isbn LIKE ? ESCAPE '\\' OR b.category LIKE ? ESCAPE '\\'")
        like = like_pattern(query)
        params = [like, like, like, like]
    sql += " ORDER BY b.title"
    rows = db.execute(sql, params).fetchall()
    return render_template("books.html", books=rows, q=query)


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
@role_required("student")  # REFINED: enforce server-side what the UI already implies.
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
        if active_loan_exists(db, uid, book_id):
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
            # REFINED: read back the row we just inserted via lastrowid.
            status = db.execute(
                "SELECT status FROM reservations WHERE id=?", (cur.lastrowid,)
            ).fetchone()["status"]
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
            db.execute(
                "INSERT INTO queue_entries(user_id,book_id,action,status,created_at) "
                "VALUES (?,?,?,'waiting',?)",
                (user_id, book_id, "borrow", now_iso()))
            db.commit()
            flash(f"You joined the borrow queue for “{book['title']}”. "
                  "Reservations are served first.", "success")
            return redirect(url_for("my_queue"))

        transaction_id = request.form.get("transaction_id", type=int)
        tx = db.execute(
            "SELECT * FROM transactions WHERE id=? AND user_id=? "
            "AND status IN ('borrowed','overdue')",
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
        db.execute(
            "INSERT INTO queue_entries(user_id,book_id,transaction_id,action,status,created_at) "
            "VALUES (?,?,?,'return','waiting',?)",
            (user_id, tx["book_id"], transaction_id, now_iso()))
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
        entry = db.execute("SELECT * FROM queue_entries WHERE id=? AND status='waiting'",
                           (entry_id,)).fetchone()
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
            db.commit()
            flash("Queue entry cancelled.", "info")
    except Exception:
        db.rollback()
        raise
    return redirect_back()  # REFINED: no more blind redirect to the Referer header.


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
                           today=today_iso())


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
                           stats=stats, recent=recent, today=today_iso(),
                           queue_filter=queue_filter,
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
        now = datetime.now()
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
        else:
            tx = db.execute(
                """SELECT t.*,b.title FROM transactions t JOIN books b ON b.id=t.book_id
                   WHERE t.id=? AND t.user_id=?""",
                (entry["transaction_id"], entry["user_id"])).fetchone()
            if tx is None or tx["status"] not in ("borrowed", "overdue"):
                db.rollback()
                flash("The linked borrowing record is invalid or already returned.", "error")
                return redirect(url_for("librarian_dashboard"))
            updated = db.execute(
                "UPDATE transactions SET status='returned',return_date=? "
                "WHERE id=? AND user_id=? AND status IN ('borrowed','overdue')",
                (now.date().isoformat(), tx["id"], entry["user_id"]))
            if updated.rowcount != 1:
                db.rollback()
                flash("This return has already been processed.", "error")
                return redirect(url_for("librarian_dashboard"))
            db.execute(
                "UPDATE books SET available_copies=MIN(available_copies+1,total_copies) "
                "WHERE id=?", (tx["book_id"],))
            allocate_reservations(db, tx["book_id"])
            message = f"Return served — “{tx['title']}” is back."
            if next_pending_reservation(db, tx["book_id"]):
                message += (" A pending reservation now has priority for this copy; "
                            "fulfil it before ordinary borrowing.")
        updated = db.execute(
            "UPDATE queue_entries SET status='done',served_at=?,served_by=? "
            "WHERE id=? AND status='waiting'",
            (now.isoformat(timespec="seconds"), session["user_id"], entry_id))
        if updated.rowcount != 1:
            db.rollback()
            flash("Queue entry changed before it could be served.", "error")
            return redirect(url_for("librarian_dashboard"))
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
                   WHERE r.id=?""", (res_id,)).fetchone()  # REFINED: keep b.title
        if res["status"] != "ready":
            db.rollback()
            flash("No copy is available yet. The reservation remains pending.", "error")
            return redirect(url_for("librarian_dashboard"))

        if active_loan_exists(db, res["user_id"], res["book_id"]):
            db.rollback()
            flash("This student already has an active loan for this book.",
                  "error")
            return redirect(url_for("librarian_dashboard"))

        now = datetime.now()
        due = (now + timedelta(days=LOAN_DAYS)).date().isoformat()
        db.execute(
            "INSERT INTO transactions(book_id,user_id,borrow_date,due_date,status) "
            "VALUES (?,?,?,?,'borrowed')",
            (res["book_id"], res["user_id"], now.date().isoformat(), due))
        db.execute("UPDATE reservations SET status='fulfilled' "
                   "WHERE id=? AND status='ready'", (res_id,))
        db.commit()
        flash(f"Reservation fulfilled — {res['title']} issued (due {due}).",
              "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("librarian_dashboard"))


# --------------------------------------------------------------------------
# Admin
# --------------------------------------------------------------------------
def read_book_form():
    """REFINED: one shared parser/validator for add + edit (was duplicated).

    Returns (values, error). Also enforces length limits that were missing.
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
            db.commit()
            flash(f"“{form['title']}” added to the inventory.", "success")
            return redirect(url_for("admin_books"))

    rows = db.execute("SELECT * FROM books ORDER BY title").fetchall()
    return render_template("admin_books.html", books=rows, form=form)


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
            # REFINED: re-read stock inside a write transaction. The old code
            # computed "unavailable" from a row read *before* the update, so a
            # concurrent borrow could push available_copies out of sync.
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
                db.commit()
                flash("Book updated.", "success")
                return redirect(url_for("admin_books"))
        except Exception:
            db.rollback()
            raise

    unavailable = book["total_copies"] - book["available_copies"]
    # REFINED: on a validation error the form keeps what the admin typed.
    return render_template("book_form.html", book=book, form=form,
                           unavailable=unavailable)


@app.post("/admin/books/<int:book_id>/delete")
@role_required("admin")
def admin_book_delete(book_id):
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")  # REFINED: check + delete atomically.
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
            changed = db.execute("UPDATE users SET role=? WHERE id=?",
                                 (role, user_id))
            db.commit()
            # REFINED: don't report success if no such user exists.
            if changed.rowcount:
                flash("User role updated.", "success")
            else:
                flash("User not found.", "error")
        else:
            flash("That role change is not allowed.", "error")
        return redirect(url_for("admin_users"))

    rows = db.execute(
        """SELECT u.*,
                  (SELECT COUNT(*) FROM transactions t
                   WHERE t.user_id = u.id
                     AND t.status IN ('borrowed','overdue')) AS on_loan
           FROM users u ORDER BY u.role, u.full_name""").fetchall()
    return render_template("admin_users.html", users=rows)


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


# REFINED: friendly pages for 405 / 500 instead of Flask's bare defaults.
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
# --------------------------------------------------------------------------
TEMPLATES = {
    "base.html": """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}Library Queue System{% endblock %}</title>
{% block head %}{% endblock %}
<style>
  :root{--bg:#f6f7fb;--card:#fff;--ink:#1f2937;--muted:#6b7280;--line:#e5e7eb;
        --brand:#2563eb;--ok:#059669;--warn:#d97706;--err:#dc2626}
  *{box-sizing:border-box}
  body{margin:0;font-family:system-ui,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink)}
  header{background:#1e293b;color:#fff;padding:12px 24px;display:flex;justify-content:space-between;
         align-items:center;flex-wrap:wrap;gap:12px}
  header a{color:#fff;text-decoration:none}
  header h1{font-size:18px;margin:0}
  nav{display:flex;gap:12px;flex-wrap:wrap;font-size:14px;align-items:center}
  nav a{padding:4px 8px;border-radius:6px}
  nav a:hover{background:rgba(255,255,255,.15)}
  main{max-width:1100px;margin:24px auto;padding:0 16px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:18px;overflow-x:auto}
  h2{margin:0 0 12px;font-size:20px}
  h3{margin:18px 0 8px;font-size:16px}
  table{width:100%;border-collapse:collapse;font-size:14px}
  th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:middle}
  th{background:#f1f5f9;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
  .btn,button{background:var(--brand);color:#fff;border:0;padding:7px 12px;border-radius:6px;
              font-size:13px;cursor:pointer;text-decoration:none;display:inline-block}
  .btn.ghost{background:#e2e8f0;color:#1e293b}
  .btn.danger{background:var(--err)}
  .btn.ok{background:var(--ok)}
  .btn.small{padding:4px 8px;font-size:12px}
  .btn[disabled],button[disabled]{opacity:.5;cursor:not-allowed}
  input,select{padding:8px;border:1px solid var(--line);border-radius:6px;font-size:14px;width:100%}
  label{font-size:13px;font-weight:600;display:block;margin:10px 0 4px}
  .flash{list-style:none;padding:0;margin:0 0 16px}
  .flash li{padding:10px 12px;border-radius:8px;margin-bottom:8px;font-size:14px}
  .flash.success{background:#dcfce7;color:#166534}
  .flash.error{background:#fee2e2;color:#991b1b}
  .flash.info{background:#dbeafe;color:#1e40af}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
  .stat{background:#f8fafc;border:1px solid var(--line);border-radius:10px;padding:14px}
  .stat b{display:block;font-size:26px}
  .stat span{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
  .row form{margin:0}
  .search{display:flex;gap:8px;margin-bottom:14px}
  .muted{color:var(--muted);font-size:13px}
  .tag{font-size:11px;padding:2px 8px;border-radius:999px;background:#e2e8f0;color:#334155;
       text-transform:capitalize;white-space:nowrap}
  .tag.waiting{background:#fef3c7;color:#92400e}
  .tag.done,.tag.returned,.tag.fulfilled{background:#dcfce7;color:#166534}
  .tag.borrowed{background:#dbeafe;color:#1e40af}
  .tag.overdue,.tag.cancelled,.tag.error{background:#fee2e2;color:#991b1b}
  .tag.pending{background:#e0e7ff;color:#3730a3}
  .tag.ready{background:#fef3c7;color:#92400e}
  .tag.expired{background:#fee2e2;color:#991b1b}
</style>
</head>
<body>
<header>
  <h1><a href="{{ url_for('home') }}">📚 Library Queue System</a></h1>
  <nav>
    {% if session.get('user_id') %}
      <a href="{{ url_for('books') }}">Books</a>
      <a href="{{ url_for('my_queue') }}">My Queue</a>
      {% if session.get('role') in ('librarian','admin') %}
        <a href="{{ url_for('librarian_dashboard') }}">Librarian</a>
      {% endif %}
      {% if session.get('role') == 'admin' %}
        <a href="{{ url_for('admin_books') }}">Manage Books</a>
        <a href="{{ url_for('admin_users') }}">Users</a>
      {% endif %}
      <span style="color:#cbd5e1">{{ session.get('full_name') }} ({{ session.get('role') }})</span>
      <form method="post" action="{{ url_for('logout') }}" style="display:inline">
        <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
        <button class="btn small ghost">Logout</button>
      </form>
    {% else %}
      <a href="{{ url_for('login') }}">Login</a>
      <a href="{{ url_for('register') }}">Register</a>
    {% endif %}
  </nav>
</header>
<main>
  {% with msgs = get_flashed_messages(with_categories=true) %}
    {% if msgs %}
      <ul class="flash">
        {% for category, msg in msgs %}<li class="{{ category }}">{{ msg }}</li>{% endfor %}
      </ul>
    {% endif %}
  {% endwith %}
  {% block content %}{% endblock %}
</main>
</body>
</html>
""",

    "login.html": """
{% extends "base.html" %}
{% block content %}
<div class="card" style="max-width:420px;margin:40px auto">
  <h2>Login</h2>
  <form method="post">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <label>Username</label><input name="username" autocomplete="username" required autofocus>
    <label>Password</label><input type="password" name="password" autocomplete="current-password" required>
    <div style="margin-top:16px"><button>Login</button></div>
  </form>
  <p class="muted">Demo accounts: admin/admin123 · librarian/lib123 · juan/student123 · ana/student123</p>
  <p class="muted">No account yet? <a href="{{ url_for('register') }}">Register</a></p>
</div>
{% endblock %}
""",

    "register.html": """
{% extends "base.html" %}
{% block content %}
<div class="card" style="max-width:480px;margin:40px auto">
  <h2>Create a Student Account</h2>
  <form method="post">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <label>Full name *</label><input name="full_name" maxlength="100" required>
    <label>Username *</label><input name="username" minlength="3" maxlength="30" pattern="[A-Za-z]{3,30}" title="Use 3–30 letters only; no numbers or symbols." required>
    <label>Password *</label><input type="password" name="password" minlength="8" maxlength="128" autocomplete="new-password" required>
    <label>Student ID</label><input name="student_id" maxlength="30" placeholder="e.g. 2021-00123">
    <label>Email</label><input type="email" name="email" maxlength="254">
    <div style="margin-top:16px"><button>Register</button></div>
  </form>
  <p class="muted">Already registered? <a href="{{ url_for('login') }}">Log in</a></p>
</div>
{% endblock %}
""",

    "books.html": """
{% extends "base.html" %}
{% block content %}
<div class="card">
  <h2>Search Books</h2>
  <form class="search" method="get">
    <input name="q" value="{{ q or '' }}" maxlength="100"
           placeholder="Search by title, author, ISBN or category">
    <button>Search</button>
  </form>
  <table>
    <thead>
      <tr><th>Title</th><th>Author</th><th>Category</th><th>ISBN</th>
          <th>Availability</th><th>Active holds</th><th></th></tr>
    </thead>
    <tbody>
      {% for b in books %}
      <tr>
        <td><a href="{{ url_for('book_detail', book_id=b.id) }}">{{ b.title }}</a></td>
        <td>{{ b.author }}</td>
        <td>{{ b.category or '—' }}</td>
        <td class="muted">{{ b.isbn or '—' }}</td>
        <td>
          {% if b.available_copies > 0 %}
            <span class="tag done">{{ b.available_copies }} / {{ b.total_copies }} available</span>
          {% else %}
            <span class="tag cancelled">All copies out</span>
          {% endif %}
        </td>
        <td>{{ b.pending_reservations }}</td>
        <td><a class="btn small ghost" href="{{ url_for('book_detail', book_id=b.id) }}">View</a></td>
      </tr>
      {% else %}
      <tr><td colspan="7" class="muted">No books matched your search.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endblock %}
""",

    "book_detail.html": """
{% extends "base.html" %}
{% block content %}
<div class="card">
  <h2>{{ book.title }}</h2>
  <p class="muted">{{ book.author }} · {{ book.category or 'Uncategorised' }}
     · ISBN {{ book.isbn or '—' }}</p>

  <div class="grid">
    <div class="stat"><b>{{ book.available_copies }}/{{ book.total_copies }}</b>
      <span>Copies available</span></div>
    <div class="stat"><b>{{ pending_reservations }}</b><span>Active holds</span></div>
    <div class="stat"><b>{{ queue_len }}</b><span>In borrow queue</span></div>
  </div>

  {% if session.get('role') == 'student' %}
  <div class="row" style="margin-top:18px">
    <form method="post" action="{{ url_for('reserve', book_id=book.id) }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <button class="btn">Reserve this book</button>
    </form>
    <form method="post" action="{{ url_for('queue_join') }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
      <input type="hidden" name="action" value="borrow">
      <input type="hidden" name="book_id" value="{{ book.id }}">
      <button class="btn ok">Join borrow queue</button>
    </form>
    <a class="btn ghost" href="{{ url_for('books') }}">Back to catalogue</a>
  </div>
  <p class="muted">A reservation asks the librarian to hold a copy for you.
     Joining the borrow queue places you in line for the next available copy.
     Reservations are served before ordinary borrowing.</p>
  {% endif %}

  <h3>Borrow queue for this book</h3>
  <table>
    <thead><tr><th>#</th><th>Student</th><th>Joined</th></tr></thead>
    <tbody>
      {% for q in queue %}
      <tr><td>{{ loop.index }}</td><td>{{ q.full_name }}</td>
          <td class="muted">{{ q.created_at }}</td></tr>
      {% else %}
      <tr><td colspan="3" class="muted">Nobody is waiting for this book.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endblock %}
""",

    "my_queue.html": """
{% extends "base.html" %}
{% block content %}
<div class="card">
  <h2>My Position in the Queue</h2>
  <p class="muted">{{ queue_len }} student(s) currently waiting. Borrow requests use a separate first-come-first-served queue for each book. Return requests use one first-come-first-served queue. Reservations take priority over ordinary borrowing for the same book.</p>
  <table>
    <thead><tr><th>Position</th><th>Action</th><th>Book</th><th>Joined</th><th></th></tr></thead>
    <tbody>
      {% for e in my_entries %}
      <tr>
        <td><b>#{{ e.position }}</b><div class="muted">{{ "per book" if e.action == "borrow" else "returns" }}</div><div class="muted">ETA {{ e.eta }}</div></td>
        <td><span class="tag {{ 'borrowed' if e.action == 'borrow' else 'returned' }}">{{ e.action }}</span></td>
        <td>{{ e.title or '—' }}</td>
        <td class="muted">{{ e.created_at }}</td>
        <td>
          <form method="post" action="{{ url_for('queue_cancel', entry_id=e.id) }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <button class="btn small danger">Leave queue</button>
          </form>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="5" class="muted">You are not in the queue right now.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>

<div class="card">
  <h2>My Reservations</h2>
  <table>
    <thead><tr><th>Book</th><th>Author</th><th>Placed</th><th>Status / pickup deadline</th></tr></thead>
    <tbody>
      {% for r in reservations %}
      <tr>
        <td>{{ r.title }}</td>
        <td>{{ r.author }}</td>
        <td class="muted">{{ r.created_at }}</td>
        <td><span class="tag {{ r.status }}">{{ r.status }}</span>{% if r.expires_at and r.status == 'ready' %}<div class="muted">Pickup by {{ r.expires_at }}</div>{% endif %}</td>
      </tr>
      {% else %}
      <tr><td colspan="4" class="muted">You have no reservations.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>

<div class="card">
  <h2>My Borrowed Books</h2>
  <table>
    <thead><tr><th>Book</th><th>Borrowed</th><th>Due</th><th>Status</th><th>Queue</th></tr></thead>
    <tbody>
      {% for t in transactions %}
      <tr>
        <td>{{ t.title }}</td>
        <td class="muted">{{ t.borrow_date }}</td>
        <td class="muted">{{ t.due_date }}</td>
        <td><span class="tag {{ t.status }}">{{ t.status }}</span></td>
        <td>
          {% if t.status in ('borrowed', 'overdue') %}
          <form method="post" action="{{ url_for('queue_join') }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
            <input type="hidden" name="action" value="return">
            <input type="hidden" name="transaction_id" value="{{ t.id }}">
            <button class="btn small">Join return queue</button>
          </form>
          {% else %}
            <span class="muted">Returned {{ t.return_date or '' }}</span>
          {% endif %}
        </td>
      </tr>
      {% else %}
      <tr><td colspan="5" class="muted">You have not borrowed any books yet.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endblock %}
""",

    "librarian.html": """
{% extends "base.html" %}
{% block head %}<meta http-equiv="refresh" content="{{ refresh_seconds }}">{% endblock %}
{% block content %}
<div class="card">
  <h2>Library Overview</h2>
  <div class="grid">
    <div class="stat"><b>{{ stats.titles }}</b><span>Titles</span></div>
    <div class="stat"><b>{{ stats.available }}</b><span>Copies on shelf</span></div>
    <div class="stat"><b>{{ stats.borrowed }}</b><span>Books on loan</span></div>
    <div class="stat"><b>{{ stats.overdue }}</b><span>Overdue</span></div>
    <div class="stat"><b>{{ stats.waiting }}</b><span>In queue</span></div>
    <div class="stat"><b>{{ stats.reservations }}</b><span>Active reservations</span></div>
  </div>
</div>

<div class="card">
  <h2>Queue Monitor</h2>
  <p class="muted">Queue updates every {{ refresh_seconds }} seconds. ETA is an estimate only.</p>
  <div class="row" style="margin:10px 0">
    <a class="btn small {{ 'ok' if queue_filter == 'all' else 'ghost' }}" href="{{ url_for('librarian_dashboard', filter='all') }}">All</a>
    <a class="btn small {{ 'ok' if queue_filter == 'borrow' else 'ghost' }}" href="{{ url_for('librarian_dashboard', filter='borrow') }}">Borrow</a>
    <a class="btn small {{ 'ok' if queue_filter == 'return' else 'ghost' }}" href="{{ url_for('librarian_dashboard', filter='return') }}">Return</a>
  </div>
  <table>
    <thead>
      <tr><th>#</th><th>Student</th><th>Action</th><th>Book</th>
          <th>Waiting</th><th>Est. wait</th><th></th></tr>
    </thead>
    <tbody>
      {% for q in queue %}
      <tr>
        <td><b>#{{ q.position }}</b><div class="muted">{{ "per book" if q.action == "borrow" else "returns" }}</div></td>
        <td>{{ q.full_name }}<div class="muted">{{ q.student_id or '—' }}</div></td>
        <td><span class="tag {{ 'borrowed' if q.action == 'borrow' else 'returned' }}">
            {{ q.action }}</span></td>
        <td>{{ q.title or '—' }}</td>
        <td class="muted">{{ q.waiting_for }}</td>
        <td class="muted">{{ q.eta }}<div>{{ q.waiting_reason }}</div></td>
        <td>
          <div class="row">
            <form method="post" action="{{ url_for('serve_queue', entry_id=q.id) }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small ok">Serve</button>
            </form>
            <form method="post" action="{{ url_for('queue_cancel', entry_id=q.id) }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small danger">Cancel</button>
            </form>
          </div>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="7" class="muted">The queue is empty. 🎉</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>

<div class="card">
  <h2>Active Reservations (waiting / ready for pickup)</h2>
  <table>
    <thead><tr><th>Student</th><th>Book</th><th>Placed</th><th>Status</th><th></th></tr></thead>
    <tbody>
      {% for r in reservations %}
      <tr>
        <td>{{ r.full_name }}<div class="muted">{{ r.student_id or '—' }}</div></td>
        <td>{{ r.title }}</td>
        <td class="muted">{{ r.created_at }}</td>
        <td><span class="tag {{ r.status }}">{{ r.status }}</span>{% if r.expires_at and r.status == 'ready' %}<div class="muted">Pickup by {{ r.expires_at }}</div>{% endif %}</td>
        <td>
          <div class="row">
            <form method="post"
                  action="{{ url_for('handle_reservation', res_id=r.id, decision='fulfill') }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small ok" {{ "disabled" if r.status != "ready" }}>Fulfil &amp; issue</button>
            </form>
            <form method="post"
                  action="{{ url_for('handle_reservation', res_id=r.id, decision='cancel') }}">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small danger">Cancel</button>
            </form>
          </div>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="5" class="muted">No active reservations.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>

<div class="card">
  <h2>Recent Transactions</h2>
  <table>
    <thead><tr><th>Student</th><th>Book</th><th>Borrowed</th><th>Due</th>
               <th>Returned</th><th>Status</th></tr></thead>
    <tbody>
      {% for t in recent %}
      <tr>
        <td>{{ t.full_name }}</td>
        <td>{{ t.title }}</td>
        <td class="muted">{{ t.borrow_date }}</td>
        <td class="muted">{{ t.due_date }}</td>
        <td class="muted">{{ t.return_date or '—' }}</td>
        <td><span class="tag {{ t.status }}">{{ t.status }}</span></td>
      </tr>
      {% else %}
      <tr><td colspan="6" class="muted">No transactions yet.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endblock %}
""",

    "admin_books.html": """
{% extends "base.html" %}
{% block content %}
<div class="card">
  <h2>Add a Book</h2>
  <form method="post">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <div class="grid">
      <div><label>Title *</label><input name="title" maxlength="200" value="{{ form.get('title') or '' }}" required></div>
      <div><label>Author *</label><input name="author" maxlength="200" value="{{ form.get('author') or '' }}" required></div>
      <div><label>ISBN</label><input name="isbn" maxlength="32" value="{{ form.get('isbn') or '' }}"></div>
      <div><label>Category</label><input name="category" maxlength="100" value="{{ form.get('category') or '' }}"></div>
      <div><label>Copies</label>
        <input type="number" name="total_copies" value="{{ form.get('total_copies') or 1 }}" min="1" max="10000"></div>
      <div style="display:flex;align-items:flex-end"><button class="btn">Add book</button></div>
    </div>
  </form>
</div>

<div class="card">
  <h2>Book Inventory</h2>
  <table>
    <thead><tr><th>Title</th><th>Author</th><th>Category</th><th>ISBN</th>
               <th>Available</th><th></th></tr></thead>
    <tbody>
      {% for b in books %}
      <tr>
        <td>{{ b.title }}</td>
        <td>{{ b.author }}</td>
        <td>{{ b.category or '—' }}</td>
        <td class="muted">{{ b.isbn or '—' }}</td>
        <td>{{ b.available_copies }} / {{ b.total_copies }}</td>
        <td>
          <div class="row">
            <a class="btn small ghost"
               href="{{ url_for('admin_book_edit', book_id=b.id) }}">Edit</a>
            <form method="post" action="{{ url_for('admin_book_delete', book_id=b.id) }}"
                  onsubmit="return confirm('Delete this book?');">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <button class="btn small danger">Delete</button>
            </form>
          </div>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="6" class="muted">The inventory is empty.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endblock %}
""",

    "book_form.html": """
{% extends "base.html" %}
{% block content %}
<div class="card" style="max-width:600px">
  <h2>Edit Book</h2>
  <form method="post">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
    <label>Title *</label><input name="title" maxlength="200" value="{{ form.title or '' }}" required>
    <label>Author *</label><input name="author" maxlength="200" value="{{ form.author or '' }}" required>
    <label>ISBN</label><input name="isbn" maxlength="32" value="{{ form.isbn or '' }}">
    <label>Category</label><input name="category" maxlength="100" value="{{ form.category or '' }}">
    <label>Total copies</label>
    <input type="number" name="total_copies" min="1" max="10000" value="{{ form.total_copies or book.total_copies }}">
    <div style="margin-top:16px" class="row">
      <button class="btn">Save changes</button>
      <a class="btn ghost" href="{{ url_for('admin_books') }}">Cancel</a>
    </div>
  </form>
  <p class="muted">Copies currently unavailable (on loan or held): {{ unavailable }}</p>
</div>
{% endblock %}
""",

    "admin_users.html": """
{% extends "base.html" %}
{% block content %}
<div class="card">
  <h2>Users</h2>
  <table>
    <thead><tr><th>Name</th><th>Username</th><th>Student ID</th><th>Email</th>
               <th>On loan</th><th>Role</th></tr></thead>
    <tbody>
      {% for u in users %}
      <tr>
        <td>{{ u.full_name }}</td>
        <td class="muted">{{ u.username }}</td>
        <td class="muted">{{ u.student_id or '—' }}</td>
        <td class="muted">{{ u.email or '—' }}</td>
        <td>{{ u.on_loan }}</td>
        <td>
          {% if u.id == session.get('user_id') %}
            <span class="tag">{{ u.role }}</span>
          {% else %}
            <form method="post" class="row">
    <input type="hidden" name="_csrf_token" value="{{ csrf_token() }}">
              <input type="hidden" name="user_id" value="{{ u.id }}">
              <select name="role" style="width:auto">
                {% for role in ['student', 'librarian', 'admin'] %}
                <option value="{{ role }}" {{ 'selected' if u.role == role }}>{{ role }}</option>
                {% endfor %}
              </select>
              <button class="btn small">Update</button>
            </form>
          {% endif %}
        </td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endblock %}
""",

    "error.html": """
{% extends "base.html" %}
{% block content %}
<div class="card" style="text-align:center;padding:48px">
  <h2>{{ code }}</h2>
  <p class="muted">{{ message }}</p>
  <a class="btn" href="{{ url_for('home') }}">Back to home</a>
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
