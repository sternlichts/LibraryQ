"""
Library Queue Monitoring and Book Reservation System
----------------------------------------------------
A single-file Flask + Supabase (Postgres) web application.

Run:
    pip install flask psycopg2-binary python-dotenv
    # .env:
    #   DATABASE_URL=postgresql://postgres.[ref]:[pw]@aws-0-[region].pooler.supabase.com:6543/postgres?sslmode=require
    #   SECRET_KEY=some-long-random-string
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
import secrets
import time
from datetime import datetime, timedelta

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from jinja2 import DictLoader
from werkzeug.security import check_password_hash, generate_password_hash

import psycopg2
import psycopg2.extras

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL is not set. Add your Supabase connection string "
        "to .env locally, or to Vercel Environment Variables."
    )

LOAN_DAYS = 14
AVG_SERVICE_MINUTES = 2

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or "development-only-change-this-key",
    SESSION_COOKIE_NAME="lqs_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)
app.secret_key = app.config["SECRET_KEY"]
RESERVATION_HOLD_HOURS = 48
DASHBOARD_REFRESH_SECONDS = 15

LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_ATTEMPTS = 5
_login_attempts = {}


# --------------------------------------------------------------------------
# Database helpers (Postgres via psycopg2)
# --------------------------------------------------------------------------
def _q(sql):
    """Convert SQLite-style '?' placeholders to psycopg2 '%s'."""
    return sql.replace("?", "%s")


class _Cursor:
    def __init__(self, cur):
        self._cur = cur
    def execute(self, sql, params=None):
        self._cur.execute(_q(sql), params)
    def executemany(self, sql, seq):
        self._cur.executemany(_q(sql), seq)
    def fetchone(self):
        return self._cur.fetchone()
    def fetchall(self):
        return self._cur.fetchall()
    @property
    def rowcount(self):
        return self._cur.rowcount
    def close(self):
        self._cur.close()


class _Conn:
    """Thin adapter so existing db.execute(...) calls keep working."""
    def __init__(self, conn):
        self._conn = conn
    def execute(self, sql, params=None):
        cur = self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute(_q(sql), params)
        return _Cursor(cur)
    def executemany(self, sql, seq):
        cur = self._conn.cursor()
        cur.executemany(_q(sql), seq)
        return _Cursor(cur)
    def commit(self):
        self._conn.commit()
    def rollback(self):
        self._conn.rollback()
    def close(self):
        self._conn.close()


def get_db():
    if "db" not in g:
        raw = psycopg2.connect(DATABASE_URL, connect_timeout=10)
        raw.autocommit = False
        g.db = _Conn(raw)
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            SERIAL PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name     TEXT NOT NULL,
    student_id    TEXT UNIQUE,
    email         TEXT UNIQUE,
    role          TEXT NOT NULL DEFAULT 'student'
                  CHECK (role IN ('student','librarian','admin'))
);

CREATE TABLE IF NOT EXISTS books (
    id               SERIAL PRIMARY KEY,
    isbn             TEXT,
    title            TEXT NOT NULL,
    author           TEXT NOT NULL,
    category         TEXT,
    total_copies     INTEGER NOT NULL DEFAULT 1 CHECK (total_copies >= 1),
    available_copies INTEGER NOT NULL DEFAULT 1
                     CHECK (available_copies >= 0 AND available_copies <= total_copies)
);

CREATE TABLE IF NOT EXISTS transactions (
    id          SERIAL PRIMARY KEY,
    book_id     INTEGER NOT NULL REFERENCES books(id),
    user_id     INTEGER NOT NULL REFERENCES users(id),
    borrow_date TEXT NOT NULL,
    due_date    TEXT NOT NULL,
    return_date TEXT,
    status      TEXT NOT NULL DEFAULT 'borrowed'
                CHECK (status IN ('borrowed','returned','overdue'))
);

CREATE TABLE IF NOT EXISTS reservations (
    id         SERIAL PRIMARY KEY,
    book_id    INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status     TEXT NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending','ready','fulfilled','cancelled','expired')),
    created_at TEXT NOT NULL,
    ready_at   TEXT,
    expires_at TEXT
);

CREATE TABLE IF NOT EXISTS queue_entries (
    id             SERIAL PRIMARY KEY,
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

CREATE INDEX IF NOT EXISTS idx_queue_waiting_order
    ON queue_entries(status, action, created_at, id);
CREATE INDEX IF NOT EXISTS idx_queue_user_book
    ON queue_entries(user_id, book_id, action, status);
CREATE INDEX IF NOT EXISTS idx_reservations_book_order
    ON reservations(book_id, status, created_at, id);
CREATE INDEX IF NOT EXISTS idx_transactions_user_book_status
    ON transactions(user_id, book_id, status);
"""


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def today_iso():
    return datetime.now().date().isoformat()


def parse_int(value, default=None, min_val=None, max_val=None):
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    if min_val is not None and n < min_val:
        return default
    if max_val is not None and n > max_val:
        return default
    return n


def refresh_overdue(db):
    db.execute(
        "UPDATE transactions SET status='overdue' "
        "WHERE status='borrowed' AND due_date < ?",
        (today_iso(),),
    )


def humanize_since(iso_string):
    try:
        then = datetime.fromisoformat(iso_string)
    except (TypeError, ValueError):
        return "—"
    seconds = (datetime.now() - then).total_seconds()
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
    return response


def active_loan_exists(db, user_id, book_id):
    return db.execute(
        "SELECT 1 FROM transactions WHERE user_id=? AND book_id=? "
        "AND status IN ('borrowed','overdue') LIMIT 1", (user_id, book_id)
    ).fetchone() is not None


def allocate_reservations(db, book_id):
    allocated = []
    while True:
        stock = db.execute(
            "SELECT available_copies FROM books WHERE id=?", (book_id,)
        ).fetchone()
        if not stock or stock["available_copies"] < 1:
            break
        candidate = db.execute(
            """SELECT r.* FROM reservations r
               WHERE r.book_id=? AND r.status='pending'
                 AND NOT EXISTS (
                   SELECT 1 FROM transactions t
                   WHERE t.user_id=r.user_id AND t.book_id=r.book_id
                     AND t.status IN ('borrowed','overdue'))
               ORDER BY r.created_at,r.id LIMIT 1""", (book_id,)
        ).fetchone()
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
    expired = db.execute(
        "SELECT id,book_id FROM reservations WHERE status='ready' "
        "AND expires_at IS NOT NULL AND expires_at<=?", (now_iso(),)
    ).fetchall()
    affected = set()
    for item in expired:
        db.execute("UPDATE reservations SET status='expired' WHERE id=?",
                   (item["id"],))
        # Postgres: LEAST, not MIN (MIN is aggregate-only in PG)
        db.execute(
            "UPDATE books SET available_copies=LEAST(total_copies,available_copies+1) "
            "WHERE id=?", (item["book_id"],)
        )
        affected.add(item["book_id"])
    pending_ids = {r["book_id"] for r in db.execute(
        "SELECT DISTINCT book_id FROM reservations WHERE status='pending'"
    )}
    for book_id in pending_ids | affected:
        allocate_reservations(db, book_id)


def init_db():
    conn = psycopg2.connect(DATABASE_URL, connect_timeout=10)
    conn.autocommit = True
    try:
        with conn.cursor() as cur:
            for stmt in (s.strip() for s in SCHEMA.split(";") if s.strip()):
                cur.execute(stmt)

            cur.execute("SELECT COUNT(*) FROM users")
            if cur.fetchone()[0] == 0:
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
                for u in users:
                    cur.execute(
                        "INSERT INTO users(username, password_hash, full_name, "
                        "student_id, email, role) VALUES (%s,%s,%s,%s,%s,%s) "
                        "ON CONFLICT (username) DO NOTHING", u)

            cur.execute("SELECT COUNT(*) FROM books")
            if cur.fetchone()[0] == 0:
                books = [
                    ("978-0132350884", "Clean Code", "Robert C. Martin",
                     "Computer Science", 3, 3),
                    ("978-0134685991", "Effective Java", "Joshua Bloch",
                     "Computer Science", 2, 2),
                    ("978-0062316097", "Sapiens", "Yuval Noah Harari",
                     "History", 4, 4),
                    ("978-0143127741", "The Body Keeps the Score",
                     "Bessel van der Kolk", "Psychology", 2, 2),
                    ("978-1501139154", "Educated", "Tara Westover",
                     "Biography", 1, 1),
                    ("978-0321563842", "The C Programming Language",
                     "Brian W. Kernighan", "Computer Science", 3, 3),
                    ("978-0061120084", "To Kill a Mockingbird", "Harper Lee",
                     "Fiction", 5, 5),
                ]
                for b in books:
                    cur.execute(
                        "INSERT INTO books(isbn, title, author, category, "
                        "total_copies, available_copies) "
                        "VALUES (%s,%s,%s,%s,%s,%s)", b)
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
# Login throttling
# --------------------------------------------------------------------------
def _login_rate_limited(username):
    now = time.time()
    cutoff = now - LOGIN_WINDOW_SECONDS
    attempts = [t for t in _login_attempts.get(username, []) if t > cutoff]
    _login_attempts[username] = attempts
    return len(attempts) >= LOGIN_MAX_ATTEMPTS


def _record_login_attempt(username):
    _login_attempts.setdefault(username, []).append(time.time())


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
        email = request.form.get("email", "").strip() or None

        db = get_db()
        if not username or not password or not full_name:
            flash("Username, password and full name are required.", "error")
        elif not (3 <= len(username) <= 30 and username.isascii() and username.isalpha()):
            flash("Username must be 3–30 letters only. Numbers, spaces and symbols are not allowed.", "error")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
        elif len(full_name) > 100:
            flash("Full name is too long.", "error")
        elif email and (len(email) > 254 or "@" not in email):
            flash("Enter a valid email address.", "error")
        elif db.execute("SELECT 1 FROM users WHERE username=?",
                        (username,)).fetchone():
            flash("That username is already taken.", "error")
        elif email and db.execute("SELECT 1 FROM users WHERE email=?",
                                  (email,)).fetchone():
            flash("That email address is already registered.", "error")
        elif student_id and db.execute("SELECT 1 FROM users WHERE student_id=?",
                                       (student_id,)).fetchone():
            flash("That student ID is already registered.", "error")
        else:
            db.execute(
                "INSERT INTO users(username, password_hash, full_name, student_id, email, role) "
                "VALUES (?,?,?,?,?,'student')",
                (username, generate_password_hash(password),
                 full_name, student_id, email))
            db.commit()
            flash("Account created. You may now log in.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if _login_rate_limited(username):
            flash("Too many login attempts. Please wait a few minutes.", "error")
            return render_template("login.html")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?",
                          (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            _login_attempts.pop(username, None)
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]
            flash(f"Welcome back, {user['full_name']}!", "success")
            return redirect(url_for("home"))
        _record_login_attempt(username)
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
    query = request.args.get("q", "").strip()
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
        # Postgres: ILIKE (case-insensitive), LIKE is case-sensitive
        sql += (" WHERE b.title ILIKE ? OR b.author ILIKE ? "
                "OR b.isbn ILIKE ? OR b.category ILIKE ?")
        like = f"%{query}%"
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
    is_staff = session.get("role") in ("librarian", "admin")
    queue = []
    for i, row in enumerate(waiting, 1):
        item = dict(row)
        if not is_staff:
            item["full_name"] = f"Student #{i}"
        queue.append(item)
    return render_template("book_detail.html", book=book,
                           pending_reservations=pending, queue=queue,
                           queue_len=len(queue))


def queue_position(db, entry):
    if entry["action"] == "borrow":
        ahead = db.execute(
            """SELECT COUNT(*) AS c FROM queue_entries
               WHERE status='waiting' AND action='borrow' AND book_id=?
                 AND (created_at<? OR (created_at=? AND id<?))""",
            (entry["book_id"], entry["created_at"], entry["created_at"], entry["id"])
        ).fetchone()["c"]
        reservations = db.execute(
            "SELECT COUNT(*) AS c FROM reservations WHERE book_id=? "
            "AND status IN ('pending','ready')", (entry["book_id"],)
        ).fetchone()["c"]
        return ahead + 1, reservations
    ahead = db.execute(
        """SELECT COUNT(*) AS c FROM queue_entries
           WHERE status='waiting' AND action='return'
             AND (created_at<? OR (created_at=? AND id<?))""",
        (entry["created_at"], entry["created_at"], entry["id"])
    ).fetchone()["c"]
    return ahead + 1, 0


def next_pending_reservation(db, book_id):
    return db.execute(
        """SELECT r.* FROM reservations r
           WHERE r.book_id=? AND r.status='pending'
             AND NOT EXISTS (
               SELECT 1 FROM transactions t WHERE t.user_id=r.user_id
               AND t.book_id=r.book_id AND t.status IN ('borrowed','overdue'))
           ORDER BY r.created_at,r.id LIMIT 1""", (book_id,)
    ).fetchone()


@app.post("/books/<int:book_id>/reserve")
@login_required
def reserve(book_id):
    db = get_db()
    book = db.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
    if book is None:
        abort(404)
    uid = session["user_id"]
    try:
        # NOTE: no BEGIN IMMEDIATE — psycopg2 already opens a transaction.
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
            db.execute(
                "INSERT INTO reservations(book_id,user_id,status,created_at) "
                "VALUES (?,?,'pending',?)", (book_id, uid, now_iso())
            )
            allocate_reservations(db, book_id)
            status = db.execute(
                "SELECT status FROM reservations WHERE book_id=? AND user_id=? "
                "ORDER BY id DESC LIMIT 1", (book_id, uid)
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
@login_required
def queue_join():
    db = get_db()
    action = request.form.get("action")
    if action not in ("borrow", "return"):
        flash("Invalid queue action.", "error")
        return redirect(url_for("books"))
    user_id = session["user_id"]
    try:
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
    return redirect(request.referrer or url_for("home"))


@app.route("/my/queue")
@login_required
def my_queue():
    db = get_db()
    refresh_overdue(db)
    refresh_reservations(db)
    db.commit()
    waiting = db.execute(
        """SELECT q.*, b.title FROM queue_entries q LEFT JOIN books b ON b.id=q.book_id
           WHERE q.status='waiting' ORDER BY q.created_at,q.id""").fetchall()
    my_entries = []
    for row in waiting:
        if row["user_id"] == session["user_id"]:
            item = dict(row)
            item["position"], reservations_ahead = queue_position(db, row)
            item["reservations_ahead"] = reservations_ahead
            item["eta"] = (
                f"~{((item['position'] - 1) + reservations_ahead) * AVG_SERVICE_MINUTES} min"
            )
            my_entries.append(item)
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
    refresh_overdue(db)
    refresh_reservations(db)
    db.commit()
    queue_filter = request.args.get("filter", "all")
    if queue_filter not in ("all", "borrow", "return"):
        queue_filter = "all"
    waiting = db.execute(
        """SELECT q.*,u.full_name,u.student_id,b.title FROM queue_entries q
           JOIN users u ON u.id=q.user_id LEFT JOIN books b ON b.id=q.book_id
           WHERE q.status='waiting' ORDER BY q.created_at,q.id""").fetchall()
    queue = []
    for row in waiting:
        if queue_filter != "all" and row["action"] != queue_filter:
            continue
        item = dict(row)
        item["position"], reservations_ahead = queue_position(db, row)
        item["reservations_ahead"] = reservations_ahead
        item["waiting_for"] = humanize_since(row["created_at"])
        item["eta"] = (
            f"~{((item['position'] - 1) + reservations_ahead) * AVG_SERVICE_MINUTES} min"
        )
        item["blocked_by_reservation"] = (row["action"] == "borrow"
                                          and reservations_ahead > 0)
        if item["blocked_by_reservation"]:
            item["waiting_reason"] = f"{reservations_ahead} reservation(s) have priority"
        elif row["action"] == "borrow":
            stock = db.execute(
                "SELECT available_copies FROM books WHERE id=?",
                (row["book_id"],)).fetchone()
            item["waiting_reason"] = (
                "Waiting for an available copy"
                if not stock or stock["available_copies"] < 1
                else "Ready for librarian"
            )
        else:
            item["waiting_reason"] = "Waiting for return processing"
        queue.append(item)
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
            reservation = next_pending_reservation(db, book["id"])
            if reservation:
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
        elif entry["action"] == "return":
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
            # Postgres: LEAST
            db.execute(
                "UPDATE books SET available_copies=LEAST(available_copies+1,total_copies) "
                "WHERE id=?", (tx["book_id"],))
            allocate_reservations(db, tx["book_id"])
            reservation = next_pending_reservation(db, tx["book_id"])
            message = f"Return served — “{tx['title']}” is back."
            if reservation:
                message += (" A pending reservation now has priority for this copy; "
                            "fulfil it before ordinary borrowing.")
        else:
            db.rollback()
            abort(400)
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
                # Postgres: LEAST
                db.execute(
                    "UPDATE books SET available_copies=LEAST(total_copies,available_copies+1) "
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
            res = db.execute("SELECT * FROM reservations WHERE id=?",
                             (res_id,)).fetchone()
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
        allocate_reservations(db, res["book_id"])
        db.commit()
        flash(f"Reservation fulfilled — {res['title']} issued (due {due}).",
              "success")
    except Exception:
        db.rollback()
        raise
    return redirect(url_for("librarian_dashboard"))


@app.route("/admin/books", methods=["GET", "POST"])
@role_required("admin")
def admin_books():
    db = get_db()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        author = request.form.get("author", "").strip()
        isbn = request.form.get("isbn", "").strip() or None
        category = request.form.get("category", "").strip() or None
        copies = parse_int(request.form.get("total_copies", "1"),
                           default=None, min_val=1, max_val=10000)

        if not title or not author:
            flash("Title and author are required.", "error")
        elif copies is None:
            flash("Copies must be a whole number from 1 to 10,000.", "error")
        else:
            db.execute(
                "INSERT INTO books(isbn, title, author, category, total_copies, "
                "available_copies) VALUES (?,?,?,?,?,?)",
                (isbn, title, author, category, copies, copies))
            db.commit()
            flash(f"“{title}” added to the inventory.", "success")
            return redirect(url_for("admin_books"))

    rows = db.execute("SELECT * FROM books ORDER BY title").fetchall()
    return render_template("admin_books.html", books=rows)


@app.route("/admin/books/<int:book_id>/edit", methods=["GET", "POST"])
@role_required("admin")
def admin_book_edit(book_id):
    db = get_db()
    book = db.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
    if book is None:
        abort(404)

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        author = request.form.get("author", "").strip()
        isbn = request.form.get("isbn", "").strip() or None
        category = request.form.get("category", "").strip() or None
        copies = parse_int(request.form.get("total_copies", "1"),
                           default=None, min_val=1, max_val=10000)

        unavailable = book["total_copies"] - book["available_copies"]
        if not title or not author:
            flash("Title and author are required.", "error")
        elif copies is None:
            flash("Copies must be a whole number from 1 to 10,000.", "error")
        elif copies < unavailable:
            flash(f"{unavailable} copy(ies) are currently unavailable (on loan "
                  f"or held); total copies cannot be lower than that.", "error")
        else:
            new_available = copies - unavailable
            db.execute(
                "UPDATE books SET isbn=?, title=?, author=?, category=?, "
                "total_copies=?, available_copies=? WHERE id=?",
                (isbn, title, author, category, copies, new_available, book_id))
            allocate_reservations(db, book_id)
            db.commit()
            flash("Book updated.", "success")
            return redirect(url_for("admin_books"))

    return render_template("book_form.html", book=book)


@app.post("/admin/books/<int:book_id>/delete")
@role_required("admin")
def admin_book_delete(book_id):
    db = get_db()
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
        flash("This book has transaction history, active holds or queued "
              "requests and cannot be deleted. Edit it instead.", "error")
    else:
        db.execute("DELETE FROM books WHERE id=?", (book_id,))
        db.commit()
        flash("Book removed from the inventory.", "info")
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
            db.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
            db.commit()
            flash("User role updated.", "success")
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


# --------------------------------------------------------------------------
# Templates (identical to what you posted — no DB-specific changes needed)
# --------------------------------------------------------------------------
TEMPLATES = {
    # ... (unchanged from your version — kept identical to your code) ...
}

# (Templates are exactly what you posted — they don't need changes.)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes"))
