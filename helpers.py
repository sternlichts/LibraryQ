"""Shared business logic: time, fines, notifications, reservations, queue,
login throttling and access-control decorators."""

import functools
import secrets
import time
from datetime import datetime, timedelta
from urllib.parse import urlparse

from flask import abort, flash, redirect, request, session, url_for

import config
from config import (AVG_SERVICE_MINUTES, DUE_SOON_DAYS, FINE_PER_DAY, LOAN_DAYS,
                    LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS, MAX_ACTIVE_LOANS,
                    MAX_UNPAID_FINE, NOTIFICATION_KEEP_DAYS, PER_PAGE, PH_TZ,
                    RESERVATION_HOLD_HOURS)


# ---- Time -----------------------------------------------------------------
def ph_now():
    """Current Philippine time (UTC+08:00), without tzinfo.

    Matches the "YYYY-MM-DDTHH:MM:SS" text stored in the database so the two
    can be compared directly.
    """
    return datetime.now(PH_TZ).replace(tzinfo=None)


def now_iso():
    return ph_now().isoformat(timespec="seconds")


def today_iso():
    return ph_now().date().isoformat()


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


# ---- Small utilities ------------------------------------------------------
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


def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


# ---- Access-control decorators --------------------------------------------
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


# ---- Fines and borrowing limits -------------------------------------------
def refresh_overdue(db):
    """Flag borrowed books whose due date has passed."""
    db.execute(
        "UPDATE transactions SET status='overdue' "
        "WHERE status='borrowed' AND due_date < ?",
        (today_iso(),),
    )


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
UNPAID_CONDITION = (
    "fine_paid=0 AND fine_waived=0 AND "
    "((return_date IS NOT NULL AND fine_amount>0) "
    " OR (return_date IS NULL AND due_date < ?))"
)


def unpaid_fines(db, user_id):
    """Total of this student's unpaid fines (returned-late and still-overdue)."""
    rows = db.execute(
        "SELECT due_date, return_date, fine_amount, fine_waived FROM transactions "
        "WHERE user_id=? AND " + UNPAID_CONDITION,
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


# ---- Audit log and notifications ------------------------------------------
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


# ---- Reservations ---------------------------------------------------------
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


# ---- Queue ----------------------------------------------------------------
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


# ---- Login throttling (database-backed) -----------------------------------
def client_ip():
    # Vercel overwrites X-Forwarded-For, so its first entry is the real client.
    if config.ON_VERCEL:
        fwd = request.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()[:64]
    return (request.remote_addr or "?")[:64]


def login_attempt_count(db, ip, username):
    """Failed logins from this client for this username in the window.

    Keyed on client + username so one attacker cannot lock a real user out
    of their own account from a different address.
    """
    cutoff = time.time() - LOGIN_WINDOW_SECONDS
    row = db.execute(
        "SELECT COUNT(*) AS c FROM login_attempts "
        "WHERE ip=? AND username=? AND attempted_at>?",
        (ip, username.lower()[:64], cutoff)).fetchone()
    return row["c"]


def login_rate_limited(db, ip, username):
    return login_attempt_count(db, ip, username) >= LOGIN_MAX_ATTEMPTS


def lockout_message():
    minutes = max(1, LOGIN_WINDOW_SECONDS // 60)
    return (f"Too many failed login attempts. Sign-in is locked for "
            f"{minutes} minute(s). Please try again later.")


def record_login_attempt(db, ip, username):
    db.execute("INSERT INTO login_attempts(ip, username, attempted_at) VALUES (?,?,?)",
               (ip, username.lower()[:64], time.time()))


def clear_login_attempts(db, ip, username):
    db.execute("DELETE FROM login_attempts WHERE ip=? AND username=?",
               (ip, username.lower()[:64]))
