"""Database layer: PostgreSQL (Neon) connection wrapper and start-up setup.

The table definitions live in database/schema.sql, the indexes in
database/indexes.sql and the sample books in database/seed_books.sql.
"""

import os
import re
import secrets
import warnings

import psycopg2
from psycopg2.extras import RealDictCursor
from flask import g
from werkzeug.security import check_password_hash, generate_password_hash

import config
from validators import password_problem

SQL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "database")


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
    """One connection per request, stored on Flask's `g`."""
    if "db" not in g:
        g.db = PgConnWrapper(config.DATABASE_URL)
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# --------------------------------------------------------------------------
# Start-up: schema, migrations, seed data
# --------------------------------------------------------------------------
def _run_sql_file(conn, filename):
    """Run every statement in a .sql file (statements end with a semicolon)."""
    with open(os.path.join(SQL_DIR, filename), encoding="utf-8") as fh:
        lines = [ln for ln in fh.read().splitlines()
                 if not ln.strip().startswith("--")]
    for statement in "\n".join(lines).split(";"):
        if statement.strip():
            conn.execute(statement)


def _pg_columns(conn, table_name):
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND table_name = ?",
        (table_name,),
    ).fetchall()
    return {row["column_name"] for row in rows}


# Columns added after the first release. Older databases get them here.
MIGRATIONS = (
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


def purge_demo_accounts(conn):
    """Remove leftover demo users created by older versions of this app.

    A legacy account is only touched if its password is STILL the published
    demo password. If the account has loan history it cannot be deleted, so
    it is demoted to a student and locked with a random password instead.
    """
    for username, password in config.LEGACY_DEMO_ACCOUNTS:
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
    from the defaults in config.py. Once any admin exists this does nothing.
    When the built-in default password is used, the admin must change it at
    first login.
    """
    if conn.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone():
        return
    username = (os.environ.get("ADMIN_USERNAME")
                or config.DEFAULT_ADMIN_USERNAME).strip()
    configured_password = os.environ.get("ADMIN_PASSWORD")
    if config.ON_VERCEL and not configured_password:
        raise RuntimeError(
            "ADMIN_PASSWORD is missing. Set a strong initial administrator "
            "password in Vercel Environment Variables."
        )
    password = configured_password or config.DEFAULT_ADMIN_PASSWORD
    if config.ON_VERCEL:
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


def init_db():
    """Create/migrate the schema, clean legacy demo users and seed books."""
    conn = PgConnWrapper(config.DATABASE_URL)
    try:
        _run_sql_file(conn, "schema.sql")

        for table, column, ddl in MIGRATIONS:
            if column not in _pg_columns(conn, table):
                conn.execute(ddl)
                if (table, column) == ("transactions", "fine_amount"):
                    # One-time backfill: freeze the fine of loans that were
                    # already returned, using the current daily rate.
                    conn.execute(
                        "UPDATE transactions SET fine_amount = "
                        "GREATEST(0, (return_date::date - due_date::date)) "
                        f"* {int(config.FINE_PER_DAY)} WHERE return_date IS NOT NULL"
                    )

        _run_sql_file(conn, "indexes.sql")
        purge_demo_accounts(conn)
        bootstrap_admin(conn)

        if conn.execute("SELECT COUNT(*) AS c FROM books").fetchone()["c"] == 0:
            _run_sql_file(conn, "seed_books.sql")
    finally:
        conn.close()
