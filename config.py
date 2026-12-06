"""Application settings and constants."""

import os
import secrets
from datetime import timedelta, timezone

ON_VERCEL = bool(os.environ.get("VERCEL"))
DATABASE_URL = os.environ.get("DATABASE_URL") or os.environ.get("NEON_DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL is missing. Add your Neon PostgreSQL connection string "
        "to the Vercel project's Environment Variables."
    )

# ---- Library rules --------------------------------------------------------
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

# All dates and times use Philippine time (UTC+08:00), whatever the server's
# clock says. The Philippines has no daylight saving time.
PH_TZ = timezone(timedelta(hours=8), "PHT")

# ---- Accounts -------------------------------------------------------------
DEFAULT_ADMIN_USERNAME = "LibAdmin"
DEFAULT_ADMIN_PASSWORD = "Admin_2O26*"

# Usernames that students may not register (prevents look-alike staff names).
RESERVED_USERNAME_PREFIXES = ("admin", "libadmin", "librarian", "staff", "root",
                              "system")

# Old demo credentials, only used to clean them out of older databases.
LEGACY_DEMO_ACCOUNTS = (
    ("admin", "admin123"),
    ("librarian", "lib123"),
    ("juan", "student123"),
    ("ana", "student123"),
)

PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128

# ---- Login throttling -----------------------------------------------------
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_ATTEMPTS = 3

# ---- Flask ----------------------------------------------------------------
# Never run a public deployment with a guessable development key.
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    if ON_VERCEL:
        raise RuntimeError(
            "SECRET_KEY is missing. Add a long random SECRET_KEY in Vercel "
            "Environment Variables."
        )
    SECRET_KEY = secrets.token_hex(32)

SESSION_COOKIE_SECURE = os.environ.get(
    "COOKIE_SECURE", "1" if ON_VERCEL else "0") == "1"
PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
