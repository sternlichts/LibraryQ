"""Library Queue Monitoring and Book Reservation System
Entry point. Run with:  python app.py

Project layout
  app.py            entry point (imports the routes, prepares the database)
  config.py         settings and library rules
  core.py           Flask app, security hooks, error pages
  database.py       PostgreSQL connection + start-up setup
  helpers.py        business logic (fines, reservations, queue, notifications)
  validators.py     registration / password rules
  routes/           auth.py, student.py, librarian.py, admin.py
  database/         schema.sql, indexes.sql, seed_books.sql
  templates/        HTML pages (Jinja2)
  static/css/       style.css
  static/js/        app.js
"""

import os

from core import app  # noqa: F401  (Vercel looks for `app` in this file)
from database import init_db
from routes import admin, auth, librarian, student  # noqa: F401  (registers routes)

init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes"))
