# Library Queue Monitoring and Book Reservation System

Flask + Neon PostgreSQL web application, split by layer.

```
library_app/
├── app.py                 Entry point (imports routes, runs init_db)
├── config.py              Settings and library rules (loan days, fines, limits)
├── core.py                Flask app, security hooks, error pages
├── database.py            PostgreSQL connection wrapper + start-up setup
├── helpers.py             Business logic (fines, reservations, queue, notifications)
├── validators.py          Registration and password rules
├── requirements.txt
│
├── routes/                PYTHON: one file per role
│   ├── auth.py            login, register, password, notifications
│   ├── student.py         catalogue, reserve, queue, renew, My Queue
│   ├── librarian.py       service desk, issue/return, fines, reports
│   └── admin.py           books, users, audit log, waive fines
│
├── templates/             HTML: Jinja2 pages (base.html is the layout)
├── static/
│   ├── css/style.css      CSS: all styling, including the mobile layout
│   └── js/app.js          small browser script (show password, confirm dialogs)
│
└── database/              DATABASE: SQL run automatically at start-up
    ├── schema.sql         table definitions
    ├── indexes.sql        indexes
    └── seed_books.sql     sample books (only when the table is empty)
```

## Run
```
pip install -r requirements.txt
export DATABASE_URL="<Neon PostgreSQL connection string>"
export SECRET_KEY="<long random string>"
export ADMIN_PASSWORD="<strong initial admin password>"
python app.py
```

## Deploy on Vercel
Keep the folder structure as is. `app.py` exposes `app`, and `templates/` and
`static/` sit next to `core.py`, so Flask finds them without extra settings.
Set `DATABASE_URL`, `SECRET_KEY` and `ADMIN_PASSWORD` in the project's
Environment Variables.
