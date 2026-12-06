"""Catalogue, reservations, queue, renewals and the student's own page."""

from datetime import datetime, timedelta

from flask import abort, flash, redirect, render_template, request, session, url_for

import config
from core import app
from database import get_db
from helpers import (active_loan_count, active_loan_exists, allocate_reservations,
                     annotate_queue, borrow_block_reason, like_pattern,
                     login_required, next_pending_reservation, notify,
                     notify_staff, now_iso, page_info, redirect_back,
                     refresh_reservations, role_required, run_maintenance,
                     today_iso, unpaid_fines, audit)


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
                      f"{config.RESERVATION_HOLD_HOURS} hours.", "success")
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
        elif tx["renewals"] >= config.MAX_RENEWALS:
            db.rollback()
            flash(f"This loan was already renewed {config.MAX_RENEWALS} time(s).", "error")
        elif next_pending_reservation(db, tx["book_id"]):
            db.rollback()
            flash("Another student has reserved this book, so it can't be renewed.",
                  "error")
        else:
            new_due = (datetime.fromisoformat(tx["due_date"]).date()
                       + timedelta(days=config.LOAN_DAYS)).isoformat()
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
