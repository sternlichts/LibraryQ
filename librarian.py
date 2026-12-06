"""Service desk, walk-in issue/return, fines and reports (librarian + admin)."""

import csv
import io
from datetime import timedelta

from flask import Response, abort, flash, redirect, render_template, request, session, url_for

import config
from core import app
from database import get_db
from helpers import (UNPAID_CONDITION, active_loan_exists, allocate_reservations,
                     annotate_queue, audit, borrow_block_reason, complete_return,
                     fine_for, like_pattern, loan_fine, next_pending_reservation,
                     notify, now_iso, ph_now, refresh_reservations, role_required,
                     run_maintenance, today_iso)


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
                           refresh_seconds=config.DASHBOARD_REFRESH_SECONDS)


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
            due_date = (now + timedelta(days=config.LOAN_DAYS)).date().isoformat()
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
        due = (now + timedelta(days=config.LOAN_DAYS)).date().isoformat()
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
        due = (now + timedelta(days=config.LOAN_DAYS)).date().isoformat()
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
        "WHERE " + UNPAID_CONDITION, (today_iso(),)).fetchall())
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
              r["due_date"], fine_for(r["due_date"]) // config.FINE_PER_DAY,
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
