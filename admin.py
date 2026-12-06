"""Administrator pages: books, users, fine waivers and the audit log."""

import secrets

from flask import abort, flash, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash

from core import app
from database import get_db
from helpers import (allocate_reservations, audit, like_pattern, notify,
                     page_info, parse_int, role_required, unpaid_fines)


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
