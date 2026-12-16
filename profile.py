"""Profile module: view and update permitted profile fields for the authenticated user."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from modules.authentication import login_required, validate_csrf
from modules.database_access import get_db_connection, transaction
from modules.validation import validate_profile_update

profile_bp = Blueprint("profile", __name__)


@profile_bp.route("/profile", methods=["GET", "POST"])
@login_required
def view_profile():
    """Display and optionally update the authenticated user's own profile."""
    user_id = session["user_id"]

    if request.method == "POST":
        if not validate_csrf():
            flash("Invalid or expired form submission. Please try again.", "error")
            return redirect(url_for("profile.view_profile"))

        full_name = request.form.get("full_name", "")
        phone = request.form.get("phone", "")
        validation = validate_profile_update(full_name=full_name, phone=phone)

        if not validation.is_valid:
            first_error = next(iter(validation.errors.values()))
            flash(first_error, "error")
        else:
            clean_name = validation.normalized["full_name"]
            clean_phone = validation.normalized["phone"]
            with transaction() as conn:
                conn.execute(
                    "UPDATE users SET full_name = ?, phone = ? WHERE user_id = ?",
                    (clean_name, clean_phone, user_id),
                )
                conn.execute(
                    """
                    UPDATE profiles
                    SET full_name = ?, phone = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE user_id = ?
                    """,
                    (clean_name, clean_phone, user_id),
                )
            session["full_name"] = clean_name
            flash("Profile updated successfully.", "success")

    conn = get_db_connection()
    try:
        account = conn.execute(
            """
            SELECT u.user_id, u.full_name, u.email, u.phone, u.status, u.role, u.created_at,
                   p.updated_at
            FROM users u
            LEFT JOIN profiles p ON p.user_id = u.user_id
            WHERE u.user_id = ?
            """,
            (user_id,),
        ).fetchone()
    finally:
        conn.close()

    return render_template("profile.html", account=account)
