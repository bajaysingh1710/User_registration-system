"""Administrator module: restricted account list, status management, and audit logging."""

from __future__ import annotations

import logging

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from modules.authentication import admin_required, validate_csrf
from modules.database_access import get_db_connection, transaction

logger = logging.getLogger(__name__)
administrator_bp = Blueprint("administrator", __name__, url_prefix="/admin")

ALLOWED_ADMIN_STATUSES = {"active", "deactivated", "locked", "deleted"}


@administrator_bp.route("", methods=["GET"])
@admin_required
def dashboard():
    """Display a controlled list of registered accounts and recent audit entries."""
    conn = get_db_connection()
    try:
        users = conn.execute(
            """
            SELECT user_id, full_name, email, phone, status, role, failed_attempts, created_at
            FROM users
            ORDER BY user_id ASC
            """
        ).fetchall()
        audit_logs = conn.execute(
            """
            SELECT a.log_id, a.action, a.details, a.created_at,
                   actor.email AS actor_email,
                   target.email AS target_email
            FROM audit_logs a
            LEFT JOIN users actor ON actor.user_id = a.actor_user_id
            LEFT JOIN users target ON target.user_id = a.target_user_id
            ORDER BY a.log_id DESC
            LIMIT 25
            """
        ).fetchall()
    finally:
        conn.close()

    return render_template("admin.html", users=users, audit_logs=audit_logs)


@administrator_bp.route("/users/<int:target_user_id>/status", methods=["POST"])
@admin_required
def update_account_status(target_user_id: int):
    """Activate, deactivate, lock, or mark an account deleted with audit logging."""
    if not validate_csrf():
        flash("Invalid or expired form submission.", "error")
        return redirect(url_for("administrator.dashboard"))

    new_status = request.form.get("status", "").strip().lower()
    if new_status not in ALLOWED_ADMIN_STATUSES:
        flash("Invalid account status requested.", "error")
        return redirect(url_for("administrator.dashboard"))

    actor_id = session["user_id"]
    if target_user_id == actor_id and new_status in {"deactivated", "locked", "deleted"}:
        flash("Administrators cannot deactivate or lock their own active account.", "error")
        return redirect(url_for("administrator.dashboard"))

    with transaction() as conn:
        target = conn.execute(
            "SELECT user_id, status FROM users WHERE user_id = ?",
            (target_user_id,),
        ).fetchone()
        if target is None:
            flash("Account not found.", "error")
            return redirect(url_for("administrator.dashboard"))

        conn.execute(
            "UPDATE users SET status = ?, failed_attempts = 0 WHERE user_id = ?",
            (new_status, target_user_id),
        )
        conn.execute(
            """
            INSERT INTO audit_logs (actor_user_id, target_user_id, action, details)
            VALUES (?, ?, ?, ?)
            """,
            (
                actor_id,
                target_user_id,
                "STATUS_CHANGE",
                f"Changed status from '{target['status']}' to '{new_status}'",
            ),
        )

    logger.info(
        "Admin user_id=%s changed target_user_id=%s status to %s",
        actor_id,
        target_user_id,
        new_status,
    )
    flash(f"Account status updated to {new_status}.", "success")
    return redirect(url_for("administrator.dashboard"))
