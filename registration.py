"""Registration module: RegistrationService and /register route."""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass

from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from werkzeug.security import generate_password_hash

from modules.authentication import is_rate_limited, validate_csrf
from modules.database_access import transaction
from modules.notification import send_verification_notice
from modules.validation import PASSWORD_POLICY_DESCRIPTION, validate_registration_input

logger = logging.getLogger(__name__)
registration_bp = Blueprint("registration", __name__)


@dataclass
class RegistrationOutcome:
    success: bool
    user_id: int | None = None
    errors: dict[str, str] | None = None
    general_error: str | None = None


class RegistrationService:
    """Coordinates validation, duplicate checking, password hashing, and persistence."""

    @staticmethod
    def register_user(
        full_name: str | None,
        email: str | None,
        phone: str | None,
        password: str | None,
        confirm_password: str | None,
        initial_status: str = "active",
    ) -> RegistrationOutcome:
        validation = validate_registration_input(
            full_name=full_name,
            email=email,
            phone=phone,
            password=password,
            confirm_password=confirm_password,
        )
        if not validation.is_valid:
            return RegistrationOutcome(success=False, errors=validation.errors)

        clean_name = validation.normalized["full_name"]
        clean_email = validation.normalized["email"]
        clean_phone = validation.normalized["phone"]
        password_hash = generate_password_hash(password or "")

        try:
            with transaction() as conn:
                existing = conn.execute(
                    "SELECT user_id FROM users WHERE email = ?",
                    (clean_email,),
                ).fetchone()
                if existing is not None:
                    return RegistrationOutcome(
                        success=False,
                        errors={
                            "email": (
                                "An account may already exist for this email. "
                                "Try signing in or using account recovery."
                            )
                        },
                    )

                cursor = conn.execute(
                    """
                    INSERT INTO users (full_name, email, phone, password_hash, status, role)
                    VALUES (?, ?, ?, ?, ?, 'user')
                    """,
                    (clean_name, clean_email, clean_phone, password_hash, initial_status),
                )
                user_id = cursor.lastrowid
                conn.execute(
                    """
                    INSERT INTO profiles (user_id, full_name, phone)
                    VALUES (?, ?, ?)
                    """,
                    (user_id, clean_name, clean_phone),
                )
            return RegistrationOutcome(success=True, user_id=user_id)
        except sqlite3.IntegrityError:
            return RegistrationOutcome(
                success=False,
                errors={
                    "email": (
                        "An account may already exist for this email. "
                        "Try signing in or using account recovery."
                    )
                },
            )
        except sqlite3.Error:
            logger.exception("Database error during registration.")
            return RegistrationOutcome(
                success=False,
                general_error="The request could not be completed. Please try again later.",
            )


@registration_bp.route("/register", methods=["GET", "POST"])
def register():
    """Display registration form and handle account creation."""
    form_data = {"full_name": "", "email": "", "phone": ""}
    errors: dict[str, str] = {}

    if request.method == "POST":
        if not validate_csrf():
            flash("Invalid or expired form submission. Please try again.", "error")
            return (
                render_template(
                    "register.html",
                    form_data=form_data,
                    errors=errors,
                    password_policy=PASSWORD_POLICY_DESCRIPTION,
                ),
                400,
            )

        if is_rate_limited("register"):
            flash("Too many registration attempts. Please wait a moment and try again.", "error")
            return (
                render_template(
                    "register.html",
                    form_data=form_data,
                    errors=errors,
                    password_policy=PASSWORD_POLICY_DESCRIPTION,
                ),
                429,
            )

        form_data = {
            "full_name": request.form.get("full_name", "").strip(),
            "email": request.form.get("email", "").strip(),
            "phone": request.form.get("phone", "").strip(),
        }
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        verification_enabled = current_app.config.get(
            "EMAIL_VERIFICATION_ENABLED", False
        )
        initial_status = "pending" if verification_enabled else "active"

        outcome = RegistrationService.register_user(
            full_name=form_data["full_name"],
            email=form_data["email"],
            phone=form_data["phone"],
            password=password,
            confirm_password=confirm_password,
            initial_status=initial_status,
        )

        if outcome.success and outcome.user_id is not None:
            if verification_enabled:
                send_verification_notice(form_data["email"], outcome.user_id)
                flash(
                    "Registration successful. Please verify your email before logging in.",
                    "success",
                )
            else:
                flash("Registration successful. You can now log in.", "success")
            return redirect(url_for("authentication.login"))

        errors = outcome.errors or {}
        if outcome.general_error:
            flash(outcome.general_error, "error")
        elif errors:
            first_error = next(iter(errors.values()))
            flash(first_error, "error")

        return (
            render_template(
                "register.html",
                form_data=form_data,
                errors=errors,
                password_policy=PASSWORD_POLICY_DESCRIPTION,
            ),
            400,
        )

    return render_template(
        "register.html",
        form_data=form_data,
        errors=errors,
        password_policy=PASSWORD_POLICY_DESCRIPTION,
    )
