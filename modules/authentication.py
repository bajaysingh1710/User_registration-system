"""Authentication module: AuthenticationService, session management, CSRF, rate limiting."""

from __future__ import annotations

import logging
import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from typing import Any, Callable

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from modules.database_access import get_db_connection, transaction
from modules.notification import VerificationToken
from modules.validation import normalize_email

logger = logging.getLogger(__name__)
authentication_bp = Blueprint("authentication", __name__)


def get_csrf_token() -> str:
    """Return or generate a per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf() -> bool:
    """Verify submitted CSRF token matches the session token."""
    session_token = session.get("_csrf_token")
    submitted_token = request.form.get("csrf_token", "")
    if not session_token or not submitted_token:
        return False
    return secrets.compare_digest(session_token, submitted_token)


def is_rate_limited(bucket: str) -> bool:
    """Sliding-window rate limiter keyed by bucket and client IP."""
    limiter = current_app.extensions.setdefault("rate_limiter", defaultdict(deque))
    max_attempts = current_app.config.get("RATE_LIMIT_MAX_ATTEMPTS", 10)
    window_seconds = current_app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60)

    client_ip = request.remote_addr or "unknown"
    key = f"{bucket}:{client_ip}"
    now = time.monotonic()
    attempts: deque[float] = limiter[key]

    while attempts and (now - attempts[0]) > window_seconds:
        attempts.popleft()

    if len(attempts) >= max_attempts:
        return True

    attempts.append(now)
    return False


class AuthenticationService:
    """Coordinates credential verification, session lifecycle, and access checks."""

    @staticmethod
    def authenticate(email: str | None, password: str | None) -> tuple[dict[str, Any] | None, str | None]:
        """Verify user credentials and account status without exposing sensitive details."""
        clean_email = normalize_email(email)
        raw_password = password or ""

        if not clean_email or not raw_password:
            return None, "The email or password is incorrect."

        conn = get_db_connection()
        try:
            user = conn.execute(
                """
                SELECT user_id, full_name, email, phone, password_hash, status, role, failed_attempts
                FROM users
                WHERE email = ?
                """,
                (clean_email,),
            ).fetchone()
        finally:
            conn.close()

        if user is None:
            return None, "The email or password is incorrect."

        status = user["status"]
        if status == "deleted":
            return None, "The email or password is incorrect."
        if status == "locked":
            return None, "This account is locked. Please contact an administrator."
        if status == "deactivated":
            return None, "This account has been deactivated. Please contact an administrator."
        if status == "pending":
            return None, "Please verify your email address before logging in."

        if not check_password_hash(user["password_hash"], raw_password):
            max_failed = current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)
            new_attempts = int(user["failed_attempts"]) + 1
            new_status = "locked" if new_attempts >= max_failed else status
            with transaction() as tx:
                tx.execute(
                    "UPDATE users SET failed_attempts = ?, status = ? WHERE user_id = ?",
                    (new_attempts, new_status, user["user_id"]),
                )
            logger.warning("Failed login attempt for user_id=%s", user["user_id"])
            return None, "The email or password is incorrect."

        if int(user["failed_attempts"]) > 0:
            with transaction() as tx:
                tx.execute(
                    "UPDATE users SET failed_attempts = 0 WHERE user_id = ?",
                    (user["user_id"],),
                )

        return dict(user), None

    @staticmethod
    def create_session(user: dict[str, Any]) -> None:
        """Renew session on login and store minimal identity attributes."""
        session.clear()
        session.permanent = True
        session["user_id"] = user["user_id"]
        session["role"] = user["role"]
        session["email"] = user["email"]
        session["full_name"] = user["full_name"]
        session["_csrf_token"] = secrets.token_urlsafe(32)

    @staticmethod
    def destroy_session() -> None:
        """Invalidate the current session completely."""
        session.clear()


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated user session."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        user_id = session.get("user_id")
        if not user_id:
            flash("Please log in to access that page.", "error")
            return redirect(url_for("authentication.login"))

        conn = get_db_connection()
        try:
            row = conn.execute(
                "SELECT status, role FROM users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        finally:
            conn.close()

        if row is None or row["status"] != "active":
            AuthenticationService.destroy_session()
            flash("Your session is no longer valid. Please log in again.", "error")
            return redirect(url_for("authentication.login"))

        return view(*args, **kwargs)

    return wrapped


def admin_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated administrator session."""

    @wraps(view)
    @login_required
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


@authentication_bp.route("/login", methods=["GET", "POST"])
def login():
    """Display login form and authenticate registered users."""
    email_value = ""

    if request.method == "POST":
        if not validate_csrf():
            flash("Invalid or expired form submission. Please try again.", "error")
            return render_template("login.html", email=email_value), 400

        if is_rate_limited("login"):
            flash("Too many login attempts. Please wait a moment and try again.", "error")
            return render_template("login.html", email=email_value), 429

        email_value = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        user, error_message = AuthenticationService.authenticate(email_value, password)
        if user is None:
            flash(error_message or "The email or password is incorrect.", "error")
            return render_template("login.html", email=email_value), 401

        AuthenticationService.create_session(user)
        flash("Welcome back! You are now logged in.", "success")
        if user["role"] == "admin":
            return redirect(url_for("administrator.dashboard"))
        return redirect(url_for("profile.view_profile"))

    return render_template("login.html", email=email_value)


@authentication_bp.route("/logout", methods=["POST", "GET"])
def logout():
    """Invalidate user session and redirect to login."""
    if request.method == "POST" and not validate_csrf():
        abort(400)
    AuthenticationService.destroy_session()
    flash("You have been logged out.", "success")
    return redirect(url_for("authentication.login"))


@authentication_bp.route("/verify/<token>", methods=["GET"])
def verify_email(token: str):
    """Verify an email verification token when enabled."""
    if VerificationToken.verify(token):
        flash("Email verified successfully. You can now log in.", "success")
    else:
        flash("Verification link is invalid or has expired.", "error")
    return redirect(url_for("authentication.login"))
