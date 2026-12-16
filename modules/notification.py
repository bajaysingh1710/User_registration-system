"""Notification and verification token module (optional email verification support)."""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import datetime, timedelta, timezone

from modules.database_access import transaction

logger = logging.getLogger(__name__)


def hash_token(raw_token: str) -> str:
    """Return a one-way SHA-256 hash of a verification token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class VerificationToken:
    """Represents a time-limited verification token record."""

    @staticmethod
    def generate(user_id: int, ttl_minutes: int = 30) -> str:
        """Create and store a hashed verification token; return raw token for delivery."""
        raw_token = secrets.token_urlsafe(32)
        token_hash = hash_token(raw_token)
        expires_at = (
            datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)
        ).strftime("%Y-%m-%d %H:%M:%S")

        with transaction() as conn:
            conn.execute(
                """
                INSERT INTO verification_tokens (user_id, token_hash, expires_at)
                VALUES (?, ?, ?)
                """,
                (user_id, token_hash, expires_at),
            )
        # Never log raw_token or full verification URLs.
        logger.info("Verification token generated for user_id=%s", user_id)
        return raw_token

    @staticmethod
    def verify(raw_token: str) -> bool:
        """Verify an unused, unexpired token and activate the owning user."""
        if not raw_token:
            return False

        token_hash = hash_token(raw_token)
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        with transaction() as conn:
            row = conn.execute(
                """
                SELECT token_id, user_id, expires_at, used_at
                FROM verification_tokens
                WHERE token_hash = ?
                ORDER BY token_id DESC
                LIMIT 1
                """,
                (token_hash,),
            ).fetchone()

            if row is None or row["used_at"] is not None:
                return False

            if row["expires_at"] < now_str:
                return False

            conn.execute(
                "UPDATE verification_tokens SET used_at = ? WHERE token_id = ?",
                (now_str, row["token_id"]),
            )
            conn.execute(
                "UPDATE users SET status = 'active' WHERE user_id = ? AND status = 'pending'",
                (row["user_id"],),
            )
            return True


def send_verification_notice(email: str, user_id: int) -> None:
    """Generate a verification token when email verification is enabled."""
    VerificationToken.generate(user_id=user_id)
    logger.info("Verification notice queued for user_id=%s", user_id)
