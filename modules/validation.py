"""Server-side validation module for registration, login, and profile updates."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PHONE_REGEX = re.compile(r"^\+?[0-9\s\-()]{7,20}$")

PASSWORD_POLICY_DESCRIPTION = (
    "Password must be at least 8 characters long and include at least one "
    "uppercase letter, one lowercase letter, and one digit."
)


@dataclass
class ValidationResult:
    """Holds normalized values and field-level error messages."""

    errors: dict[str, str] = field(default_factory=dict)
    normalized: dict[str, str] = field(default_factory=dict)

    @property
    def is_valid(self) -> bool:
        return len(self.errors) == 0


def normalize_email(email: str | None) -> str:
    """Normalize email addresses consistently for storage and duplicate checks."""
    return (email or "").strip().lower()


def validate_email_format(email: str) -> bool:
    """Validate email structure using an allow-list pattern."""
    if not email or len(email) > 254:
        return False
    return bool(EMAIL_REGEX.match(email))


def validate_phone(phone: str) -> bool:
    """Validate optional phone number while preserving leading zeros and country code."""
    if not phone:
        return True
    digits = re.sub(r"\D", "", phone)
    return bool(PHONE_REGEX.match(phone)) and 7 <= len(digits) <= 15


def meets_password_policy(password: str) -> bool:
    """Check strong password policy: >= 8 chars, upper, lower, and digit."""
    if len(password) < 8 or len(password) > 128:
        return False
    has_upper = any(ch.isupper() for ch in password)
    has_lower = any(ch.islower() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    return has_upper and has_lower and has_digit


def validate_registration_input(
    full_name: str | None,
    email: str | None,
    phone: str | None,
    password: str | None,
    confirm_password: str | None,
) -> ValidationResult:
    """Validate all registration form inputs on the server."""
    result = ValidationResult()
    clean_name = (full_name or "").strip()
    clean_email = normalize_email(email)
    clean_phone = (phone or "").strip()
    raw_password = password or ""
    raw_confirm = confirm_password or ""

    if not clean_name:
        result.errors["full_name"] = "Please enter your name."
    elif len(clean_name) > 100:
        result.errors["full_name"] = "Full name must not exceed 100 characters."

    if not clean_email or not validate_email_format(clean_email):
        result.errors["email"] = "Enter a valid email address."

    if clean_phone and not validate_phone(clean_phone):
        result.errors["phone"] = (
            "Enter a valid phone number (7-15 digits, optional + country code)."
        )

    if not meets_password_policy(raw_password):
        result.errors["password"] = (
            "Choose a password that meets the displayed requirements."
        )

    if raw_password != raw_confirm:
        result.errors["confirm_password"] = (
            "The password and confirmation do not match."
        )

    result.normalized = {
        "full_name": clean_name,
        "email": clean_email,
        "phone": clean_phone,
    }
    return result


def validate_profile_update(full_name: str | None, phone: str | None) -> ValidationResult:
    """Validate editable profile fields (full name and phone)."""
    result = ValidationResult()
    clean_name = (full_name or "").strip()
    clean_phone = (phone or "").strip()

    if not clean_name:
        result.errors["full_name"] = "Please enter your name."
    elif len(clean_name) > 100:
        result.errors["full_name"] = "Full name must not exceed 100 characters."

    if clean_phone and not validate_phone(clean_phone):
        result.errors["phone"] = (
            "Enter a valid phone number (7-15 digits, optional + country code)."
        )

    result.normalized = {
        "full_name": clean_name,
        "phone": clean_phone,
    }
    return result
