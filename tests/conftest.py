"""Pytest fixtures for isolated functional and security testing."""

from __future__ import annotations

import re

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from config import TestingConfig
from modules.database_access import transaction


@pytest.fixture()
def app(tmp_path):
    db_file = tmp_path / "test_users.db"

    class LocalTestConfig(TestingConfig):
        DATABASE_PATH = str(db_file)

    flask_app = create_app(LocalTestConfig)
    yield flask_app


@pytest.fixture()
def client(app):
    return app.test_client()


def extract_csrf_token(html_bytes: bytes) -> str:
    """Extract the hidden CSRF token from a rendered HTML form."""
    html = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token not found in form HTML"
    return match.group(1)


def create_admin_account(
    app,
    email: str = "admin@example.com",
    password: str = "AdminPass123",
    full_name: str = "System Administrator",
) -> int:
    """Insert an active administrator account directly into the test database."""
    with app.app_context():
        with transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (full_name, email, phone, password_hash, status, role)
                VALUES (?, ?, ?, ?, 'active', 'admin')
                """,
                (full_name, email.lower(), "9000000000", generate_password_hash(password)),
            )
            user_id = cursor.lastrowid
            conn.execute(
                "INSERT INTO profiles (user_id, full_name, phone) VALUES (?, ?, ?)",
                (user_id, full_name, "9000000000"),
            )
            return user_id
