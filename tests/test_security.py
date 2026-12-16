"""Security tests from Section 4.8 of the documentation."""

from __future__ import annotations

import logging

from modules.database_access import get_db_connection
from tests.conftest import create_admin_account, extract_csrf_token


def test_security_password_stored_as_hash_not_plaintext(app, client):
    raw_password = "MySecretPassword1"
    page = client.get("/register")
    csrf = extract_csrf_token(page.data)
    client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Security User",
            "email": "sec@example.com",
            "phone": "9876543210",
            "password": raw_password,
            "confirm_password": raw_password,
        },
    )

    with app.app_context():
        conn = get_db_connection()
        row = conn.execute(
            "SELECT password_hash FROM users WHERE email = ?", ("sec@example.com",)
        ).fetchone()
        conn.close()
        assert row is not None
        assert row["password_hash"] != raw_password
        assert raw_password not in row["password_hash"]


def test_security_sql_injection_resistance(app, client):
    payload = "test@example.com' OR '1'='1'; DROP TABLE users; --"
    page = client.get("/login")
    csrf = extract_csrf_token(page.data)
    resp = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "email": payload,
            "password": "' OR '1'='1",
        },
    )
    assert resp.status_code == 401

    with app.app_context():
        conn = get_db_connection()
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchall()
        conn.close()
        assert len(tables) == 1


def test_security_session_cookie_flags_and_logout(app, client):
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"

    page = client.get("/register")
    csrf = extract_csrf_token(page.data)
    client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Session User",
            "email": "sess@example.com",
            "phone": "",
            "password": "StrongPass1",
            "confirm_password": "StrongPass1",
        },
    )
    login_page = client.get("/login")
    login_csrf = extract_csrf_token(login_page.data)
    login_resp = client.post(
        "/login",
        data={
            "csrf_token": login_csrf,
            "email": "sess@example.com",
            "password": "StrongPass1",
        },
    )
    set_cookie = login_resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie

    client.get("/logout")
    assert client.get("/profile", follow_redirects=False).status_code == 302


def test_security_admin_authorization_and_status_management(app, client):
    create_admin_account(app, email="admin@example.com", password="AdminPass123")
    reg_page = client.get("/register")
    reg_csrf = extract_csrf_token(reg_page.data)
    client.post(
        "/register",
        data={
            "csrf_token": reg_csrf,
            "full_name": "Target User",
            "email": "target@example.com",
            "phone": "",
            "password": "StrongPass1",
            "confirm_password": "StrongPass1",
        },
    )

    login_page = client.get("/login")
    login_csrf = extract_csrf_token(login_page.data)
    admin_resp = client.post(
        "/login",
        data={
            "csrf_token": login_csrf,
            "email": "admin@example.com",
            "password": "AdminPass123",
        },
        follow_redirects=True,
    )
    assert admin_resp.status_code == 200
    assert b"Administrator Account Management" in admin_resp.data


def test_security_rate_limiting_on_login(client):
    for _ in range(5):
        page = client.get("/login")
        csrf = extract_csrf_token(page.data)
        client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "email": "nobody@example.com",
                "password": "WrongPassword1",
            },
        )

    page = client.get("/login")
    csrf = extract_csrf_token(page.data)
    limited = client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "email": "nobody@example.com",
            "password": "WrongPassword1",
        },
    )
    assert limited.status_code == 429
    assert b"Too many login attempts" in limited.data


def test_security_no_sensitive_passwords_in_logs(client, caplog):
    caplog.set_level(logging.INFO)
    secret_pw = "SuperSecretPw99"
    page = client.get("/register")
    csrf = extract_csrf_token(page.data)
    client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Log Check",
            "email": "logcheck@example.com",
            "phone": "",
            "password": secret_pw,
            "confirm_password": secret_pw,
        },
    )
    login_page = client.get("/login")
    login_csrf = extract_csrf_token(login_page.data)
    client.post(
        "/login",
        data={
            "csrf_token": login_csrf,
            "email": "logcheck@example.com",
            "password": "WrongSecretPw99",
        },
    )

    assert secret_pw not in caplog.text
    assert "WrongSecretPw99" not in caplog.text
