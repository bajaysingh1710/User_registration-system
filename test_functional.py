"""Functional test cases TC01-TC12 from Section 4.7 of the documentation."""

from __future__ import annotations

from modules.database_access import get_db_connection
from tests.conftest import create_admin_account, extract_csrf_token


def _register(client, full_name, email, phone, password, confirm_password):
    page = client.get("/register")
    csrf = extract_csrf_token(page.data)
    return client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": full_name,
            "email": email,
            "phone": phone,
            "password": password,
            "confirm_password": confirm_password,
        },
        follow_redirects=True,
    )


def _login(client, email, password):
    page = client.get("/login")
    csrf = extract_csrf_token(page.data)
    return client.post(
        "/login",
        data={
            "csrf_token": csrf,
            "email": email,
            "password": password,
        },
        follow_redirects=True,
    )


def test_tc01_valid_registration(app, client):
    resp = _register(
        client,
        "Anumala Setty Varun",
        "varun@example.com",
        "+919876543210",
        "StrongPass1",
        "StrongPass1",
    )
    assert resp.status_code == 200
    assert b"Registration successful" in resp.data

    with app.app_context():
        conn = get_db_connection()
        rows = conn.execute("SELECT * FROM users WHERE email = ?", ("varun@example.com",)).fetchall()
        conn.close()
        assert len(rows) == 1


def test_tc02_missing_full_name(client):
    resp = _register(client, "", "noname@example.com", "9876543210", "StrongPass1", "StrongPass1")
    assert resp.status_code == 400
    assert b"Please enter your name." in resp.data


def test_tc03_invalid_email_syntax(app, client):
    resp = _register(client, "Ajay Singh", "invalid-email", "9876543210", "StrongPass1", "StrongPass1")
    assert resp.status_code == 400
    assert b"Enter a valid email address." in resp.data

    with app.app_context():
        conn = get_db_connection()
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        conn.close()
        assert count == 0


def test_tc04_duplicate_email_rejected(app, client):
    _register(client, "Venu Gopal", "DUP@Example.com", "9876543210", "StrongPass1", "StrongPass1")
    resp = _register(client, "Venu Copy", "dup@example.com", "9876543211", "StrongPass1", "StrongPass1")
    assert resp.status_code == 400
    assert b"already exist for this email" in resp.data

    with app.app_context():
        conn = get_db_connection()
        count = conn.execute("SELECT COUNT(*) FROM users WHERE email = ?", ("dup@example.com",)).fetchone()[0]
        conn.close()
        assert count == 1


def test_tc05_weak_password_rejected(client):
    resp = _register(client, "Shaik Sohail", "sohail@example.com", "", "short", "short")
    assert resp.status_code == 400
    assert b"Choose a password that meets the displayed requirements." in resp.data


def test_tc06_password_confirmation_mismatch(client):
    resp = _register(
        client,
        "Shaik Sohail",
        "sohail@example.com",
        "",
        "StrongPass1",
        "DifferentPass1",
    )
    assert resp.status_code == 400
    assert b"The password and confirmation do not match." in resp.data


def test_tc07_register_after_correcting_error(app, client):
    bad = _register(client, "", "retry@example.com", "", "StrongPass1", "StrongPass1")
    assert bad.status_code == 400

    good = _register(client, "Retry User", "retry@example.com", "0123456789", "StrongPass1", "StrongPass1")
    assert good.status_code == 200
    assert b"Registration successful" in good.data


def test_tc08_valid_login_opens_profile(client):
    _register(client, "Ajay Mali", "ajay@example.com", "9876543210", "StrongPass1", "StrongPass1")
    resp = _login(client, "ajay@example.com", "StrongPass1")
    assert resp.status_code == 200
    assert b"My Profile" in resp.data
    assert b"ajay@example.com" in resp.data


def test_tc09_incorrect_password_denied(client):
    _register(client, "Ajay Mali", "ajay@example.com", "9876543210", "StrongPass1", "StrongPass1")
    resp = _login(client, "ajay@example.com", "WrongPass99")
    assert resp.status_code == 401
    assert b"The email or password is incorrect." in resp.data


def test_tc10_profile_requires_authentication(client):
    resp = client.get("/profile", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_tc11_logout_invalidates_session(client):
    _register(client, "Ajay Mali", "ajay@example.com", "9876543210", "StrongPass1", "StrongPass1")
    _login(client, "ajay@example.com", "StrongPass1")

    logout_resp = client.get("/logout", follow_redirects=True)
    assert logout_resp.status_code == 200
    assert b"You have been logged out." in logout_resp.data

    revisit = client.get("/profile", follow_redirects=False)
    assert revisit.status_code == 302
    assert "/login" in revisit.headers["Location"]


def test_tc12_ordinary_user_denied_admin_page(app, client):
    create_admin_account(app)
    _register(client, "Ordinary User", "user@example.com", "", "StrongPass1", "StrongPass1")
    _login(client, "user@example.com", "StrongPass1")

    admin_resp = client.get("/admin")
    assert admin_resp.status_code == 403
    assert b"Access Denied" in admin_resp.data
