# USER REGISTRATION SYSTEM

A web-based **User Registration System** built as an Activity Based Learning Software Engineering academic prototype using **Python Flask**, **SQLite**, **Werkzeug**, and **HTML5/CSS3/JavaScript**.

## Project Overview

The **User Registration System** provides a single, consistent web-based process for creating and maintaining basic user accounts. Visitors can submit registration details through a structured form, which are validated on both client and server sides, checked against a unique email constraint, and persisted using one-way password hashing. Registered users can log in, view and update permitted profile details, and log out securely. Administrators have a role-restricted view to inspect registered accounts and manage account statuses with audit logging.

## Problem Statement

Many small organizations collect user details through paper forms, spreadsheets, or informal web forms. These approaches lead to:
- Incomplete or invalid records requiring repeated manual correction
- Duplicate email addresses creating conflicting accounts
- Weak credential handling if passwords are stored or transmitted insecurely
- Unclear validation feedback for visitors
- Time-consuming manual account lookup and maintenance for administrators

## Objectives

- Provide a simple, responsive web form through which a visitor can create a user account.
- Validate required fields, email format, strong password policy, and password confirmation on the server before storing an account.
- Prevent duplicate email addresses through normalized application checks and a database `UNIQUE` constraint.
- Store password hashes via Werkzeug (`generate_password_hash` / `check_password_hash`) rather than plain-text passwords.
- Support login, logout, session renewal/invalidation, and an authenticated profile page.
- Provide a role-restricted administrator view for authorized account-management tasks with audit logging.
- Include automated unit, integration, system, and security tests (`pytest`).

## Features

- **User Registration (`/register`)**: Accepts Full Name, Email Address, Phone Number (optional), Password, and Confirm Password with field-level error feedback and password visibility toggles.
- **Server-Side Validation & Normalization**: Email normalization (trim + lowercase), allow-list email syntax validation, phone format validation preserving leading zeros/country codes, and strong password policy enforcement (minimum 8 characters, uppercase, lowercase, and digit).
- **Authentication & Session Security (`/login`, `/logout`)**: Credential verification, session renewal on login, complete session invalidation on logout, CSRF protection on POST forms, `HttpOnly` / `SameSite=Lax` cookies, rate limiting, and automatic account locking after repeated failed attempts.
- **Profile Management (`/profile`)**: Authenticated users can view their account summary and update permitted profile fields (`full_name` and `phone`).
- **Administrator Account Management (`/admin`)**: Role-restricted (`admin`) dashboard to view registered accounts, change account statuses (`active`, `deactivated`, `locked`, `deleted`), and review the audit log.
- **Optional Email Verification (`/verify/<token>`)**: Supports hashed, time-limited verification tokens when `EMAIL_VERIFICATION_ENABLED=True`.

## Technologies Used

- **Frontend**: HTML5, CSS3, JavaScript
- **Backend**: Python 3, Flask
- **Database**: SQLite (with relational foreign-key constraints and transactions)
- **Password Hashing**: Werkzeug (`werkzeug.security`)
- **Configuration**: `python-dotenv` (environment variables)
- **Testing**: `pytest`

## Project Modules

Following the three-layer architecture (Presentation, Application, and Data layers), the application is organized into the following modules:

- `modules/registration.py` — Registration form handling and `RegistrationService`
- `modules/validation.py` — Server-side input validation, email normalization, and password policy checks
- `modules/authentication.py` — `AuthenticationService`, session management, CSRF protection, rate limiting, and `@login_required` / `@admin_required` decorators
- `modules/profile.py` — Authenticated user profile view and update routes
- `modules/administrator.py` — Restricted administrator account list, status management, and audit log recording
- `modules/database_access.py` — Parameterized SQLite queries, schema initialization, and transaction context manager
- `modules/notification.py` — `VerificationToken` generation/verification (hashed tokens) and optional notification hook

## Folder Structure

```text
se-user_registration_system/
├── app.py                     # Flask application factory and error handlers
├── config.py                  # Environment-based configuration
├── requirements.txt           # Python dependencies
├── .env.example               # Example environment configuration
├── .gitignore
├── README.md
├── modules/
│   ├── __init__.py
│   ├── administrator.py       # Admin dashboard & status management
│   ├── authentication.py      # Login, logout, CSRF, rate limiting, decorators
│   ├── database_access.py     # SQLite schema, connections, transactions
│   ├── notification.py        # VerificationToken & notification hook
│   ├── profile.py             # Authenticated user profile view & edit
│   ├── registration.py        # RegistrationService & /register route
│   └── validation.py          # Field & password policy validation
├── scripts/
│   ├── init_db.py             # Initialize DB & optional admin account
│   └── backup_db.py           # Consistent SQLite backup & integrity check
├── static/
│   ├── css/style.css          # Responsive UI styles
│   └── js/main.js             # Password toggles & submit feedback
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── profile.html
│   ├── admin.html
│   └── error.html
└── tests/
    ├── conftest.py
    ├── test_functional.py     # Functional test cases TC01–TC12
    └── test_security.py       # Security tests (hashing, SQLi, sessions, authz, rate limit, logs)
```

## Installation Instructions

1. Clone the repository:
   ```bash
   git clone https://github.com/bajaysingh1710/User_registration-system.git
   cd User_registration-system
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux/macOS:
   source .venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Configure environment variables:
   ```bash
   cp .env.example .env
   ```
   Update `SECRET_KEY`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` in `.env` with strong values.

## Database Setup

Initialize the SQLite database and create the administrator account configured in `.env`:
```bash
python scripts/init_db.py
```

To create and verify a database backup:
```bash
python scripts/backup_db.py
```

## How to Run the Application

```bash
python app.py
```
Then open `http://127.0.0.1:5000` in your browser.

## Running Tests

Run the full functional (`TC01`–`TC12`) and security test suite:
```bash
pytest -v
```

## Contributors

Department of Computer Science & Engineering (AI&ML), Vasireddy Venkatadri International Technological University (VVITU) — II Year B. Tech – I Sem (2026–27), under the supervision of **Dr. T. Kameshwar Rao**:

- **Anumala Setty Varun** (`2025DAMBT10101`)
- **B Ajay Singh Mali** (`2025DAMBT10123`)
- **Balagani Venu Gopal** (`2025DAMBT10132`)
- **Shaik Sohail** (`2025DAMBT10163`)
