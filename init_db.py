"""Initialize the SQLite database and optionally seed an administrator account."""

from __future__ import annotations

import os
import sys

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Config
from modules.database_access import init_db, transaction
from modules.validation import normalize_email


def main() -> None:
    load_dotenv()
    db_path = os.environ.get("DATABASE_PATH", Config.DATABASE_PATH)
    init_db(db_path)
    print(f"Database initialized at: {db_path}")

    admin_email = normalize_email(os.environ.get("ADMIN_EMAIL"))
    admin_password = os.environ.get("ADMIN_PASSWORD", "")
    admin_name = os.environ.get("ADMIN_NAME", "System Administrator").strip()

    if admin_email and admin_password:
        with transaction(db_path) as conn:
            existing = conn.execute(
                "SELECT user_id FROM users WHERE email = ?",
                (admin_email,),
            ).fetchone()
            if existing is None:
                cursor = conn.execute(
                    """
                    INSERT INTO users (full_name, email, phone, password_hash, status, role)
                    VALUES (?, ?, '', ?, 'active', 'admin')
                    """,
                    (admin_name, admin_email, generate_password_hash(admin_password)),
                )
                conn.execute(
                    "INSERT INTO profiles (user_id, full_name, phone) VALUES (?, ?, '')",
                    (cursor.lastrowid, admin_name),
                )
                print(f"Administrator account created for: {admin_email}")
            else:
                print(f"Administrator account already exists for: {admin_email}")


if __name__ == "__main__":
    main()
