"""Create a SQLite database backup and verify restore integrity."""

from __future__ import annotations

import os
import sqlite3
import sys
from datetime import datetime, timezone

from dotenv import load_dotenv

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Config


def backup_database(source_path: str, backup_dir: str = "backups") -> str:
    """Perform a consistent online SQLite backup and verify its integrity."""
    if not os.path.exists(source_path):
        raise FileNotFoundError(f"Source database not found: {source_path}")

    os.makedirs(backup_dir, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(backup_dir, f"users_backup_{timestamp}.db")

    with sqlite3.connect(source_path) as src_conn, sqlite3.connect(backup_path) as dst_conn:
        src_conn.backup(dst_conn)

    # Verify backup integrity
    with sqlite3.connect(backup_path) as check_conn:
        result = check_conn.execute("PRAGMA integrity_check;").fetchone()
        if not result or result[0] != "ok":
            raise RuntimeError(f"Backup integrity check failed: {result}")

    return backup_path


if __name__ == "__main__":
    load_dotenv()
    db_path = os.environ.get("DATABASE_PATH", Config.DATABASE_PATH)
    created_backup = backup_database(db_path)
    print(f"Backup created and verified: {created_backup}")
