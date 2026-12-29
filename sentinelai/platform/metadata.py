"""L-6: a small key/value table that records where a database's data came from.

It lives in the same SQLite file as the shared memory but in its own table, so
the `messages` table (and every agent that reads it) is untouched.

    data_source = "fixtures"  -> written by scripts/init_demo.py
    data_source = "agents"    -> real agent output (set by whoever runs them)
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from sentinelai.platform.sqlite_access import connect_readonly, table_exists

DATA_SOURCES = ("fixtures", "agents", "lab_synthetic")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _connect(db_path) -> sqlite3.Connection:
    """Write connection; creates the platform_meta table (only used by set_meta)."""
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS platform_meta ("
        " key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL, updated_at TEXT NOT NULL)"
    )
    return conn


def _read(db_path):
    """Read-only connection, or None if the file or the platform_meta table is missing."""
    conn = connect_readonly(db_path)
    if conn is not None and not table_exists(conn, "platform_meta"):
        conn.close()
        return None
    return conn


def get_meta(db_path, key: str) -> str | None:
    conn = _read(db_path)
    if conn is None:
        return None
    with closing(conn):
        row = conn.execute("SELECT value FROM platform_meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else None


def all_meta(db_path) -> dict[str, str]:
    conn = _read(db_path)
    if conn is None:
        return {}
    with closing(conn):
        return dict(conn.execute("SELECT key, value FROM platform_meta ORDER BY key"))


def set_meta(db_path, key: str, value: str) -> None:
    if key == "data_source" and value not in DATA_SOURCES:
        raise ValueError(f"data_source must be one of {DATA_SOURCES}")
    with closing(_connect(db_path)) as conn, conn:
        conn.execute(
            "INSERT INTO platform_meta (key, value, updated_at) VALUES (?, ?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (key, value, utc_now()),
        )


def message_count(db_path) -> int:
    """Number of agent messages in the file (0 if the file or table does not exist)."""
    conn = connect_readonly(db_path)
    if conn is None:
        return 0
    with closing(conn):
        return conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] if table_exists(conn, "messages") else 0
