"""Read-only and write SQLite connections for the platform's stores.

A read must never create a database file, a table or an index. Earlier, every
store ran ``CREATE TABLE IF NOT EXISTS`` in its constructor and ``sqlite3.connect``
creates a missing file, so merely opening a run's database for the dashboard could
add empty tables to it (and change its modification time).

* ``connect_readonly(path)`` opens an existing file with SQLite's ``mode=ro`` URI
  flag, so SQLite itself refuses any write. A missing file gives ``None``.
* ``table_exists(conn, name)`` lets a reader answer "nothing stored" for a table
  that has never been written, instead of creating it.
* Schema creation happens only in a store's explicit ``initialize()`` or right
  before its first write.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path


def connect_readonly(db_path) -> sqlite3.Connection | None:
    """A read-only connection to an existing database file, or None if there is no file."""
    path = Path(db_path)
    if str(db_path) == ":memory:" or not path.is_file():
        return None
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)


def table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
    ).fetchone() is not None
