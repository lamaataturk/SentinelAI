"""Read-only SQLite connections for platform and evidence read paths."""
from __future__ import annotations

import sqlite3
from pathlib import Path


def connect_readonly(db_path) -> sqlite3.Connection | None:
    """Open an existing database in read-only mode; never create a missing file."""
    path = Path(db_path)
    if not path.is_file():
        return None
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
