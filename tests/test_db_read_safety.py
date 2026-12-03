"""Reading a database must never create a file, a table or an index, or change its bytes."""
from __future__ import annotations

import hashlib
import sqlite3
from contextlib import closing

from sentinelai.platform import metadata
from sentinelai.platform.reviews import ReviewStore
from sentinelai.platform.shared_memory import SharedMemory


def _schema(path):
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as conn:
        return sorted(conn.execute("SELECT type, name FROM sqlite_master"))


def _fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns


def test_opening_and_reading_a_missing_database_creates_no_file(tmp_path):
    db = tmp_path / "missing.db"
    memory, reviews = SharedMemory(db), ReviewStore(str(db))
    assert memory.read() == [] and memory.get("x") is None and memory.message_ids("Alert") == set()
    assert memory.latest_incident("inc-x") is None
    assert reviews.history() == [] and reviews.get("review-x") is None
    assert metadata.get_meta(db, "data_source") is None and metadata.all_meta(db) == {}
    assert metadata.message_count(db) == 0
    assert not db.exists()


def test_reading_a_foreign_database_adds_no_tables_and_changes_no_bytes(tmp_path):
    db = tmp_path / "other.db"
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("CREATE TABLE unrelated (x INTEGER)")
    before_schema, before = _schema(db), _fingerprint(db)
    SharedMemory(db).read()
    ReviewStore(str(db)).history()
    metadata.all_meta(db)
    metadata.message_count(db)
    assert _schema(db) == before_schema == [("table", "unrelated")]
    assert _fingerprint(db) == before


def test_schema_is_created_by_initialize_or_first_write(tmp_path):
    db = tmp_path / "new.db"
    SharedMemory(db).initialize()
    ReviewStore(str(db)).initialize()
    names = {name for _, name in _schema(db)}
    assert {"messages", "idx_messages_type", "human_reviews"} <= names
    assert "platform_meta" not in names
    metadata.set_meta(db, "data_source", "agents")
    assert metadata.get_meta(db, "data_source") == "agents"
