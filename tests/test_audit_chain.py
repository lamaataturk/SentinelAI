"""Tamper-evident message log (hash chain): every kind of change is detected, reads change nothing."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from sentinelai.platform.api import create_app
from sentinelai.platform.config import Settings
from sentinelai.platform.shared_memory import SharedMemory

FIX = Path(__file__).resolve().parents[1] / "fixtures"


def _run(tmp_path) -> tuple[SharedMemory, Path]:
    db = tmp_path / "run.db"
    memory = SharedMemory(str(db))
    memory.write_many(json.loads((FIX / "alerts.json").read_text()))
    for update in json.loads((FIX / "incident_updates.json").read_text()):
        memory.write(update)                              # single writes extend the same chain
    return memory, db


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_intact_chain_and_reading_changes_nothing(tmp_path):
    memory, db = _run(tmp_path)
    before = _sha(db)
    report = memory.verify_chain()
    assert report["status"] == "intact" and report["chained"] == report["messages"] == len(memory.read())
    assert report["head"] and len(report["head"]) == 64
    assert _sha(db) == before


def test_edited_body_is_detected(tmp_path):
    memory, db = _run(tmp_path)
    with sqlite3.connect(db) as c:
        c.execute("UPDATE messages SET body = replace(body, '\"rf_score\": 0.91', '\"rf_score\": 0.11') "
                  "WHERE message_id = 'alert-0001'")
    problems = memory.verify_chain()["problems"]
    assert {"message_id": "alert-0001", "problem": "message body changed after it was written"} in problems


def test_deleted_message_is_detected(tmp_path):
    memory, db = _run(tmp_path)
    with sqlite3.connect(db) as c:
        c.execute("DELETE FROM messages WHERE message_id = 'alert-0002'")
    report = memory.verify_chain()
    assert report["status"] == "broken"
    assert any(p["problem"] == "chained message is missing" for p in report["problems"])


def test_unchained_insert_is_detected(tmp_path):
    memory, db = _run(tmp_path)
    alert = dict(json.loads((FIX / "alerts.json").read_text())[0], message_id="alert-9999")
    with sqlite3.connect(db) as c:
        c.execute("INSERT INTO messages VALUES (?, ?, ?, ?, ?)",
                  (alert["message_id"], "Alert", alert["created_at"], alert["producer"], json.dumps(alert)))
    assert {"message_id": "alert-9999", "problem": "message without a chain entry"} in memory.verify_chain()["problems"]


def test_rewritten_chain_entry_is_detected(tmp_path):
    memory, db = _run(tmp_path)
    with sqlite3.connect(db) as c:
        c.execute("UPDATE message_chain SET chain_sha256 = ? WHERE seq = 3", ("f" * 64,))
    assert any(p["problem"] == "chain link does not match" for p in memory.verify_chain()["problems"])


def test_legacy_database_without_chain_is_reported_not_flagged(tmp_path):
    db = tmp_path / "legacy.db"
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE messages (message_id TEXT PRIMARY KEY NOT NULL, message_type TEXT NOT NULL, "
                  "created_at TEXT NOT NULL, producer TEXT NOT NULL, body TEXT NOT NULL)")
    before = _sha(db)
    assert SharedMemory(str(db)).verify_chain()["status"] == "no_chain"
    assert _sha(db) == before
    assert SharedMemory(str(tmp_path / "missing.db")).verify_chain()["status"] == "empty"
    assert not (tmp_path / "missing.db").exists()


def test_audit_endpoint_is_read_only(tmp_path):
    memory, db = _run(tmp_path)
    before = _sha(db)
    client = TestClient(create_app(Settings(mode="live", db_path=db, reports_dir=tmp_path / "r", flows_csv=None)))
    body = client.get("/api/audit").json()
    assert body["status"] == "intact" and body["head"] == memory.verify_chain()["head"]
    assert _sha(db) == before
