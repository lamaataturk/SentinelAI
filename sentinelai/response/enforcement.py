"""Simulated enforcement layer for containment actions (never a real network change).

Everything here lives in tables of the shared-memory SQLite file. Nothing touches an
interface, a firewall, a DNS server or any host. The tables stand in for the systems a
real SOC would drive:

    sim_containment        one row per action (active / held / reverted), the containment table
    sim_firewall_rules     mock firewall: isolation, perimeter blocks, DNS rate limits, monitoring
    sim_blocklist          mock IP blocklist
    sim_notifications      "alert immediately" pages, written instead of paging anyone
    sim_containment_log    append-only log of every message applied to the layer

The layer is a projection of the ContainmentAction messages: enforce(message) applies one
message, and rebuild(memory) recreates the whole state from the stored messages. Applying
the same message twice changes nothing (the log keys on message_id).
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from sentinelai.platform.sqlite_access import connect_readonly, table_exists

SCHEMA = """
    CREATE TABLE IF NOT EXISTS sim_containment (
        action_id TEXT PRIMARY KEY NOT NULL,
        network TEXT,
        incident_id TEXT NOT NULL,
        action TEXT NOT NULL,
        target_kind TEXT NOT NULL,
        target_value TEXT,
        status TEXT NOT NULL,
        catalogue_rule TEXT NOT NULL,
        last_message_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sim_firewall_rules (
        rule_id INTEGER PRIMARY KEY AUTOINCREMENT,
        action_id TEXT NOT NULL,
        rule_kind TEXT NOT NULL,
        rule_text TEXT NOT NULL,
        active INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        removed_at TEXT
    );
    CREATE TABLE IF NOT EXISTS sim_blocklist (
        ip TEXT NOT NULL,
        action_id TEXT NOT NULL,
        active INTEGER NOT NULL,
        added_at TEXT NOT NULL,
        removed_at TEXT,
        PRIMARY KEY (ip, action_id)
    );
    CREATE TABLE IF NOT EXISTS sim_notifications (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        action_id TEXT NOT NULL,
        incident_id TEXT NOT NULL,
        text TEXT NOT NULL,
        at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sim_containment_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        message_id TEXT NOT NULL UNIQUE,
        action_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        actor TEXT NOT NULL,
        at TEXT NOT NULL,
        note TEXT NOT NULL
    );
"""

STATUS_OF = {"apply": "active", "hold": "held", "revert": "reverted"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def mock_rules(action: str, target: str | None) -> list[tuple[str, str]]:
    """(rule_kind, rule_text) the simulated layer installs for one action."""
    if action == "isolate_host":
        return [("isolate", f"SIMULATED DENY any <-> {target} (host isolation; analyst access only)")]
    if action == "block_ip":
        return [("block", f"SIMULATED DENY {target} -> any at the perimeter")]
    if action == "rate_limit_dns":
        return [("rate_limit", f"SIMULATED LIMIT {target} -> any udp/53 and tcp/53 to 10 queries per minute")]
    if action == "raise_monitoring":
        return [("monitor", f"SIMULATED LOG-ALL flows from and to {target} (full-detail capture)")]
    return []          # log_only and alert_immediately install no rule


class SimulatedEnforcement:
    """The mock firewall, blocklist and containment table, in the shared-memory file."""

    def __init__(self, db_path):
        self.db_path = str(db_path)

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.executescript(SCHEMA)
        return conn

    # ------------------------------------------------------------------ writes
    def enforce(self, message: dict) -> bool:
        """Apply one ContainmentAction message. Returns False when it was already applied."""
        if message.get("message_type") != "ContainmentAction":
            raise ValueError("SimulatedEnforcement only applies ContainmentAction messages")
        if message.get("simulated") is not True:
            raise ValueError("Refusing a containment message that is not marked simulated")
        action_id, operation = message["action_id"], message["operation"]
        target = message["target"]["value"]
        at = message["created_at"]
        actor = message["producer"] if not message.get("analyst") else f"analyst:{message['analyst']}"
        with closing(self._connect()) as conn, conn:
            if conn.execute("SELECT 1 FROM sim_containment_log WHERE message_id = ?",
                            (message["message_id"],)).fetchone():
                return False
            previous = conn.execute("SELECT status FROM sim_containment WHERE action_id = ?",
                                    (action_id,)).fetchone()
            status = STATUS_OF[operation]
            if previous is None:
                conn.execute(
                    "INSERT INTO sim_containment VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (action_id, message.get("network"), message["incident_id"], message["action"],
                     message["target"]["kind"], target, status, message["catalogue_rule"],
                     message["message_id"], at, at))
            else:
                conn.execute("UPDATE sim_containment SET status = ?, last_message_id = ?, updated_at = ? "
                             "WHERE action_id = ?", (status, message["message_id"], at, action_id))
            was_active = previous is not None and previous[0] == "active"
            if operation == "apply" and not was_active:
                for kind, text in mock_rules(message["action"], target):
                    conn.execute("INSERT INTO sim_firewall_rules (action_id, rule_kind, rule_text, active, "
                                 "created_at) VALUES (?, ?, ?, 1, ?)", (action_id, kind, text, at))
                if message["action"] == "block_ip":
                    conn.execute("INSERT OR REPLACE INTO sim_blocklist VALUES (?, ?, 1, ?, NULL)",
                                 (target, action_id, at))
                if message["action"] == "alert_immediately":
                    conn.execute("INSERT INTO sim_notifications (action_id, incident_id, text, at) "
                                 "VALUES (?, ?, ?, ?)",
                                 (action_id, message["incident_id"],
                                  f"SIMULATED PAGE: {message['severity']} incident {message['incident_id']} "
                                  "needs an analyst now.", at))
            elif operation == "revert" and was_active:
                conn.execute("UPDATE sim_firewall_rules SET active = 0, removed_at = ? "
                             "WHERE action_id = ? AND active = 1", (at, action_id))
                conn.execute("UPDATE sim_blocklist SET active = 0, removed_at = ? "
                             "WHERE action_id = ? AND active = 1", (at, action_id))
            conn.execute("INSERT INTO sim_containment_log (message_id, action_id, operation, actor, at, note) "
                         "VALUES (?, ?, ?, ?, ?, ?)",
                         (message["message_id"], action_id, operation, actor, at, message["reason"]))
        return True

    def rebuild(self, memory) -> int:
        """Apply every stored ContainmentAction in order (idempotent). Returns how many were new."""
        return sum(self.enforce(m) for m in memory.read("ContainmentAction"))

    # ------------------------------------------------------------------ reads (never create tables)
    def _rows(self, query: str, params=()) -> list[dict]:
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            if not table_exists(conn, "sim_containment"):
                return []
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(query, params)]

    def actions(self, incident_id: str | None = None) -> list[dict]:
        if incident_id is None:
            return self._rows("SELECT * FROM sim_containment ORDER BY created_at, action_id")
        return self._rows("SELECT * FROM sim_containment WHERE incident_id = ? ORDER BY created_at, action_id",
                          (incident_id,))

    def action(self, action_id: str) -> dict | None:
        rows = self._rows("SELECT * FROM sim_containment WHERE action_id = ?", (action_id,))
        return rows[0] if rows else None

    def firewall_rules(self, active_only: bool = True) -> list[dict]:
        where = "WHERE active = 1 " if active_only else ""
        return self._rows(f"SELECT * FROM sim_firewall_rules {where}ORDER BY rule_id")

    def blocklist(self, active_only: bool = True) -> list[dict]:
        where = "WHERE active = 1 " if active_only else ""
        return self._rows(f"SELECT * FROM sim_blocklist {where}ORDER BY added_at, ip")

    def notifications(self) -> list[dict]:
        return self._rows("SELECT * FROM sim_notifications ORDER BY seq")

    def log(self, action_id: str | None = None) -> list[dict]:
        if action_id is None:
            return self._rows("SELECT * FROM sim_containment_log ORDER BY seq")
        return self._rows("SELECT * FROM sim_containment_log WHERE action_id = ? ORDER BY seq", (action_id,))
