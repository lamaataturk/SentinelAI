
import hashlib
import json
import re
import sqlite3
from contextlib import closing

from sentinelai.contracts.messages import MESSAGE_TYPES, validate_message
from sentinelai.platform.sqlite_access import connect_readonly, table_exists

_SCHEMA = """
    CREATE TABLE IF NOT EXISTS messages (
        message_id TEXT PRIMARY KEY NOT NULL,
        message_type TEXT NOT NULL,
        created_at TEXT NOT NULL,
        producer TEXT NOT NULL,
        body TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_messages_type
        ON messages(message_type);

    -- Tamper-evident audit chain (Lab 8 "hash-chained audit log"): one row per message,
    -- written in the same transaction as the message. chain_sha256 =
    -- SHA-256(previous chain_sha256 | message_id | SHA-256(body)). verify_chain() recomputes it.
    CREATE TABLE IF NOT EXISTS message_chain (
        seq INTEGER PRIMARY KEY,
        message_id TEXT NOT NULL UNIQUE,
        body_sha256 TEXT NOT NULL,
        chain_sha256 TEXT NOT NULL
    );
"""

GENESIS = "0" * 64


def _body_digest(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _link(previous: str, message_id: str, body_sha256: str) -> str:
    return hashlib.sha256(f"{previous}|{message_id}|{body_sha256}".encode("utf-8")).hexdigest()


def _append_chain(conn, rows) -> None:
    """Extend the audit chain with (message_id, body) rows, inside the caller's transaction."""
    last = conn.execute("SELECT chain_sha256 FROM message_chain ORDER BY seq DESC LIMIT 1").fetchone()
    head = last[0] if last else GENESIS
    links = []
    for message_id, body in rows:
        digest = _body_digest(body)
        head = _link(head, message_id, digest)
        links.append((message_id, digest, head))
    conn.executemany("INSERT INTO message_chain (message_id, body_sha256, chain_sha256) VALUES (?, ?, ?)", links)


# Reviewed-observation tables: created on the first observation write, never on open.
OBSERVATION_SCHEMA = """
    CREATE TABLE IF NOT EXISTS investigation_observations (
        kind TEXT NOT NULL,
        alert_id TEXT NOT NULL,
        evidence_ref TEXT NOT NULL,
        PRIMARY KEY (kind, alert_id, evidence_ref)
    );
    CREATE TABLE IF NOT EXISTS evidence_observations (
        kind TEXT NOT NULL,
        alert_id TEXT NOT NULL,
        evidence_ref TEXT NOT NULL,
        origin TEXT NOT NULL,
        verification_status TEXT NOT NULL,
        source_id TEXT NOT NULL,
        artifact_sha256 TEXT,
        PRIMARY KEY (kind, alert_id, evidence_ref, origin, verification_status, source_id)
    );
"""


class SharedMemory:
    """Append-only message store in one SQLite file.

    Opening a SharedMemory creates nothing. The ``messages`` table is created by
    ``initialize()`` or by the first ``write``/``write_many``; every read works on a
    read-only connection and answers "no messages" for a missing file or table, so
    reading a run's database never changes it.
    """

    def __init__(self, db_path="sentinelai.db"):
        self.db_path = db_path

    def initialize(self):
        """Create the messages table and its index if they do not exist (explicit write)."""
        with closing(self._connect()) as conn, conn:
            conn.executescript(_SCHEMA)
        return self

    def _connect(self):
        return sqlite3.connect(self.db_path)

    def _read_connection(self):
        """Read-only connection, or None when the file or the messages table does not exist."""
        conn = connect_readonly(self.db_path)
        if conn is None:
            return None
        if not table_exists(conn, "messages"):
            conn.close()
            return None
        return conn

    def write(self, message):
        if not isinstance(message, dict):
            raise ValueError("Message must be a dictionary")

        try:
            errors = validate_message(message)
            body = json.dumps(message, allow_nan=False)
        except (TypeError, ValueError, AttributeError, KeyError) as exc:
            raise ValueError("Malformed message") from exc

        if errors:
            raise ValueError("; ".join(errors))

        with closing(self._connect()) as conn, conn:
            conn.executescript(_SCHEMA)
            conn.execute(
                "INSERT INTO messages VALUES (?, ?, ?, ?, ?)",
                (
                    message["message_id"],
                    message["message_type"],
                    message["created_at"],
                    message["producer"],
                    body,
                ),
            )
            _append_chain(conn, [(message["message_id"], body)])

    def write_many(self, messages):
        """Write several messages in one transaction: all of them or none.

        Each message is checked exactly like write(); one invalid message or
        duplicate ID rejects the whole batch.
        """
        rows = []
        for message in messages:
            if not isinstance(message, dict):
                raise ValueError("Message must be a dictionary")
            try:
                errors = validate_message(message)
                body = json.dumps(message, allow_nan=False)
            except (TypeError, ValueError, AttributeError, KeyError) as exc:
                raise ValueError("Malformed message") from exc
            if errors:
                raise ValueError("; ".join(errors))
            rows.append((message["message_id"], message["message_type"],
                         message["created_at"], message["producer"], body))

        with closing(self._connect()) as conn, conn:
            conn.executescript(_SCHEMA)
            conn.executemany("INSERT INTO messages VALUES (?, ?, ?, ?, ?)", rows)
            _append_chain(conn, [(row[0], row[4]) for row in rows])

    def read(self, message_type=None):
        if message_type is not None and message_type not in MESSAGE_TYPES:
            raise ValueError("Unknown message type")

        query = "SELECT body FROM messages"
        params = ()

        if message_type is not None:
            query += " WHERE message_type = ?"
            params = (message_type,)

        query += " ORDER BY rowid"

        conn = self._read_connection()
        if conn is None:
            return []
        with closing(conn):
            return [
                json.loads(row[0])
                for row in conn.execute(query, params)
            ]

    def read_since(self, after_rowid: int = 0, limit: int | None = None):
        """(rowid, message) of every message stored after a rowid, in insertion order.

        Added for the event-driven live dispatcher: it keeps the last rowid it has seen
        and reads only what is new, instead of every message on every wake-up.
        """
        query = "SELECT rowid, body FROM messages WHERE rowid > ? ORDER BY rowid"
        params = (int(after_rowid),)
        if limit is not None:
            query += " LIMIT ?"
            params += (int(limit),)
        conn = self._read_connection()
        if conn is None:
            return []
        with closing(conn):
            return [(row[0], json.loads(row[1])) for row in conn.execute(query, params)]

    def message_ids(self, message_type):
        """IDs of every stored message of one type (no message bodies are parsed)."""
        if message_type not in MESSAGE_TYPES:
            raise ValueError("Unknown message type")
        conn = self._read_connection()
        if conn is None:
            return set()
        with closing(conn):
            return {row[0] for row in conn.execute(
                "SELECT message_id FROM messages WHERE message_type = ?", (message_type,))}

    def get(self, message_id):
        conn = self._read_connection()
        if conn is None:
            return None
        with closing(conn):
            row = conn.execute(
                "SELECT body FROM messages WHERE message_id = ?",
                (message_id,),
            ).fetchone()

        return json.loads(row[0]) if row else None

    def latest_incident(self, incident_id):
        updates = [
            m for m in self.read("IncidentUpdate")
            if m["incident_id"] == incident_id
        ]

        return max(
            updates,
            key=lambda m: m["version"],
            default=None,
        )

    def add_investigation_observations(self, observations):
        """Append provenance-tagged observations without changing agent messages."""
        rows = []
        for observation in observations:
            kind = observation.kind if hasattr(observation, "kind") else observation["kind"]
            alert_id = observation.alert_id if hasattr(observation, "alert_id") else observation["alert_id"]
            evidence_ref = (observation.evidence_ref if hasattr(observation, "evidence_ref")
                            else observation["evidence_ref"])
            origin = (observation.get("origin", "analyst_observation") if isinstance(observation, dict)
                      else getattr(observation, "origin", "analyst_observation"))
            verification = (observation.get("verification_status", "verified") if isinstance(observation, dict)
                            else getattr(observation, "verification_status", "verified"))
            source_id = (observation.get("source_id", "analyst") if isinstance(observation, dict)
                         else getattr(observation, "source_id", "analyst"))
            artifact_sha256 = (observation.get("artifact_sha256") if isinstance(observation, dict)
                               else getattr(observation, "artifact_sha256", None))
            if artifact_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
                raise ValueError("Observation artifact_sha256 must be a lowercase SHA-256 digest")
            prefix, _, item = evidence_ref.partition(":")
            ref_matches_origin = ((origin == "source_alert" and prefix == "alert") or
                                  (origin != "source_alert" and prefix == "raw_log"))
            if (not kind or not alert_id or not ref_matches_origin or not item.strip() or
                    origin not in {"raw_telemetry", "source_alert", "analyst_observation", "synthetic_demo"} or
                    verification not in {"verified", "unverified"} or not source_id):
                raise ValueError("Observations need kind, alert, raw_log ref, valid provenance, and verification status")
            if origin == "synthetic_demo" and verification == "verified":
                raise ValueError("Synthetic demonstration observations cannot be verified")
            rows.append((kind, alert_id, evidence_ref, origin, verification, source_id, artifact_sha256))
        with closing(self._connect()) as conn, conn:
            conn.executescript(OBSERVATION_SCHEMA)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(evidence_observations)")}
            if "artifact_sha256" not in columns:
                conn.execute("ALTER TABLE evidence_observations ADD COLUMN artifact_sha256 TEXT")
            for row in rows:
                identity = row[:6]
                existing = conn.execute(
                    "SELECT artifact_sha256 FROM evidence_observations "
                    "WHERE kind=? AND alert_id=? AND evidence_ref=? AND origin=? "
                    "AND verification_status=? AND source_id=?", identity).fetchone()
                if existing:
                    if existing[0] != row[6]:
                        raise ValueError("Conflicting artifact digest for an existing investigation observation")
                    continue
                conn.execute(
                    "INSERT INTO evidence_observations "
                    "(kind, alert_id, evidence_ref, origin, verification_status, source_id, artifact_sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)", row)

    def investigation_observations(self, alert_ids=None):
        """Read append-only reviewed observations, optionally scoped to alert IDs.

        Reads only the tables that exist and never creates any, so reading a run database
        leaves it unchanged."""
        observations = []
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "evidence_observations" in tables:
                columns = {row[1] for row in conn.execute("PRAGMA table_info(evidence_observations)")}
                digest = "artifact_sha256" if "artifact_sha256" in columns else "NULL"
                observations = [{"kind": kind, "alert_id": alert_id, "evidence_ref": evidence_ref,
                                 "origin": origin, "verification_status": verification, "source_id": source_id,
                                 "artifact_sha256": artifact_sha256}
                                for kind, alert_id, evidence_ref, origin, verification, source_id, artifact_sha256
                                in conn.execute("SELECT kind, alert_id, evidence_ref, origin, verification_status, "
                                                f"source_id, {digest} FROM evidence_observations ORDER BY rowid")]
            if "investigation_observations" in tables:
                # Old observations lack provenance. Keep them visible as unverified history,
                # never as analyst evidence eligible for mapper reasoning.
                observations.extend({"kind": kind, "alert_id": alert_id, "evidence_ref": evidence_ref,
                                     "origin": "unverified_legacy", "verification_status": "unverified",
                                     "source_id": "legacy"}
                                    for kind, alert_id, evidence_ref in conn.execute(
                                        "SELECT kind, alert_id, evidence_ref FROM investigation_observations ORDER BY rowid"))
        if alert_ids is not None:
            wanted = set(alert_ids)
            observations = [item for item in observations if item["alert_id"] in wanted]
        return observations

    def verify_chain(self) -> dict:
        """Recompute the audit chain read-only and report every break.

        Detects an edited body, a deleted or reordered message, and messages written
        without a chain entry (e.g. by a raw INSERT). Databases created before the chain
        existed report status "no_chain"; messages written before the chain started
        are counted as "unchained_before_chain_start", not as tampering.
        Limitation: someone who can rewrite the whole file can also rewrite the chain;
        compare ``head`` with a copy kept elsewhere (the run summary) to detect that.
        """
        conn = self._read_connection()
        if conn is None:
            return {"status": "empty", "messages": 0, "chained": 0, "head": None, "problems": []}
        with closing(conn):
            messages = conn.execute("SELECT rowid, message_id, body FROM messages ORDER BY rowid").fetchall()
            if not table_exists(conn, "message_chain"):
                return {"status": "no_chain", "messages": len(messages), "chained": 0, "head": None,
                        "problems": []}
            chain = conn.execute(
                "SELECT seq, message_id, body_sha256, chain_sha256 FROM message_chain ORDER BY seq").fetchall()
        problems = []
        by_id = {message_id: body for _, message_id, body in messages}
        chained_ids = [row[1] for row in chain]
        chained = set(chained_ids)
        first = next((i for i, (_, message_id, _) in enumerate(messages) if message_id in chained), len(messages))
        legacy = first
        for _, message_id, _ in messages[first:]:
            if message_id not in chained:
                problems.append({"message_id": message_id, "problem": "message without a chain entry"})
        head = GENESIS
        order = [m[1] for m in messages[first:] if m[1] in chained]
        if order != chained_ids[:len(order)]:
            problems.append({"message_id": None, "problem": "messages are not in chain order"})
        for _, message_id, digest, link in chain:
            body = by_id.get(message_id)
            if body is None:
                problems.append({"message_id": message_id, "problem": "chained message is missing"})
            elif _body_digest(body) != digest:
                problems.append({"message_id": message_id, "problem": "message body changed after it was written"})
            expected = _link(head, message_id, digest)
            if expected != link:
                problems.append({"message_id": message_id, "problem": "chain link does not match"})
            head = link
        return {"status": "intact" if not problems else "broken", "messages": len(messages),
                "chained": len(chain), "unchained_before_chain_start": legacy,
                "head": head if chain else None, "problems": problems[:50], "problem_count": len(problems)}
