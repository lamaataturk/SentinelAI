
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
"""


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
