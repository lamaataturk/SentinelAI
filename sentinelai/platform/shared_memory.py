
import json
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
