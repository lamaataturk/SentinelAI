"""Every captured flow, stored while the capture runs (table live_flows in the run's database).

Before this, a live run kept its flows in memory and wrote features_<network>.csv at the end, so
the evidence explorer could not open a flow that an alert cited. A flow is written before it is
scored (an alert can cite it at once) and completed with its score right after.
"""
from __future__ import annotations

import csv
from datetime import datetime
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from sentinelai.platform.sqlite_access import connect_readonly, table_exists

COLUMNS = ("flow_id", "network", "start_ms", "end_ms", "src_ip", "dst_ip", "src_port", "dst_port", "bytes",
           "packets", "protocol_name")
SCHEMA = """
    CREATE TABLE IF NOT EXISTS live_flows (
        flow_id TEXT PRIMARY KEY NOT NULL, network TEXT, start_ms REAL, end_ms REAL, src_ip TEXT, dst_ip TEXT,
        src_port INTEGER, dst_port INTEGER, bytes INTEGER, packets INTEGER, protocol_name TEXT,
        answered INTEGER, scored_at REAL, rf_score REAL, flagged INTEGER, rule_hits TEXT);
"""


class LiveFlowStore:
    def __init__(self, db_path):
        self.db_path = str(db_path)
        with closing(self._connect()) as conn, conn:
            conn.executescript(SCHEMA)

    def _connect(self):
        return sqlite3.connect(self.db_path, timeout=30)

    def add(self, flows: list[dict], answered: dict | None = None) -> None:
        answered = answered or {}
        rows = [tuple(f.get(c) for c in COLUMNS)
                + (None if f["flow_id"] not in answered else int(answered[f["flow_id"]]),) for f in flows]
        with closing(self._connect()) as conn, conn:
            conn.executemany(f"INSERT OR IGNORE INTO live_flows ({', '.join(COLUMNS)}, answered) "
                             f"VALUES ({', '.join('?' * (len(COLUMNS) + 1))})", rows)

    def scored(self, flows, scores, flagged, hits, at: float) -> None:
        with closing(self._connect()) as conn, conn:
            conn.executemany("UPDATE live_flows SET scored_at = ?, rf_score = ?, flagged = ?, rule_hits = ? "
                             "WHERE flow_id = ?",
                             [(at, float(s), int(f), json.dumps(h), flow["flow_id"])
                              for flow, s, f, h in zip(flows, scores, flagged, hits)])


def _row(row: sqlite3.Row) -> dict:
    out = dict(row)
    out["rule_hits"] = json.loads(out["rule_hits"]) if out.get("rule_hits") else []
    for key in ("answered", "flagged"):
        out[key] = None if out.get(key) is None else bool(out[key])
    return out


def query_flows(db_path, where: str = "", params=(), limit: int | None = None) -> list[dict]:
    """Rows of live_flows (with their rowid), or [] when this database has none."""
    conn = connect_readonly(db_path)
    if conn is None:
        return []
    with closing(conn):
        if not table_exists(conn, "live_flows"):
            return []
        conn.row_factory = sqlite3.Row
        sql = f"SELECT rowid AS seq, * FROM live_flows {where}" + (f" LIMIT {int(limit)}" if limit else "")
        return [_row(r) for r in conn.execute(sql, params)]


def flow_count(db_path) -> int | None:
    conn = connect_readonly(db_path)
    if conn is None:
        return None
    with closing(conn):
        return conn.execute("SELECT COUNT(*) FROM live_flows").fetchone()[0] if table_exists(conn, "live_flows") else None


def run_csv(db_path) -> Path | None:
    """features_<network>.csv that run_capture.py writes next to its database when it ends."""
    found = sorted(Path(db_path).parent.glob("features_*.csv"))
    return found[0] if len(found) == 1 else None


def feature_flows(path) -> list[dict]:
    """The rows of a small feature file (the demo fixtures) in the same shape. The label columns are not read."""
    out = []
    try:
        with Path(path).open(encoding="utf-8", newline="") as f:
            for n, r in enumerate(csv.DictReader(f), 1):
                start, end = (datetime.fromisoformat(r[k].replace("Z", "+00:00")).timestamp() * 1000 for k in ("start_time", "end_time"))
                out.append({"seq": n, "flow_id": r["flow_id"], "network": r["network"], "start_ms": start, "end_ms": end,
                            "src_ip": r["src_ip"], "dst_ip": r["dst_ip"], "src_port": int(float(r["src_port"])),
                            "dst_port": int(float(r["dst_port"])), "bytes": int(float(r["bytes"])), "packets": int(float(r["packets"])),
                            "protocol_name": {6: "TCP", 17: "UDP"}.get(int(float(r["protocol"])), r["protocol"]),
                            "answered": None, "scored_at": None, "rf_score": None, "flagged": None, "rule_hits": []})
    except (OSError, KeyError, TypeError, ValueError):
        return []
    return out


def csv_flows(db_path) -> list[dict]:
    """The saved flows of a capture made before live_flows existed. Nothing is inferred for them:
    score, flag and answer stay None."""
    path = run_csv(db_path)
    if path is None:
        return []
    out = []
    with path.open(encoding="utf-8", newline="") as f:
        for n, r in enumerate(csv.DictReader(f), 1):
            try:
                out.append({"seq": n, "flow_id": r["flow_id"], "network": r["network"], "start_ms": float(r["start_ms"]),
                            "end_ms": float(r["end_ms"]), "src_ip": r["src_ip"], "dst_ip": r["dst_ip"],
                            "src_port": int(float(r["src_port"])), "dst_port": int(float(r["dst_port"])),
                            "bytes": int(float(r["bytes"])), "packets": int(float(r["packets"])),
                            "protocol_name": r["protocol_name"], "answered": None, "scored_at": None,
                            "rf_score": None, "flagged": None, "rule_hits": []})
            except (KeyError, TypeError, ValueError):
                continue                       # an unreadable line is skipped, never repaired
    return out
