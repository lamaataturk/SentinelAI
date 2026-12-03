"""Append-only evidence records and links in SentinelAI's shared SQLite database."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone

from sentinelai.contracts.evidence import EvidenceEvent, EvidenceContractError
from sentinelai.platform.sqlite_read import connect_readonly


class EvidenceConflict(ValueError):
    """An existing source record ID was reused with different evidence content."""


def _canonical(event: EvidenceEvent) -> str:
    value = event.to_dict()
    value["ingested_at"] = None  # repeated ingestion time must not make an identical record conflict
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _has_tables(conn, *names) -> bool:
    found = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return set(names) <= found


class EvidenceStore:
    # Created on the first write only: opening or reading a database (for example a real run
    # database served by the API) must not change it.
    SCHEMA = """
                CREATE TABLE IF NOT EXISTS evidence_events (
                    source_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    network TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    body TEXT NOT NULL,
                    PRIMARY KEY (source_id, event_id)
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_network_time
                    ON evidence_events(network, observed_at);
                CREATE TABLE IF NOT EXISTS evidence_links (
                    source_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    incident_version INTEGER NOT NULL,
                    match_method TEXT NOT NULL,
                    match_status TEXT NOT NULL,
                    matched_alert_id TEXT,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (source_id, event_id, incident_id, incident_version, match_method)
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_links_incident
                    ON evidence_links(incident_id, incident_version);
            """

    def __init__(self, db_path):
        self.db_path = str(db_path)

    def _ready(self, conn) -> bool:
        return _has_tables(conn, "evidence_events", "evidence_links")


    def append(self, events, *, allow_synthetic=False) -> dict:
        inserted = duplicates = 0
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.executescript(self.SCHEMA)
            for event in events:
                if not isinstance(event, EvidenceEvent):
                    raise EvidenceContractError("EvidenceStore accepts EvidenceEvent records")
                event.validate()
                if event.provenance.origin == "synthetic_demo" and not allow_synthetic:
                    raise EvidenceContractError("synthetic_demo evidence is disabled for runtime ingestion")
                source_id, event_id = event.provenance.source_id, event.event_id
                existing = conn.execute(
                    "SELECT body FROM evidence_events WHERE source_id=? AND event_id=?",
                    (source_id, event_id),
                ).fetchone()
                if existing:
                    stored = EvidenceEvent.from_dict(json.loads(existing[0]))
                    if _canonical(stored) != _canonical(event):
                        raise EvidenceConflict(f"conflicting evidence for {source_id}/{event_id}")
                    duplicates += 1
                    continue
                saved = event if event.ingested_at else replace(event, ingested_at=_utc_now())
                conn.execute(
                    "INSERT INTO evidence_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (source_id, event_id, event.source_type, event.network, event.observed_at,
                     event.provenance.origin, event.provenance.verification_status,
                     json.dumps(saved.to_dict(), sort_keys=True, allow_nan=False)),
                )
                inserted += 1
        return {"inserted": inserted, "duplicates": duplicates}

    def read(self, *, incident_id=None, version=None, include_synthetic=False):
        query = "SELECT e.body FROM evidence_events e"
        params = []
        if incident_id is not None:
            query += (" JOIN evidence_links l ON l.source_id=e.source_id AND l.event_id=e.event_id "
                      "WHERE l.incident_id=?")
            params.append(incident_id)
            if version is not None:
                query += " AND l.incident_version=?"
                params.append(version)
        elif version is not None:
            raise ValueError("version requires incident_id")
        if not include_synthetic:
            query += " AND e.origin!='synthetic_demo'" if "WHERE" in query else " WHERE e.origin!='synthetic_demo'"
        query += " ORDER BY e.observed_at, e.source_id, e.event_id"
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            rows = conn.execute(query, params).fetchall() if self._ready(conn) else []
        return [EvidenceEvent.from_dict(json.loads(row[0])) for row in rows]

    def link(self, event: EvidenceEvent, incident_id: str, version: int, *, method: str,
             status: str, matched_alert_id: str | None = None) -> None:
        self.link_many([(event, incident_id, version, method, status, matched_alert_id)])

    def link_many(self, links) -> None:
        """Append a batch of correlations in one transaction."""
        created_at = _utc_now()
        rows = [(event.provenance.source_id, event.event_id, incident_id, version,
                 method, status, matched_alert_id, created_at)
                for event, incident_id, version, method, status, matched_alert_id in links]
        if not rows:
            return
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.executescript(self.SCHEMA)
            conn.executemany("""INSERT OR IGNORE INTO evidence_links
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", rows)

    def links_for_incident(self, incident_id: str, version: int | None = None) -> list[dict]:
        query = "SELECT source_id,event_id,incident_version,match_method,match_status,matched_alert_id,created_at " \
                "FROM evidence_links WHERE incident_id=?"
        params = [incident_id]
        if version is not None:
            query += " AND incident_version=?"
            params.append(version)
        query += " ORDER BY created_at,source_id,event_id"
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            if not self._ready(conn):
                return []
            return [dict(zip(("source_id", "event_id", "incident_version", "match_method",
                              "match_status", "matched_alert_id", "created_at"), row))
                    for row in conn.execute(query, params)]

    def records_for_incident(self, incident_id: str, version: int | None = None, *,
                             limit: int | None = None, offset: int = 0) -> list[dict]:
        query = """SELECT e.body,l.incident_version,l.match_method,l.match_status,
                          l.matched_alert_id,l.created_at
                   FROM evidence_events e JOIN evidence_links l
                   ON l.source_id=e.source_id AND l.event_id=e.event_id
                   WHERE l.incident_id=? AND e.origin!='synthetic_demo'"""
        params = [incident_id]
        if version is not None:
            query += " AND l.incident_version=?"
            params.append(version)
        query += " ORDER BY e.observed_at,e.source_id,e.event_id"
        if limit is not None:
            if limit < 1 or offset < 0:
                raise ValueError("limit must be positive and offset nonnegative")
            query += " LIMIT ? OFFSET ?"
            params.extend((limit, offset))
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            rows = conn.execute(query, params).fetchall() if self._ready(conn) else []
        records = []
        for body, incident_version, method, status, alert_id, linked_at in rows:
            event = json.loads(body)
            records.append({
                "event": event, "incident_version": incident_version,
                "match_method": method, "match_status": status, "matched_alert_id": alert_id,
                "linked_at": linked_at, "inference_eligible": False,
                "support": "context_only",
            })
        return records

    def count_for_incident(self, incident_id: str, version: int | None = None) -> int:
        query = """SELECT COUNT(*) FROM evidence_events e JOIN evidence_links l
                   ON l.source_id=e.source_id AND l.event_id=e.event_id
                   WHERE l.incident_id=? AND e.origin!='synthetic_demo'"""
        params = [incident_id]
        if version is not None:
            query += " AND l.incident_version=?"
            params.append(version)
        conn = connect_readonly(self.db_path)
        if conn is None:
            return 0
        with closing(conn):
            return conn.execute(query, params).fetchone()[0] if self._ready(conn) else 0


def correlate_event(event: EvidenceEvent, incidents: list[dict], alerts: list[dict],
                    *, window_seconds: int = 900, _index: dict | None = None) -> list[dict]:
    """Link by explicit alert/flow ID first, then same-network entity and event time.

    Ambiguous entity/time matches are retained with an ambiguous status and are not
    eligible for framework mapping. This does not merge incidents or mutate messages.
    """
    if _index is None:
        _index = _build_correlation_index(incidents, alerts)
    alert_ids = set()
    direct_alert = event.identifiers.get("alert_id")
    flow_id = event.identifiers.get("flow_id")
    if (event.network, direct_alert) in _index["alert_to_incidents"]:
        alert_ids.add(direct_alert)
    if flow_id:
        alert_ids.update(_index["flow_to_alerts"].get((event.network, flow_id), ()))
    exact_ids = {inc_id for alert_id in alert_ids
                 for inc_id in _index["alert_to_incidents"].get((event.network, alert_id), ())}
    exact = [_index["incidents"][inc_id] for inc_id in sorted(exact_ids)]
    if exact:
        exact_status = "ambiguous" if len(exact) > 1 else "matched"
        return [{"incident_id": inc["incident_id"], "version": inc["version"],
                 "method": "alert_or_flow_id", "status": exact_status,
                 "matched_alert_id": sorted(alert_ids.intersection(inc["alert_ids"]))[0]}
                for inc in exact]

    event_entities = {v.casefold() for v in (event.host_id, event.hostname) if v}
    event_entities.update(v for v in (event.src_ip, event.dst_ip) if v)
    observed = datetime.fromisoformat(event.observed_at.replace("Z", "+00:00"))
    candidate_ids = {inc_id for entity in event_entities
                     for inc_id in _index["entity_to_incidents"].get((event.network, entity), ())}
    candidates = []
    for inc_id in sorted(candidate_ids):
        inc = _index["incidents"][inc_id]
        start = datetime.fromisoformat(inc["start_time"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(inc["end_time"].replace("Z", "+00:00"))
        if start.timestamp() - window_seconds <= observed.timestamp() <= end.timestamp() + window_seconds:
            candidates.append((inc, "matched" if start <= observed <= end else "delayed_match"))
    status = "ambiguous" if len(candidates) > 1 else None
    return [{"incident_id": inc["incident_id"], "version": inc["version"],
             "method": "same_network_entity_time", "status": status or temporal_status,
             "matched_alert_id": None}
            for inc, temporal_status in candidates]


def _build_correlation_index(incidents: list[dict], alerts: list[dict]) -> dict:
    """Build batch lookup tables once; exact links stay O(1) per event."""
    index = {"incidents": {}, "alert_to_incidents": {}, "flow_to_alerts": {},
             "entity_to_incidents": {}}
    known_alerts = {(a.get("network"), a.get("message_id")) for a in alerts}
    for incident in incidents:
        inc_id = incident["incident_id"]
        index["incidents"][inc_id] = incident
        network = incident.get("network")
        for alert_id in incident.get("alert_ids", []):
            if (network, alert_id) in known_alerts:
                index["alert_to_incidents"].setdefault((network, alert_id), set()).add(inc_id)
        entities = {str(v).casefold() for v in incident.get("entities", {}).get("hosts", []) if v}
        entities.update(str(v) for v in incident.get("entities", {}).get("ips", []) if v)
        for entity in entities:
            index["entity_to_incidents"].setdefault((network, entity), set()).add(inc_id)
    for alert in alerts:
        network = alert.get("network")
        alert_id = alert.get("message_id")
        if (network, alert_id) not in index["alert_to_incidents"]:
            continue
        for ref in alert.get("evidence_refs", []):
            if ref.startswith("flow:") and ref[5:]:
                index["flow_to_alerts"].setdefault((network, ref[5:]), set()).add(alert_id)
    return index
