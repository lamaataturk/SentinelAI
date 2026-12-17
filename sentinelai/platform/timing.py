"""Stage timestamps and latency metrics for the live pipeline (14 Dec 2026).

Stages recorded (wall clock = time.time() of the machine running the pipeline):

    flow      scheduled  when the replay clock reached the flow's start time (event time)
              ingest     when the record was handed to the Detection Agent
              detection  when its Random Forest score and rule decisions were done
    message   written    when an Alert / IncidentUpdate / Assessment / ContainmentAction /
                         ReportRequest was committed to shared memory (TimedMemory)
    report    written    when the Reporting Agent finished the report file

Only flows that raised an alert are stored (the others are counted in the run summary).
Flow event times are kept with each flow row.

Latency definitions (seconds of wall time). "Event" = the moment the replay clock reached
the flow's start time (its event time mapped to the wall clock), so every metric includes
any backlog of the pipeline:

    detection latency     alert written - event                            (per alert)
    ingest to alert       alert written - flow handed over (processing only)
    scoring time          detection done - flow handed over
    replay lag            flow handed over - event (how far the pipeline fell behind)
    time to incident      first IncidentUpdate written - event of its trigger flow
    time to assessment    first Assessment written - the same trigger
    time to containment   first automatic ContainmentAction written - the same trigger
    end to end            first report written - the same trigger
    incident update       version written - event of the newest flow it added (versions >= 2)

The trigger of an incident is the flow of the alert in its first version that arrived last
before that version was written: the arrival that made the incident exist. Anchoring on
the earliest alert instead would add the attack's own duration (event time compressed by
the replay speed), which is not processing latency.
"""
from __future__ import annotations

import sqlite3
import time
from contextlib import closing

import numpy as np

from sentinelai.platform.sqlite_access import connect_readonly, table_exists

SCHEMA = """
    CREATE TABLE IF NOT EXISTS stage_timings (
        item_kind TEXT NOT NULL,
        item_id TEXT NOT NULL,
        stage TEXT NOT NULL,
        wall_ts REAL NOT NULL,
        event_ts REAL,
        ref TEXT,
        PRIMARY KEY (item_kind, item_id, stage)
    );
    CREATE INDEX IF NOT EXISTS idx_stage_timings_ref ON stage_timings(ref);
"""

METRICS = ("detection_latency_s", "ingest_to_alert_s", "scoring_s", "replay_lag_s", "time_to_incident_s", "time_to_assessment_s",
           "time_to_containment_s", "end_to_end_s", "incident_update_s")


class TimingStore:
    def __init__(self, db_path):
        self.db_path = str(db_path)

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.executescript(SCHEMA)
        return conn

    def _insert(self, rows):
        if rows:
            with closing(self._connect()) as conn, conn:
                conn.executemany("INSERT OR IGNORE INTO stage_timings VALUES (?, ?, ?, ?, ?, ?)", rows)

    def record_flows(self, rows) -> None:
        """rows: (flow_id, alert_id, event_ts, ingest_wall, detection_wall[, scheduled_wall])."""
        out = []
        for row in rows:
            flow_id, alert_id, event_ts, ingest, detection = row[:5]
            scheduled = row[5] if len(row) > 5 else None
            out.append(("flow", flow_id, "ingest", ingest, event_ts, alert_id))
            out.append(("flow", flow_id, "detection", detection, event_ts, alert_id))
            if scheduled is not None:
                out.append(("flow", flow_id, "scheduled", scheduled, event_ts, alert_id))
        self._insert(out)

    def record_messages(self, messages, wall: float | None = None) -> None:
        wall = time.time() if wall is None else wall
        rows = []
        for m in messages:
            if m["message_type"] == "Alert":
                ref = next((r[5:] for r in m.get("evidence_refs", []) if r.startswith("flow:")), None)
            else:
                ref = m.get("incident_id")
            rows.append(("message", m["message_id"], "written", wall, None, ref))
        self._insert(rows)

    def record_report(self, request_id: str, incident_id: str, wall: float | None = None) -> None:
        self._insert([("report", request_id, "written", time.time() if wall is None else wall, None, incident_id)])

    def rows(self) -> list[tuple]:
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            if not table_exists(conn, "stage_timings"):
                return []
            return conn.execute("SELECT item_kind, item_id, stage, wall_ts, event_ts, ref FROM stage_timings").fetchall()


class TimedMemory:
    """SharedMemory wrapper that timestamps every message when it is committed."""

    def __init__(self, memory, timing: TimingStore):
        self._memory = memory
        self.timing = timing

    def __getattr__(self, name):
        return getattr(self._memory, name)

    def write(self, message):
        self._memory.write(message)
        self.timing.record_messages([message])

    def write_many(self, messages):
        messages = list(messages)
        self._memory.write_many(messages)
        self.timing.record_messages(messages)


# ---------------------------------------------------------------------- metrics
def summarize(values) -> dict:
    v = np.asarray([x for x in values if x is not None], dtype=float)
    if not len(v):
        return {"n": 0, "mean": None, "p50": None, "p95": None, "max": None}
    return {"n": int(len(v)), "mean": round(float(v.mean()), 4), "p50": round(float(np.percentile(v, 50)), 4),
            "p95": round(float(np.percentile(v, 95)), 4), "max": round(float(v.max()), 4)}


def latency_report(memory, timing: TimingStore | None = None) -> dict:
    """Per-alert and per-incident latencies plus mean / p50 / p95 / max of each metric."""
    timing = timing or TimingStore(memory.db_path)
    flows, written, reports = {}, {}, {}
    for kind, item, stage, wall, event, ref in timing.rows():
        if kind == "flow":
            flows.setdefault(item, {"event_ts": event, "alert_id": ref})[stage] = wall
        elif kind == "message":
            written[item] = wall
        elif kind == "report":
            reports.setdefault(ref, []).append(wall)

    alerts = {}
    for a in memory.read("Alert"):
        flow_id = next((r[5:] for r in a["evidence_refs"] if r.startswith("flow:")), None)
        f = flows.get(flow_id)
        if f is None or a["message_id"] not in written:
            continue
        w = written[a["message_id"]]
        anchor = f.get("scheduled") or f.get("ingest")
        alerts[a["message_id"]] = {
            "alert_id": a["message_id"], "flow_id": flow_id, "event_ts": f["event_ts"],
            "event_wall": anchor, "written": w,
            "detection_latency_s": w - anchor if anchor else None,
            "ingest_to_alert_s": w - f["ingest"] if f.get("ingest") else None,
            "scoring_s": f["detection"] - f["ingest"] if f.get("detection") and f.get("ingest") else None,
            "replay_lag_s": f["ingest"] - f["scheduled"] if f.get("scheduled") and f.get("ingest") else None,
        }

    updates = {}
    for u in memory.read("IncidentUpdate"):
        updates.setdefault(u["incident_id"], []).append(u)
    first_written = lambda msgs: min((written[m["message_id"]] for m in msgs if m["message_id"] in written),
                                     default=None)
    assessments, containments = {}, {}
    for a in memory.read("Assessment"):
        assessments.setdefault(a["incident_id"], []).append(a)
    for c in memory.read("ContainmentAction"):
        if c["producer"] == "response_agent":
            containments.setdefault(c["incident_id"], []).append(c)

    incidents, update_latencies = [], []
    for incident_id, versions in updates.items():
        versions.sort(key=lambda u: u["version"])
        first = versions[0]
        w1 = written.get(first["message_id"])
        arrivals = [alerts[a]["event_wall"] for a in first["alert_ids"]
                    if a in alerts and alerts[a]["event_wall"] is not None and w1 is not None and alerts[a]["event_wall"] <= w1]
        if w1 is None or not arrivals:
            continue
        trigger = max(arrivals)
        trigger_alert = next(a for a in first["alert_ids"] if a in alerts and alerts[a]["event_wall"] == trigger)
        row = {"incident_id": incident_id, "network": first["network"], "versions": len(versions),
               "alerts": len(versions[-1]["alert_ids"]), "trigger_alert": trigger_alert,
               "trigger_event_ts": alerts[trigger_alert]["event_ts"]}
        a_wall = first_written(assessments.get(incident_id, []))
        c_wall = first_written(containments.get(incident_id, []))
        r_wall = min(reports.get(incident_id, []), default=None)
        row["time_to_incident_s"] = w1 - trigger
        row["time_to_assessment_s"] = a_wall - trigger if a_wall is not None else None
        row["time_to_containment_s"] = c_wall - trigger if c_wall is not None else None
        row["end_to_end_s"] = r_wall - trigger if r_wall is not None else None
        previous = set(first["alert_ids"])
        for u in versions[1:]:
            new = [alerts[a]["event_wall"] for a in set(u["alert_ids"]) - previous
                   if a in alerts and alerts[a]["event_wall"] is not None]
            w = written.get(u["message_id"])
            if new and w is not None and w >= max(new):
                update_latencies.append(w - max(new))
            previous = set(u["alert_ids"])
        incidents.append(row)

    alert_rows = list(alerts.values())
    summary = {
        "detection_latency_s": summarize(r["detection_latency_s"] for r in alert_rows),
        "ingest_to_alert_s": summarize(r["ingest_to_alert_s"] for r in alert_rows),
        "scoring_s": summarize(r["scoring_s"] for r in alert_rows),
        "replay_lag_s": summarize(r["replay_lag_s"] for r in alert_rows),
        "time_to_incident_s": summarize(r["time_to_incident_s"] for r in incidents),
        "time_to_assessment_s": summarize(r["time_to_assessment_s"] for r in incidents),
        "time_to_containment_s": summarize(r["time_to_containment_s"] for r in incidents),
        "end_to_end_s": summarize(r["end_to_end_s"] for r in incidents),
        "incident_update_s": summarize(update_latencies),
    }
    incidents.sort(key=lambda r: r["trigger_event_ts"] or 0)
    return {"summary": summary, "incidents": incidents, "alerts_measured": len(alert_rows),
            "definitions": {
                "detection_latency_s": "alert written - replay clock reached the flow's start (event)",
                "ingest_to_alert_s": "alert written - flow handed to the Detection Agent (processing only)",
                "scoring_s": "features + RF score + rules done - flow handed over",
                "replay_lag_s": "flow handed over - event (backlog of the pipeline)",
                "time_to_incident_s": "first IncidentUpdate written - event of the trigger flow",
                "time_to_assessment_s": "first Assessment written - event of the trigger flow",
                "time_to_containment_s": "first automatic ContainmentAction written - event of the trigger flow",
                "end_to_end_s": "first report written - event of the trigger flow",
                "incident_update_s": "later version written - event of the newest added flow",
            }}


def results_table(report: dict, title: str = "") -> str:
    """Markdown table for the slides: mean, p50, p95, max per metric (seconds)."""
    names = {"detection_latency_s": "Detection latency (event to alert)",
             "ingest_to_alert_s": "Ingest to alert (processing only)", "scoring_s": "Scoring (features+RF+rules)",
             "replay_lag_s": "Replay lag", "time_to_incident_s": "Time to incident",
             "time_to_assessment_s": "Time to assessment", "time_to_containment_s": "Time to containment",
             "end_to_end_s": "End to end (to report)", "incident_update_s": "Incident update"}
    fmt = lambda v: "n/a" if v is None else (f"{v * 1000:.1f} ms" if v < 1 else f"{v:.2f} s")
    lines = ([f"**{title}**", ""] if title else []) + [
        "| Metric | n | Mean | p50 | p95 | Max |", "|---|---:|---:|---:|---:|---:|"]
    for key, label in names.items():
        s = report["summary"][key]
        lines.append(f"| {label} | {s['n']:,} | {fmt(s['mean'])} | {fmt(s['p50'])} | {fmt(s['p95'])} | {fmt(s['max'])} |")
    return "\n".join(lines) + "\n"
