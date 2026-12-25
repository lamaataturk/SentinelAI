"""Attack Simulation Lab runner: synthetic flows -> the real agents, in the isolated lab database.

One LabRunner lives in the lab-mode API process. A run:
  1. generates SYNTHETIC flow records for one scenario (sentinelai/lab/generator.py),
  2. stores them in the lab database (table lab_flows) so every alert's flow can be shown,
  3. feeds them in start-time order to the StreamingDetectionAgent - Habiba's FlowFeatureExtractor
     (the 11 features), the trained Random Forest bundle and the detection rules (fixed bundle
     thresholds, so repeated runs are comparable),
  4. lets the EventDispatcher carry every new message through the Investigation, Response
     (containment on the SIMULATED enforcement layer only) and Reporting agents,
  5. records what the agents produced for this run (table lab_runs).

Nothing is predicted, scored, mapped or decided here; the runner only reads what the agents wrote.
The lab database is its own file (data/platform/lab/sentinelai_lab.db); Demo and Live are never opened.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path

from sentinelai.lab.generator import NETWORK, SCENARIOS, SOURCE_LABEL, SPAN_MS, generate_flows
from sentinelai.platform.metadata import set_meta

LAB_SCHEMA = """
CREATE TABLE IF NOT EXISTS lab_runs (
    run_id TEXT PRIMARY KEY, run_number INTEGER NOT NULL, scenario TEXT NOT NULL,
    started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL, flows INTEGER,
    first_event TEXT, last_event TEXT, first_ms REAL, last_ms REAL, result TEXT, error TEXT
);
CREATE TABLE IF NOT EXISTS lab_flows (
    flow_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, start_ms REAL NOT NULL, flow TEXT NOT NULL,
    features TEXT
);
CREATE INDEX IF NOT EXISTS idx_lab_flows_run ON lab_flows(run_id);
"""
FEATURE_NAMES = ["duration_s", "bytes", "packets", "bytes_per_packet", "dst_port", "protocol",
                 "win5_conn_count", "win5_distinct_dst_ports", "win5_distinct_dst_hosts",
                 "win5_dns_count", "win5_dns_avg_bytes"]


def _iso(ms: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ms / 1000.0))


def ensure_lab_tables(db_path) -> None:
    with closing(sqlite3.connect(str(db_path))) as conn, conn:
        conn.executescript(LAB_SCHEMA)


def lab_flow_ids(db_path) -> set[str]:
    if not Path(db_path).is_file():
        return set()
    with closing(sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True)) as conn:
        try:
            return {r[0] for r in conn.execute("SELECT flow_id FROM lab_flows")}
        except sqlite3.OperationalError:
            return set()


def lab_flow(db_path, flow_id: str) -> dict | None:
    """The stored synthetic flow and the 11 features the Detection Agent computed for it."""
    if not Path(db_path).is_file():
        return None
    with closing(sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True)) as conn:
        try:
            row = conn.execute("SELECT flow, features, run_id FROM lab_flows WHERE flow_id = ?",
                               (flow_id,)).fetchone()
        except sqlite3.OperationalError:
            return None
    if row is None:
        return None
    flow, features = json.loads(row[0]), json.loads(row[1]) if row[1] else {}
    return {"flow_id": flow_id, "record_origin": "synthetic", "lab_run": row[2],
            "start_time": _iso(flow["start_ms"]), "end_time": _iso(flow["end_ms"]),
            **{k: flow[k] for k in ("network", "src_ip", "dst_ip", "src_port", "protocol_name")},
            **features}


def list_runs(db_path, limit: int = 50) -> list[dict]:
    if not Path(db_path).is_file():
        return []
    with closing(sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True)) as conn:
        try:
            rows = conn.execute("SELECT run_id, run_number, scenario, started_at, finished_at, status, flows, "
                                "first_event, last_event, result, error FROM lab_runs "
                                "ORDER BY run_number DESC LIMIT ?", (limit,)).fetchall()
        except sqlite3.OperationalError:
            return []
    keys = ("run_id", "run_number", "scenario", "started_at", "finished_at", "status", "flows",
            "first_event", "last_event", "result", "error")
    runs = []
    for r in rows:
        item = dict(zip(keys, r))
        item["result"] = json.loads(item["result"]) if item["result"] else None
        runs.append(item)
    return runs


def run_flows(db_path, run_id: str, limit: int = 12) -> dict:
    """A sample of one run's synthetic flows with their 11 computed features: the flows of the
    host that sent the most flows to the most ports/hosts first, then ordinary flows."""
    if not Path(db_path).is_file():
        return {"items": [], "total": 0}
    with closing(sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True)) as conn:
        try:
            rows = conn.execute("SELECT flow_id, flow, features FROM lab_flows WHERE run_id = ? ORDER BY start_ms",
                                (run_id,)).fetchall()
        except sqlite3.OperationalError:
            return {"items": [], "total": 0}
    items = []
    for flow_id, flow, features in rows:
        f, feats = json.loads(flow), json.loads(features) if features else {}
        items.append({"flow_id": flow_id, "start_time": _iso(f["start_ms"]), "src_ip": f["src_ip"],
                      "dst_ip": f["dst_ip"], "protocol_name": f["protocol_name"], **feats})
    # show the most active source host first (by flow count): for the attack scenarios that is the
    # scanner / the DNS host; the ordering uses only flow counts, never a label or an alert
    counts: dict[str, int] = {}
    for it in items:
        counts[it["src_ip"]] = counts.get(it["src_ip"], 0) + 1
    busiest = max(counts, key=counts.get) if counts else None
    top = [it for it in items if it["src_ip"] == busiest]
    rest = [it for it in items if it["src_ip"] != busiest]
    half = max(1, limit // 2)
    sample = top[-half:] + rest[:limit - min(half, len(top))]
    return {"items": sample, "total": len(items), "busiest_source": busiest,
            "busiest_source_flows": counts.get(busiest, 0)}


class LabRunner:
    def __init__(self, settings, model_path):
        from sentinelai.detection.stream import StreamingDetectionAgent
        from sentinelai.investigation import InvestigationAgent
        from sentinelai.platform.live import EventDispatcher
        from sentinelai.platform.shared_memory import SharedMemory
        from sentinelai.platform.timing import TimedMemory, TimingStore
        from sentinelai.reporting.reporting_agent import ReportingAgent
        from sentinelai.response.containment import ContainmentEngine
        from sentinelai.response.enforcement import SimulatedEnforcement
        from sentinelai.response.response_agent import DEMO_ASSET_INVENTORY, ResponseAgent

        if settings.mode != "lab":
            raise ValueError("the Attack Simulation Lab only runs in lab mode (its own database)")
        self.db_path = Path(settings.db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.reports_dir = Path(settings.reports_dir)
        self.lock = threading.Lock()
        base = SharedMemory(str(self.db_path))
        base.initialize()
        ensure_lab_tables(self.db_path)
        set_meta(self.db_path, "data_source", "lab_synthetic")
        set_meta(self.db_path, "live_source", SOURCE_LABEL)
        self.timing = TimingStore(self.db_path)
        self.memory = TimedMemory(base, self.timing)
        self.base = base
        # fixed (bundle) rule thresholds: the same scenario gives comparable results every run
        self.detector = StreamingDetectionAgent(model_path, self.memory, adaptive=False, timing=self.timing)
        inventory = {k: dict(v) for k, v in DEMO_ASSET_INVENTORY.items()}
        self.response = ResponseAgent(asset_inventory=inventory,
                                      containment=ContainmentEngine(SimulatedEnforcement(self.db_path), inventory))
        self.reporting = ReportingAgent(self.reports_dir, flow_ids=lab_flow_ids(self.db_path))
        self.dispatcher = EventDispatcher(self.memory, InvestigationAgent(external_sources=[]), self.response,
                                          self.reporting, timing=self.timing, reports="latest",
                                          report_interval_s=0.0)
        # messages already in the lab database were handled by an earlier process: start after them
        with closing(sqlite3.connect(str(self.db_path))) as conn:
            self.dispatcher.cursor = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM messages").fetchone()[0]
            self._last_ms = conn.execute("SELECT COALESCE(MAX(start_ms), 0) FROM lab_flows").fetchone()[0]
            self._runs = conn.execute("SELECT COUNT(*) FROM lab_runs").fetchone()[0]

    def run(self, scenario: str) -> dict:
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario {scenario!r}; choose one of {sorted(SCENARIOS)}")
        with self.lock:
            return self._run(scenario)

    def _run(self, scenario: str) -> dict:
        number = self._runs + 1
        run_id = f"labrun-{number:04d}"
        now_ms = time.time() * 1000.0
        # event time: the last 4 minutes, always after the previous run (window features stay past-only)
        start_ms = max(now_ms - SPAN_MS, self._last_ms + 1_000.0)
        flows = generate_flows(scenario, number, start_ms, seed=None)
        started = _iso(now_ms)
        records = flows.to_dict("records")
        with closing(sqlite3.connect(str(self.db_path))) as conn, conn:
            conn.execute("INSERT INTO lab_runs (run_id, run_number, scenario, started_at, status, flows, first_event, "
                         "last_event, first_ms, last_ms) VALUES (?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)",
                         (run_id, number, scenario, started, len(records), _iso(records[0]["start_ms"]),
                          _iso(records[-1]["start_ms"]), records[0]["start_ms"], records[-1]["start_ms"]))
            conn.executemany("INSERT INTO lab_flows (flow_id, run_id, start_ms, flow) VALUES (?, ?, ?, ?)",
                             [(r["flow_id"], run_id, r["start_ms"], json.dumps(r, default=_plain)) for r in records])
        self._runs, self._last_ms = number, records[-1]["start_ms"]
        try:
            t0 = time.perf_counter()
            alert_ids, rows, flagged, rf_flagged = [], [], 0, 0
            for i in range(0, len(records), 256):
                result = self.detector.process(records[i:i + 256])
                rows.extend(result.rows)
                flagged += sum(bool(f) for f in result.flagged)
                alert_ids += [a["message_id"] for a in result.alerts]
                rf_flagged += sum(1 for a in result.alerts if a["detector"] in ("rf", "hybrid"))
            detect_s = time.perf_counter() - t0
            with closing(sqlite3.connect(str(self.db_path))) as conn, conn:
                conn.executemany("UPDATE lab_flows SET features = ? WHERE flow_id = ?",
                                 [(json.dumps({k: _plain(row[k]) for k in FEATURE_NAMES}), row["flow_id"])
                                  for row in rows])
            # the Reporting Agent validates every flow: reference against the lab flows stored so far
            self.reporting.flow_ids = lab_flow_ids(self.db_path)
            self.dispatcher.reporting_agent.flow_ids = self.reporting.flow_ids
            t1 = time.perf_counter()
            while self.dispatcher.drain():
                pass
            self.dispatcher.flush_reports(force=True)
            agents_s = time.perf_counter() - t1
            result = self._summary(run_id, scenario, len(records), alert_ids, rf_flagged, detect_s, agents_s)
            status, error = "finished", None
        except Exception as exc:  # noqa: BLE001 - recorded on the run and returned to the dashboard
            result, status, error = None, "failed", f"{type(exc).__name__}: {exc}"
        with closing(sqlite3.connect(str(self.db_path))) as conn, conn:
            conn.execute("UPDATE lab_runs SET finished_at = ?, status = ?, result = ?, error = ? WHERE run_id = ?",
                         (_iso(time.time() * 1000.0), status, json.dumps(result) if result else None, error, run_id))
        if error:
            raise RuntimeError(f"lab run {run_id} failed: {error}")
        return next(r for r in list_runs(self.db_path, limit=1) if r["run_id"] == run_id)

    def _summary(self, run_id, scenario, n_flows, alert_ids, rf_flagged, detect_s, agents_s) -> dict:
        """What the agents wrote for this run's alerts (read back from shared memory)."""
        wanted = set(alert_ids)
        alerts = [a for a in self.base.read("Alert") if a["message_id"] in wanted]
        latest: dict[str, dict] = {}
        for u in self.base.read("IncidentUpdate"):
            if wanted & set(u["alert_ids"]) and (u["incident_id"] not in latest
                                                 or u["version"] > latest[u["incident_id"]]["version"]):
                latest[u["incident_id"]] = u
        assessments = {}
        for a in self.base.read("Assessment"):
            if a["incident_id"] in latest:
                assessments[a["incident_id"]] = a            # stored order: the last one is current
        actions = [m for m in self.base.read("ContainmentAction") if m["incident_id"] in latest]
        requests = [m for m in self.base.read("ReportRequest") if m["incident_id"] in latest]
        detectors, rules = {}, {}
        for a in alerts:
            detectors[a["detector"]] = detectors.get(a["detector"], 0) + 1
            for r in a["rule_hits"]:
                rules[r] = rules.get(r, 0) + 1
        return {
            "scenario": scenario, "title": SCENARIOS[scenario]["title"], "network": NETWORK,
            "record_origin": "synthetic", "flows_generated": n_flows, "alerts": len(alerts),
            "alerts_by_detector": detectors, "alerts_by_rule": rules, "rf_flagged_alerts": rf_flagged,
            "example_alerts": alert_ids[:5],
            "incidents": [{
                "incident_id": i, "version": u["version"], "alerts": len(u["alert_ids"]),
                "techniques": [f"{t['technique_id']} ({t['support']})" for t in u["candidate_techniques"]],
                "severity": assessments.get(i, {}).get("severity"),
                "policy_rule_id": assessments.get(i, {}).get("policy_rule_id"),
            } for i, u in latest.items()],
            "containment": [{"action_id": m["action_id"], "action": m["action"], "operation": m["operation"],
                             "target": (m.get("target") or {}).get("value"), "incident_id": m["incident_id"]}
                            for m in actions],
            "reports": [r["message_id"] for r in requests
                        if (self.reports_dir / f"{r['message_id']}.md").is_file()],
            "detection_seconds": round(detect_s, 3), "agents_seconds": round(agents_s, 3),
        }


def _plain(value):
    """numpy scalars -> plain Python for JSON."""
    return value.item() if hasattr(value, "item") else value
