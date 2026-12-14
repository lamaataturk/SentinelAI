"""Read model and analyst actions for the live features (14 Dec 2026).

Used by the API (api.py) for four dashboard pages:

* Live feed: the replay status written by scripts/run_live.py and the newest messages.
* Adaptive rules: current thresholds per network, the versioned change log, safety events,
  analyst alert feedback (confirm / reject) and the reset to the tuned thresholds.
* Containment: actions on the simulated enforcement layer, mock firewall and blocklist,
  per-incident containment report, and the analyst's undo / confirmation.
* Timing: stage latencies (sentinelai/platform/timing.py).

Analyst writes go only to: alert_feedback, rule_threshold_log (reset), and analyst
ContainmentAction messages plus the simulated tables they change. Nothing real is touched.
"""
from __future__ import annotations

import json
from contextlib import closing

from sentinelai.detection.adaptive import DEFAULT_BOUNDS, ThresholdStore
from sentinelai.platform.metadata import get_meta, message_count
from sentinelai.platform.timing import TimingStore, latency_report, results_table
from sentinelai.response.containment import (ContainmentError, action_states, analyst_decision,
                                             containment_report)
from sentinelai.response.enforcement import SimulatedEnforcement


class Operations:
    def __init__(self, service):
        self.service = service
        self.db_path = str(service.settings.db_path)
        self.memory = service.memory
        self.thresholds = ThresholdStore(self.db_path)
        self.enforcement = SimulatedEnforcement(self.db_path)
        self.timing = TimingStore(self.db_path)
        self._timing_cache = None

    # ------------------------------------------------------------------ live feed
    def live(self, limit: int = 25) -> dict:
        raw = get_meta(self.db_path, "live_status")
        status = json.loads(raw) if raw else None
        conn = self.memory._read_connection()
        recent_alerts, recent_other, counts = [], [], {}
        if conn is not None:
            with closing(conn):
                counts = dict(conn.execute("SELECT message_type, COUNT(*) FROM messages GROUP BY message_type"))
                for (body,) in conn.execute("SELECT body FROM messages WHERE message_type = 'Alert' "
                                            "ORDER BY rowid DESC LIMIT ?", (limit,)):
                    a = json.loads(body)
                    recent_alerts.append({
                        "alert_id": a["message_id"], "first_seen": a["first_seen"], "created_at": a["created_at"],
                        "detector": a["detector"], "src_ip": a["src_ip"], "dst_ip": a["dst_ip"],
                        "dst_port": a["dst_port"], "rf_score": a["rf_score"], "rule_hits": a["rule_hits"],
                        "rule_version": (a.get("rules") or {}).get("set_id"),
                        "flow_ref": a["evidence_refs"][0] if a["evidence_refs"] else None})
                for (body,) in conn.execute("SELECT body FROM messages WHERE message_type != 'Alert' "
                                            "ORDER BY rowid DESC LIMIT ?", (limit,)):
                    m = json.loads(body)
                    recent_other.append({
                        "message_id": m["message_id"], "message_type": m["message_type"],
                        "created_at": m["created_at"], "incident_id": m.get("incident_id"),
                        "version": m.get("version") or m.get("incident_version"),
                        "detail": (m.get("severity") if m["message_type"] == "Assessment" else
                                   f"{m.get('action')} {m.get('operation')} {(m.get('target') or {}).get('value') or ''}"
                                   if m["message_type"] == "ContainmentAction" else
                                   f"{len(m.get('alert_ids', []))} alerts, {m.get('status')}"
                                   if m["message_type"] == "IncidentUpdate" else m.get("requested_by_reason"))})
        return {"status": status, "counts": counts, "recent_alerts": recent_alerts,
                "recent_messages": recent_other,
                "note": "A live run replays recorded AIT Netflow records as a stream; it is not packet capture."}

    # ------------------------------------------------------------------ adaptive rules
    def rules(self) -> dict:
        networks = []
        for network in self.thresholds.networks():
            history = self.thresholds.history(network, limit=1)
            networks.append({
                "network": network, "version": self.thresholds.latest_version(network),
                "thresholds": self.thresholds.thresholds_at(network),
                "initial": self.thresholds.initial(network),
                "last_change": history[0] if history else None})
        return {"networks": networks,
                "bounds": {r: {"min": lo, "max": hi} for r, (lo, hi) in DEFAULT_BOUNDS.items()}}

    def rule_history(self, network: str | None = None, limit: int = 500) -> dict:
        items = self.thresholds.history(network, limit)
        return {"items": items, "total": len(items), "events": self.thresholds.events(network),
                "feedback": self.thresholds.feedback(network)[-200:]}

    def reset_rules(self, network: str, analyst: str = "") -> dict:
        if network not in self.thresholds.networks():
            raise LookupError(f"no rule thresholds recorded for network {network}")
        version = self.thresholds.reset(network, analyst)
        return {"network": network, "version": version, "thresholds": self.thresholds.thresholds_at(network),
                "note": "A running streaming Detection Agent picks the reset up within a second."}

    def alert_feedback(self, alert_id: str, verdict: str, analyst: str = "", comment: str = "") -> dict:
        alert = self.memory.get(alert_id)
        if alert is None or alert.get("message_type") != "Alert":
            raise LookupError(f"alert {alert_id} not found")
        row = self.thresholds.add_feedback(alert_id, alert["network"], verdict, analyst, comment)
        row["uses"] = ("Counts as a false positive for the rules that fired" if verdict == "rejected" else
                       "Counts as a true positive: the rules that fired will not rise above its values")
        row["rule_hits"] = alert["rule_hits"]
        row["learnable"] = bool(alert.get("rules"))
        return row

    # ------------------------------------------------------------------ containment
    def containment(self, incident_id: str | None = None) -> dict:
        messages = [m for m in self.memory.read("ContainmentAction")
                    if incident_id is None or m["incident_id"] == incident_id]
        items = []
        for state in action_states(messages).values():
            first, latest = state["first"], state["latest"]
            items.append({
                "action_id": state["action_id"], "incident_id": first["incident_id"], "action": first["action"],
                "target": first["target"], "catalogue_rule": first["catalogue_rule"],
                "severity": latest["severity"], "status": state["status"], "operation": latest["operation"],
                "requires_confirmation": first["requires_confirmation"], "reason": first["reason"],
                "undo": first["undo"], "evidence_refs": first["evidence_refs"],
                "technique_ids": first["technique_ids"], "first_at": first["created_at"],
                "last_at": latest["created_at"],
                "history": [{"message_id": m["message_id"], "operation": m["operation"], "producer": m["producer"],
                             "analyst": m["analyst"], "created_at": m["created_at"], "reason": m["reason"]}
                            for m in state["history"]]})
        return {"items": items, "total": len(items),
                "firewall_rules": self.enforcement.firewall_rules(),
                "blocklist": self.enforcement.blocklist(),
                "notifications": self.enforcement.notifications(),
                "note": "Simulated enforcement layer only: no real firewall, host or network is changed."}

    def incident_containment(self, incident_id: str) -> dict:
        out = self.containment(incident_id)
        out["report"] = containment_report(self.memory, incident_id)
        return out

    def decide(self, action_id: str, decision: str, analyst: str = "", comment: str = "") -> dict:
        return analyst_decision(self.memory, self.enforcement, action_id, decision, analyst, comment)

    # ------------------------------------------------------------------ timing
    def timing_report(self, max_incidents: int = 200) -> dict:
        key = (message_count(self.db_path), len(self.timing.rows()))
        if self._timing_cache is None or self._timing_cache[0] != key:
            report = latency_report(self.memory, self.timing)
            report["table_markdown"] = results_table(report)
            self._timing_cache = (key, report)
        report = dict(self._timing_cache[1])
        report["incidents_total"] = len(report["incidents"])
        report["incidents"] = report["incidents"][:max_incidents]
        return report


__all__ = ["Operations", "ContainmentError"]
