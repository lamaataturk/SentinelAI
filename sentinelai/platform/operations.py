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
import re
from contextlib import closing

from sentinelai.detection.adaptive import DEFAULT_BOUNDS, ThresholdStore
from sentinelai.platform.metadata import get_meta, message_count
from sentinelai.platform.monitor import blocks, run_state
from sentinelai.platform.timing import TimingStore, latency_report, results_table
from sentinelai.response.containment import (ContainmentError, action_states, analyst_decision,
                                             containment_report, settled_status)
from sentinelai.response.enforcement import SimulatedEnforcement
from sentinelai.investigation.live import InvestigationAgent
from sentinelai.platform.live import EventDispatcher
from sentinelai.platform.review_escalation import (REVIEWABLE_TECHNIQUES, ReviewError, apply_reviewed_evidence,
                                                   explain, record_reviewed_evidence)
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.response.containment import ContainmentEngine
from sentinelai.response.lab_firewall import firewall_state
from sentinelai.response.response_agent import DEMO_ASSET_INVENTORY, ResponseAgent

_LIVE_INCIDENT = re.compile(r"^inc-[A-Za-z0-9_.-]+-[0-9a-f]{12}$")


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
        return {"status": status, "run_state": self.service.run_state(), "counts": counts, "recent_alerts": recent_alerts,
                "recent_messages": recent_other, "lab_firewall": firewall_state(self.db_path),
                "blocklist": self.enforcement.blocklist(),
                "note": ("Real packets captured on a lab network, turned into flows as they arrive."
                         if (status or {}).get("source_kind") == "capture" else
                         "A live run replays recorded AIT Netflow records as a stream; it is not packet capture.")}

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
        firewall, ended = firewall_state(self.db_path), self._capture_ended()
        items = []
        for state in action_states(messages).values():
            first, latest = state["first"], state["latest"]
            items.append({
                "action_id": state["action_id"], "incident_id": first["incident_id"], "action": first["action"],
                "target": first["target"], "catalogue_rule": first["catalogue_rule"],
                "severity": latest["severity"], "status": settled_status(state, firewall, ended), "operation": latest["operation"],
                "requires_confirmation": first["requires_confirmation"], "reason": first["reason"],
                "undo": first["undo"], "evidence_refs": first["evidence_refs"],
                "technique_ids": first["technique_ids"], "first_at": first["created_at"],
                "last_at": latest["created_at"],
                "history": [{"message_id": m["message_id"], "operation": m["operation"], "producer": m["producer"],
                             "analyst": m["analyst"], "created_at": m["created_at"], "reason": m["reason"]}
                            for m in state["history"]]})
        in_force = {i["action_id"] for i in items if i["status"] == "active"}
        return {"items": items, "total": len(items), "lab_firewall": firewall,
                "firewall_rules": [r for r in self.enforcement.firewall_rules() if r["action_id"] in in_force],
                "blocklist": [b for b in self.enforcement.blocklist() if b["action_id"] in in_force],
                "notifications": self.enforcement.notifications(),
                "run_state": self.service.run_state(), "blocks": blocks(self.service),
                "note": ("Live lab run: blocks are also copied to the capture laptop's own firewall, only for the lab "
                         "address it was started with. Every other action is simulated." if firewall["events"] else
                         "Simulated enforcement layer only: no real firewall, host or network is changed.")}

    def incident_containment(self, incident_id: str) -> dict:
        out = self.containment(incident_id)
        out["report"] = containment_report(self.memory, incident_id, firewall_state(self.db_path), self._capture_ended())
        return out

    def _capture_ended(self) -> bool:
        """True for a live packet capture that is over. Demo data and replays have no capture that could end."""
        return run_state(self.service)["capture"] in ("stopped", "failed", "disconnected")

    def decide(self, action_id: str, decision: str, analyst: str = "", comment: str = "") -> dict:
        state = action_states([m for m in self.memory.read("ContainmentAction") if m["action_id"] == action_id]).get(action_id)
        if state and state["status"] != "undone" and self._capture_ended() and settled_status(
                state, firewall_state(self.db_path), True) != "active":
            raise ContainmentError(409, "This capture has ended, so the action is no longer in force. Nothing to change.")
        return analyst_decision(self.memory, self.enforcement, action_id, decision, analyst, comment)

    # ------------------------------------------------------------------ reviewed evidence (Low -> higher)
    def review_options(self, incident_id: str) -> dict:
        incident = self.memory.latest_incident(incident_id)
        if incident is None:
            raise LookupError(f"incident {incident_id} not found")
        assessment = next((a for a in reversed(self.memory.read("Assessment"))
                           if a["incident_id"] == incident_id and a["incident_version"] == incident["version"]), None)
        members = set(incident["alert_ids"])
        options = []
        for technique_id, rule in REVIEWABLE_TECHNIQUES.items():
            found = next((t for t in incident["candidate_techniques"] if t["technique_id"] == technique_id), None)
            cited = [r[6:] for r in (found or {}).get("evidence_refs", []) if r.startswith("alert:") and r[6:] in members]
            options.append({"technique_id": technique_id, "name": (found or {}).get("name"),
                            "support": (found or {}).get("support", "not proposed"),
                            "stage": rule["stage"], "alerts": cited[:20], "alerts_total": len(cited),
                            "can_become_strong": technique_id != "T1595" or bool(self._external_note(incident))})
        live = self.live_status_state()
        return {"incident_id": incident_id, "version": incident["version"],
                "severity": assessment["severity"] if assessment else None,
                "policy_rule_id": assessment["policy_rule_id"] if assessment else None,
                "techniques": options, "live_agent_incident": _LIVE_INCIDENT.match(incident_id) is not None,
                "replay_running": live == "running",
                "how": "Confirm a technique only after checking the real log behind the alert. One strong technique "
                       "gives Medium; three linked stages with strong Actions on Objectives give High (policy "
                       "unchanged). Containment then escalates by itself."}

    @staticmethod
    def _external_note(incident) -> bool:
        """True when a scan source of the incident is declared outside the network: the mapper then
        proposes a Reconnaissance stage (sentinelai/frameworks/mapper.py, _map_scans), and only then
        can a confirmed scan become strong."""
        return any(s["stage"] == "reconnaissance" for s in incident["stage_hypotheses"]) or any(
            t["technique_id"] == "T1595" and t["support"] == "strong" for t in incident["candidate_techniques"])

    def live_status_state(self) -> str | None:
        raw = get_meta(self.db_path, "live_status")
        return json.loads(raw).get("state") if raw else None

    def review_evidence(self, incident_id: str, alert_id: str, technique_id: str, evidence_ref: str,
                        stage_evidence_ref: str | None = None, analyst: str = "", apply: bool = True) -> dict:
        if not _LIVE_INCIDENT.match(incident_id):
            raise ReviewError(409, "only incidents written by the live Investigation Agent (inc-<network>-<id>) "
                                   "can be re-investigated; fixture incidents cannot")
        stored = record_reviewed_evidence(self.memory, incident_id, alert_id, technique_id, evidence_ref,
                                          stage_evidence_ref, analyst)
        out = {"recorded": stored, "applied": None}
        if self.live_status_state() == "running":
            out["note"] = "A live replay is running: its dispatcher re-investigates within a second."
            return out
        if apply:
            network = self.memory.get(alert_id)["network"]
            inventory = {k: dict(v) for k, v in DEMO_ASSET_INVENTORY.items()}
            dispatcher = EventDispatcher(
                self.memory, InvestigationAgent(),
                ResponseAgent(asset_inventory=inventory, containment=ContainmentEngine(self.enforcement, inventory)),
                ReportingAgent(self.service.settings.reports_dir, flow_ids=self.service.flow_ids),
                report_interval_s=0.0)
            out["applied"] = apply_reviewed_evidence(self.memory, dispatcher, {network})
            out["result"] = explain(self.memory, incident_id, technique_id)
        return out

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


__all__ = ["Operations", "ContainmentError", "ReviewError"]
