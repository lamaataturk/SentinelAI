"""L-6.2: read model for the API.

This module is the only place the platform reads shared memory. It reuses the
existing building blocks and adds no new security reasoning:

* SharedMemory       (L-2) - every message comes from memory.read()/get()/latest_incident()
* ReportingAgent     (L-4) - the only thing that writes report files
* EvidenceValidator  (L-5) - every validation result shown in the dashboard
* ReviewStore        (L-6) - human decisions, kept apart from agent messages
* O-1 knowledge base (Omar) - technique/stage names and documented limitations

Severity, techniques, stages, confidence and recommendations are shown exactly
as the agents wrote them.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from functools import cached_property
from pathlib import Path
from uuid import uuid4

import logging
import threading
import time

import pandas as pd

from sentinelai.contracts.messages import KILL_CHAIN_STAGES, SCHEMA_VERSION, SEVERITIES
from sentinelai.investigation.evidence_links import LinkConfig, link_alerts_to_findings, network_hubs
from sentinelai.investigation.workflow import investigate_incident
from sentinelai.platform.config import ROOT, Settings, load_flow_ids
from sentinelai.platform.insights import Insights
from sentinelai.platform.live_store import csv_flows, feature_flows, flow_count, query_flows
from sentinelai.platform.metadata import all_meta, get_meta, message_count
from sentinelai.platform.operations import Operations
from sentinelai.platform.reviews import ReviewStore, recommendation_fingerprint, recommendation_ref
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.reporting.traceability import EvidenceValidator
from sentinelai.investigation.anomaly import AnomalySignalStore
from sentinelai.response.lab_firewall import firewall_state
from sentinelai.telemetry.store import EvidenceStore

log = logging.getLogger(__name__)
_ASSISTANT_BUILD_LOCK = threading.Lock()

FRAMEWORKS_DIR = ROOT / "sentinelai" / "frameworks"
REPORT_ID_RE = re.compile(r"^repreq-[A-Za-z0-9_-]{1,120}$")

VALIDATION_LIMITATIONS = [
    "Validation covers every message in the database, not only one incident.",
    "Reference validation checks that cited messages and flows exist. It does not show that an attack happened.",
    "Detection rule definitions (rule: references) are not independently verified.",
    "raw_log: references are recorded but cannot be checked against the original logs here.",
    "Generated Markdown is not re-checked against every original source field.",
]


class NotFound(LookupError):
    pass


class Conflict(ValueError):
    pass


class AssistantUnavailable(RuntimeError):
    """The optional RAG dependencies are not installed."""


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# Plain names for the Detection Agent's rules and common destination ports, so an alert's
# type reads as what it is ("Port scan → HTTPS") rather than as a rule ID.
RULE_NAMES = {"R-MANY-PORTS-5MIN": "Port scan", "R-DNS-LARGE-QUERY": "Large DNS flows",
              "R-DNS-VOLUME-HIGH": "High DNS volume"}
SERVICES = {20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
            110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
            587: "SMTP", 993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP", 8080: "HTTP"}
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}   # Low < Medium < High < Critical
PREVIEW = 50     # list items returned when a caller asks for a compact response


def alert_kind(alert: dict) -> str:
    """The alert's type in plain words.

    A rule describes the source host's last 5 minutes (a scan, heavy DNS), so a rule alert is
    named by its rules alone. An alert from the Random Forest only is named by the service
    the flow went to; uncommon ports are grouped as "other port"."""
    if alert["detector"] in ("rf", "rules", "hybrid", "context"):
        if alert["rule_hits"]:
            return " + ".join(RULE_NAMES.get(r, r) for r in alert["rule_hits"])
        port = alert.get("dst_port")
        if alert["detector"] == "context":
            return "Host context → " + (SERVICES.get(port, "other port") if port is not None else "flow")
        return "Random Forest → " + (SERVICES.get(port, "other port") if port is not None else "flow")
    return alert.get("signature") or alert.get("summary") or alert["detector"]


def _bucket_minutes(span_min: float, max_buckets: int) -> int:
    return next((m for m in (1, 5, 10, 15, 30, 60, 180, 360, 720, 1440, 10080)
                 if span_min / m < max_buckets), 43200)


def _preview(items: list, limit: int | None) -> list:
    return items if limit is None else items[:limit]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _notes(value) -> list[str]:
    """uncertainty_notes is a string in the fixtures and may be a list elsewhere."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    return [str(v) for v in value if str(v).strip()]


class PlatformService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.memory = SharedMemory(str(settings.db_path))
        self.evidence = EvidenceStore(str(settings.db_path))
        self.anomaly_signals = AnomalySignalStore(str(settings.db_path))
        self.reviews = ReviewStore(str(settings.db_path))
        self.validator = EvidenceValidator()
        self._flows_lock = threading.Lock()
        self.insights = Insights(self)
        self.operations = Operations(self)

    # ------------------------------------------------------------ helpers
    def _messages(self, message_type: str) -> list[dict]:
        """Every stored message of one type, parsed once per message count (messages are append-only).
        Callers must not modify the dicts."""
        key = message_count(self.settings.db_path)
        cache = self.__dict__.setdefault("_messages_cache", {})
        if message_type not in cache or cache[message_type][0] != key:
            cache[message_type] = (key, self.memory.read(message_type))
        return cache[message_type][1]

    @property
    def flow_ids(self) -> set[str] | None:
        """IDs of the flows that can be opened: the flows the live capture stored in this database (or
        saved next to it), otherwise the configured feature file. None when there is neither."""
        if self.settings.mode == "lab":                  # the lab stores its synthetic flows itself
            from sentinelai.lab.runner import lab_flow_ids
            return lab_flow_ids(self.settings.db_path)
        now = time.monotonic()
        cached = getattr(self, "_flow_ids_cache", None)
        if cached is not None and (cached[2] is None or now - cached[2] < 0.5):
            return cached[1]
        count = flow_count(self.settings.db_path) if self.settings.mode == "live" else None
        if cached is not None and cached[0] == count:
            self._flow_ids_cache = (count, cached[1], now)
            return cached[1]
        ids = {f["flow_id"] for f in self.captured_flows()} if self.settings.mode == "live" else set()
        ids = ids or load_flow_ids(self.settings.flows_csv)
        self._flow_ids_cache = (count, ids, now if self.settings.mode == "live" else None)
        return ids

    def captured_flows(self) -> list[dict]:
        """The real flows of a live capture: the live_flows table, or the run's own CSV for older captures."""
        with self._flows_lock:
            count = flow_count(self.settings.db_path)
            if not count:
                key = message_count(self.settings.db_path)
                cached = getattr(self, "_saved_flows_cache", None)
                if cached is None or cached[0] != key or not cached[1]:
                    flows = csv_flows(self.settings.db_path)
                    if not flows and self.settings.mode == "demo" and self.settings.flows_csv:
                        flows = feature_flows(self.settings.flows_csv)     # the synthetic flows of the demo scenario
                    cached = self._saved_flows_cache = (key, flows)
                return cached[1]
            have = getattr(self, "_captured_cache", [])
            done = next((n for n, f in enumerate(have) if n >= len(have) - 500 and f["scored_at"] is None), len(have))
            if done < len(have) or len(have) != count:      # read only what is new or was not scored yet
                have = have[:done]
                have = self._captured_cache = have + query_flows(
                    self.settings.db_path, "WHERE rowid > ? ORDER BY rowid", (have[-1]["seq"] if have else 0,))
            return have

    @cached_property
    def knowledge(self) -> dict:
        """O-1 knowledge base: technique names/tactics, stage names, documented limitations."""
        def load(name):
            return json.loads((FRAMEWORKS_DIR / name).read_text(encoding="utf-8"))

        techniques = {t["technique_id"]: t for t in load("attack_techniques.json")["techniques"]}
        stages = {s["stage"]: s for s in load("kill_chain_stages.json")["stages"]}
        rules = {r["technique_id"]: r for r in load("technique_stage_mapping.json")["rules"]}
        return {"techniques": techniques, "stages": stages, "rules": rules}

    def alerts(self) -> list[dict]:
        """Every stored Alert, parsed once per message count (messages are append-only, so the
        list only changes when a message is added). Callers must not modify the dicts."""
        key = message_count(self.settings.db_path)
        cached = getattr(self, "_alert_cache", None)
        if cached is None or cached[0] != key:
            cached = self._alert_cache = (key, self.memory.read("Alert"))
        return cached[1]

    def meta(self, key: str) -> str | None:
        return get_meta(self.settings.db_path, key)

    def run_state(self) -> dict:
        """What is on screen and what is real about it (monitor.run_state): one answer for every page."""
        from sentinelai.platform.monitor import run_state
        return run_state(self)

    @property
    def data_source(self) -> str:
        source = all_meta(self.settings.db_path).get("data_source")
        if source:
            return source
        return {"live": "agents", "lab": "lab_synthetic"}.get(self.settings.mode, "uninitialised")

    def _incident_groups(self) -> dict[str, list[dict]]:
        groups: dict[str, list[dict]] = {}
        for update in self._messages("IncidentUpdate"):
            groups.setdefault(update["incident_id"], []).append(update)
        for versions in groups.values():
            versions.sort(key=lambda m: m["version"])
        return groups

    def _assessments_for(self, incident_id: str, assessments=None) -> list[dict]:
        items = assessments if assessments is not None else self._messages("Assessment")
        return sorted(
            (a for a in items if a["incident_id"] == incident_id),
            key=lambda a: (a["incident_version"], a["created_at"]),
        )

    @staticmethod
    def _current_assessment(latest_version: int, assessments: list[dict]) -> dict | None:
        """The newest assessment of the incident's latest version (None if there is none)."""
        matching = [a for a in assessments if a["incident_version"] == latest_version]
        return matching[-1] if matching else None

    def _assessment_view(self, assessment: dict, latest_version: int | None, max_refs: int | None = None) -> dict:
        """max_refs: return at most this many evidence references per list (the totals are added)."""
        current = self.reviews.current(assessment["message_id"])
        recommendations = []
        for index, rec in enumerate(assessment["recommendations"]):
            decision = current.get(index)
            if max_refs is not None and "evidence_refs" in rec:
                rec = {**rec, "evidence_refs": rec["evidence_refs"][:max_refs],
                       "evidence_refs_total": len(rec["evidence_refs"])}
            recommendations.append({
                **rec,
                "index": index,
                "recommendation_ref": recommendation_ref(assessment["message_id"], index),
                "fingerprint": recommendation_fingerprint(rec),
                "review": decision,
                "review_decision": decision["decision"] if decision else "pending",
            })
        return {
            **assessment,
            "evidence_refs": _preview(assessment["evidence_refs"], max_refs),
            "evidence_refs_total": len(assessment["evidence_refs"]),
            "recommendations": recommendations,
            "stored_review_status": assessment["review_status"],
            "review_summary": self.reviews.summary(assessment),
            "is_current": latest_version is not None and assessment["incident_version"] == latest_version,
            "latest_incident_version": latest_version,
        }

    # ------------------------------------------------------------ assistant (RAG)
    def _assistant(self):
        """The analyst assistant for this database state (rebuilt when a message is added).

        Optional dependencies (requirements-rag.txt); without them the endpoint reports why.
        The vector index lives under data/platform/assistant_index, never inside a run folder.
        """
        # Reviews live in their own table, so a decision must rebuild the index too.
        # So does a firewall rule that ended with its capture: that changes a status without a new message.
        from sentinelai.platform.operations import Operations
        status = tuple(sorted((i["action_id"], {"ended": "no longer in force", "failed": "failed, never enforced"}.get(
            i["status"], i["status"])) for i in Operations(self).containment()["items"]))
        key = (message_count(self.settings.db_path), len(self.reviews.history()), status)
        cached = getattr(self, "_assistant_cache", None)
        if cached is not None and cached[0] == key:
            return cached[1]
        with _ASSISTANT_BUILD_LOCK:              # one build at a time (start-up warm-up and requests)
            cached = getattr(self, "_assistant_cache", None)
            if cached is not None and cached[0] == key:
                return cached[1]
            return self._build_assistant(key)

    def warm_assistant(self) -> None:
        """Build the assistant's evidence index ahead of the first question (called at API start-up)."""
        try:
            self._assistant()
            log.info("assistant evidence index ready")
        except Exception as exc:  # noqa: BLE001 - the first question reports the reason
            log.warning("assistant index not built at start-up: %s", exc)

    def _build_assistant(self, key):
        try:
            from sentinelai.assistant import build_assistant
        except ImportError as exc:
            raise AssistantUnavailable(f"Install the assistant's dependencies (pip install -r requirements-rag.txt): {exc}")
        db_tag = hashlib.sha256(str(Path(self.settings.db_path).resolve()).encode()).hexdigest()[:12]
        import os
        base = Path(os.environ.get("SENTINELAI_ASSISTANT_INDEX") or ROOT / "data" / "platform" / "assistant_index")
        index_dir = base / db_tag
        findings, _ = self._findings_state
        try:
            reports = []
            for request in self._messages("ReportRequest"):
                try:
                    entry = self.get_report(request["message_id"])
                except Exception:  # noqa: BLE001 - a broken report entry must not block the assistant
                    continue
                entry.pop("content", None)
                reports.append(entry)
            assistant = build_assistant(self.memory.read(), findings=findings, index_dir=index_dir,
                                        trace_path=index_dir / "trace.jsonl", include_project=True,
                                        reviews=self.reviews.history(), reports=reports,
                                        signal_summary=self.anomaly_signals.summary(),
                                        containment_status=key[2] and dict(key[2]))
        except ImportError as exc:
            raise AssistantUnavailable(f"Install the assistant's dependencies (pip install -r requirements-rag.txt): {exc}")
        except Exception as exc:  # noqa: BLE001 - reported to the analyst instead of a bare 500
            log.exception("assistant index build failed")
            raise AssistantUnavailable(f"The evidence index could not be built ({type(exc).__name__}: "
                                       f"{str(exc)[:200]}). Nothing was answered.") from exc
        self._assistant_cache = (key, assistant)
        return assistant

    def assistant_status(self) -> dict:
        try:
            import langchain_chroma  # noqa: F401
            import networkx  # noqa: F401
            installed = True
        except ImportError:
            installed = False
        import os
        return {"installed": installed, "llm_configured": bool(os.environ.get("GROQ_API_KEY", "").strip()),
                "mode": self.settings.mode, "data_source": self.data_source,
                "model": os.environ.get("SENTINELAI_ASSISTANT_MODEL", "openai/gpt-oss-120b"),
                "langsmith": os.environ.get("SENTINELAI_LANGSMITH") == "1" and bool(os.environ.get("LANGSMITH_API_KEY")),
                "index_built": getattr(self, "_assistant_cache", None) is not None,
                "retrieval": self._assistant_cache[1].retriever.status if getattr(self, "_assistant_cache", None) else None,
                "note": "Answers are advisory, cite stored evidence and are checked in code; the assistant "
                        "cannot change incidents, severities or reviews."}

    def ask_assistant(self, incident_id: str | None, question: str) -> dict:
        """incident_id None: a general question (project documents, ATT&CK / playbook knowledge and
        every open incident of THIS database; the other mode's database is never read)."""
        if incident_id is not None:
            incident, _ = self._incident(incident_id)      # 404 for an unknown incident
            if incident["status"] != "open":
                raise Conflict(f"incident {incident_id} is closed; ask about the incident that absorbed it")
        assistant = self._assistant()
        try:
            result = assistant.ask(question, incident_id)
        except Exception as exc:  # noqa: BLE001 - retrieval failure: say so, never answer without evidence
            log.exception("assistant retrieval failed")
            raise AssistantUnavailable(f"Evidence retrieval failed ({type(exc).__name__}: {str(exc)[:200]}). "
                                       "Nothing was answered.") from exc
        result["mode"] = self.settings.mode
        result["data_source"] = self.data_source
        return result

    # ------------------------------------------------------------ audit
    def audit_chain(self) -> dict:
        """Recompute the message log's hash chain (read-only; legacy runs report no_chain)."""
        return self.memory.verify_chain()

    # ------------------------------------------------------------ system
    def system_status(self) -> dict:
        db = Path(self.settings.db_path)
        meta = all_meta(db)
        flows = self.flow_ids
        warnings = []
        source = self.data_source
        if self.settings.mode == "demo" and source != "fixtures":
            warnings.append("Demo database is not initialised. Run: python scripts/init_demo.py")
        if self.settings.mode == "live" and source == "fixtures":
            warnings.append("Live mode is pointed at a database that contains demo fixtures.")
        if flows is None and message_count(db):
            warnings.append("No flow file configured: flow: references are not checked.")
        if self.settings.mode == "lab":
            warnings.append("Attack Simulation Lab: every record in this database is SYNTHETIC (generated in "
                            "the dashboard), not captured traffic.")
        return {
            "mode": self.settings.mode,
            "data_source": source,
            "is_demo_data": source == "fixtures",
            "database": db.name,
            "database_exists": db.exists(),
            "messages_stored": message_count(db),
            "reports_dir": Path(self.settings.reports_dir).name,
            "flow_evidence_loaded": flows is not None,
            "flow_ids_available": len(flows) if flows is not None else 0,
            "initialised_at": meta.get("initialised_at"),
            "schema_version": SCHEMA_VERSION,
            "authentication": ("administrator login" if self.settings.auth_db else
                               "none (in-process use; analyst names are self-reported)"),
            # True only when the capture really changed this laptop's firewall (table lab_firewall). Every
            # other action stays on the SIMULATED enforcement layer; those are counted below.
            "actions_executed_automatically": any(e["event"] == "blocked" for e in firewall_state(db)["events"]),
            "simulated_containment_actions": len(self.memory.message_ids("ContainmentAction")),
            "warnings": warnings,
        }

    # ------------------------------------------------------------ stats
    def stats(self) -> dict:
        alerts = self.alerts()
        groups = self._incident_groups()
        assessments = self._messages("Assessment")
        requests = self._messages("ReportRequest")

        severity = Counter({s: 0 for s in SEVERITIES})
        severity["Unassessed"] = 0
        confidence = Counter()
        stage_support = {stage: Counter() for stage in KILL_CHAIN_STAGES}
        pending = approved = rejected = 0
        for incident_id, versions in groups.items():
            latest = versions[-1]
            confidence[latest["confidence"]] += 1
            for hyp in latest["stage_hypotheses"]:
                stage_support[hyp["stage"]][hyp["support"]] += 1
            current = self._current_assessment(latest["version"], self._assessments_for(incident_id, assessments))
            if current is None:
                severity["Unassessed"] += 1
                continue
            severity[current["severity"]] += 1
            summary = self.reviews.summary(current)
            pending += summary["pending"]
            approved += summary["approved"]
            rejected += summary["rejected"]

        activity = self._alert_activity(alerts)
        stored_ids = {a["message_id"] for a in alerts}
        in_incidents = sum(1 for i in set().union(*(v[-1]["alert_ids"] for v in groups.values())) if i in stored_ids) \
            if groups else 0

        reports_generated = sum(1 for r in requests if self._report_path(r["message_id"]).is_file())
        return {
            "alerts_in_incidents": in_incidents,
            "alerts_not_in_incidents": len(alerts) - in_incidents,
            "data_source": self.data_source,
            "is_demo_data": self.data_source == "fixtures",
            "total_alerts": len(alerts),
            "total_incidents": len(groups),
            "incident_versions": sum(len(v) for v in groups.values()),
            "total_assessments": len(assessments),
            "severity_distribution": dict(severity),
            "high_or_critical_incidents": severity["High"] + severity["Critical"],
            "confidence_distribution": dict(confidence),
            "detector_distribution": dict(Counter(a["detector"] for a in alerts)),
            "alert_activity": activity,
            "stage_support": {s: dict(c) for s, c in stage_support.items()},
            "recommendations_pending": pending,
            "recommendations_approved": approved,
            "recommendations_rejected": rejected,
            "report_requests": len(requests),
            "reports_generated": reports_generated,
        }

    @staticmethod
    def _alert_activity(alerts: list[dict], max_buckets: int = 48) -> dict:
        """Alert counts per time bucket (by first_seen). The bucket size follows the data's time span;
        empty buckets are kept so the time axis is not distorted."""
        if not alerts:
            return {"bucket_minutes": None, "items": []}
        times = [_parse_ts(a["first_seen"]) for a in alerts]
        start, end = min(times), max(times)
        size = _bucket_minutes((end - start).total_seconds() / 60, max_buckets)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)

        def bucket(ts):
            minutes = int((ts - epoch).total_seconds() // 60)
            return minutes - minutes % size

        counts = Counter(bucket(t) for t in times)
        first, last = bucket(start), bucket(end)
        items = []
        for minute in range(first, last + 1, size):
            ts = datetime.fromtimestamp(minute * 60, timezone.utc)
            items.append({"start": ts.isoformat().replace("+00:00", "Z"), "alerts": counts.get(minute, 0)})
        return {"bucket_minutes": size, "items": items}

    # ------------------------------------------------------------ alerts
    def _alert_incidents(self) -> dict[str, list[str]]:
        index: dict[str, list[str]] = {}
        for incident_id, versions in self._incident_groups().items():
            for alert_id in versions[-1]["alert_ids"]:
                index.setdefault(alert_id, []).append(incident_id)
        return index

    def _incident_severities(self) -> dict[str, str | None]:
        """Current severity of each incident (its latest version's newest assessment)."""
        assessments = self._messages("Assessment")
        return {incident_id: (current["severity"] if (current := self._current_assessment(
                    versions[-1]["version"], self._assessments_for(incident_id, assessments))) else None)
                for incident_id, versions in self._incident_groups().items()}

    def list_alerts(self, *, detector=None, network=None, ids_source=None, ip=None, rule=None,
                    incident_id=None, min_score=None, max_score=None, has_score=None, q=None,
                    limit=500, offset=0, kind=None, severity=None, sort="time") -> dict:
        """kind: alert type (alert_kind) to keep; severity: keep alerts whose incident has it
        ("none" = not in any incident); sort: "time" or "score" (highest RF score first)."""
        alerts = self.alerts()
        membership = self._alert_incidents()
        severities = self._incident_severities()

        def incident_severity(alert_id):
            found = [severities.get(i) for i in membership.get(alert_id, [])]
            found = [s for s in found if s]
            return max(found, key=SEVERITY_RANK.get) if found else None
        if incident_id is not None:
            latest = self.memory.latest_incident(incident_id)
            if latest is None:
                raise NotFound(f"incident {incident_id} not found")
            allowed = set(latest["alert_ids"])
            alerts = [a for a in alerts if a["message_id"] in allowed]

        def keep(a):
            if detector and a["detector"] != detector:
                return False
            if network and a["network"] != network:
                return False
            if ids_source and a["ids_source"] != ids_source:
                return False
            if ip and ip not in (a["src_ip"], a["dst_ip"], a["host_ip"]):
                return False
            if rule and rule not in a["rule_hits"]:
                return False
            score = a["rf_score"]
            if has_score is not None and (score is not None) != has_score:
                return False
            if min_score is not None and (score is None or score < min_score):
                return False
            if max_score is not None and (score is None or score > max_score):
                return False
            if q:
                text = " ".join(str(a.get(k) or "") for k in
                                ("message_id", "summary", "signature", "hostname", "user")).lower()
                if q.lower() not in text:
                    return False
            if severity is not None and (incident_severity(a["message_id"]) or "none") != severity:
                return False
            return True

        matched = [a for a in alerts if keep(a)]
        kinds = Counter(alert_kind(a) for a in matched)
        if kind:
            matched = [a for a in matched if alert_kind(a) == kind]
        if sort == "score":
            matched.sort(key=lambda a: (-(a["rf_score"] if a["rf_score"] is not None else -1),
                                        a["first_seen"], a["message_id"]))
        elif sort == "recent":
            matched.sort(key=lambda a: (a["first_seen"], a["message_id"]), reverse=True)
        else:
            matched.sort(key=lambda a: (a["first_seen"], a["message_id"]))
        page = matched[offset:offset + limit]
        items = [{**a, "incident_ids": membership.get(a["message_id"], []), "kind": alert_kind(a),
                  "incident_severity": incident_severity(a["message_id"])} for a in page]
        return {"items": items, "total": len(matched), "limit": limit, "offset": offset,
                "kind_counts": dict(kinds.most_common())}

    def get_alert(self, alert_id: str) -> dict:
        alert = self.memory.get(alert_id)
        if alert is None or alert["message_type"] != "Alert":
            raise NotFound(f"alert {alert_id} not found")
        return {
            **alert,
            "kind": alert_kind(alert),
            "incident_ids": self._alert_incidents().get(alert_id, []),
            "evidence": [self._classify_ref(r, set()) for r in alert["evidence_refs"]],
        }

    # ------------------------------------------------------------ incidents
    def list_incidents(self) -> dict:
        groups = self._incident_groups()
        assessments = self._messages("Assessment")
        items = []
        for incident_id, versions in groups.items():
            latest = versions[-1]
            related = self._assessments_for(incident_id, assessments)
            current = self._current_assessment(latest["version"], related)
            items.append({
                "incident_id": incident_id,
                "message_id": latest["message_id"],
                "version": latest["version"],
                "versions_available": [v["version"] for v in versions],
                "status": latest["status"],
                "network": latest["network"],
                "start_time": latest["start_time"],
                "end_time": latest["end_time"],
                "confidence": latest["confidence"],
                "alert_count": len(latest["alert_ids"]),
                "entities": latest["entities"],
                "technique_ids": [t["technique_id"] for t in latest["candidate_techniques"]],
                "stages": [s["stage"] for s in latest["stage_hypotheses"]],
                "severity": current["severity"] if current else None,
                "assessment_id": current["message_id"] if current else None,
                "outdated_assessments": [a["message_id"] for a in related if a["incident_version"] != latest["version"]],
                "review_summary": self.reviews.summary(current) if current else None,
                # Advisory triage of the current assessment (absent in runs made without it).
                "triage_priority": (current.get("triage") or {}).get("priority") if current else None,
                "triage_assessment": (current.get("triage") or {}).get("assessment") if current else None,
                "expected_attack_share": ((current.get("triage") or {}).get("expected_attack_share") or {}).get("estimate")
                if current else None,
            })
        order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
        items.sort(key=lambda i: (order.get(i["severity"], len(order)), i["start_time"]), reverse=False)
        return {"items": items, "total": len(items)}

    def _incident(self, incident_id: str, version: int | None = None) -> tuple[dict, list[dict]]:
        versions = self._incident_groups().get(incident_id)
        if not versions:
            raise NotFound(f"incident {incident_id} not found")
        if version is None:
            return versions[-1], versions
        for v in versions:
            if v["version"] == version:
                return v, versions
        raise NotFound(f"incident {incident_id} has no version {version}")

    def get_incident(self, incident_id: str, version: int | None = None, compact: bool = False) -> dict:
        """compact=True keeps large incidents light: alert_ids, evidence_refs and assessment
        evidence are cut to PREVIEW items (with their totals), and link_reasons is replaced by
        link_summary plus a sample of the weak links."""
        incident, versions = self._incident(incident_id, version)
        latest_version = versions[-1]["version"]
        related = self._assessments_for(incident_id)
        current = self._current_assessment(latest_version, related)
        stored = self.memory.message_ids("Alert")
        missing_alerts = [a for a in incident["alert_ids"] if a not in stored]
        refs = PREVIEW if compact else None
        out = {
            **incident,
            "alert_count": len(incident["alert_ids"]),
            "is_latest_version": incident["version"] == latest_version,
            "latest_version": latest_version,
            "versions_available": [v["version"] for v in versions],
            "uncertainty": _notes(incident["uncertainty_notes"]),
            "missing_alerts": missing_alerts,
            "current_assessment": self._assessment_view(current, latest_version, refs) if current else None,
            "assessments": [self._assessment_view(a, latest_version, refs) for a in related],
            "benign_explanations": self._benign_explanations(incident),
        }
        if compact:
            links = incident["link_reasons"]
            weak = [link for link in links if link["strength"] == "weak"]
            out.update({
                "alert_ids": incident["alert_ids"][:PREVIEW],
                "evidence_refs": incident["evidence_refs"][:PREVIEW],
                "evidence_refs_total": len(incident["evidence_refs"]),
                "link_summary": {"total": len(links), "weak": len(weak), "strong": len(links) - len(weak)},
                "weak_links": weak[:PREVIEW],
                "links_preview": links[:10 * PREVIEW],
                "missing_alerts": missing_alerts[:PREVIEW],
                "missing_alerts_total": len(missing_alerts),
                "candidate_techniques": [{**t, "evidence_refs": t["evidence_refs"][:PREVIEW],
                                          "evidence_refs_total": len(t["evidence_refs"])}
                                         for t in incident["candidate_techniques"]],
                "stage_hypotheses": [{**s, "evidence_refs": s["evidence_refs"][:PREVIEW],
                                      "evidence_refs_total": len(s["evidence_refs"])}
                                     for s in incident["stage_hypotheses"]],
            })
            del out["link_reasons"]
        return out

    def incident_versions(self, incident_id: str) -> dict:
        _, versions = self._incident(incident_id)
        assessments = {a["incident_version"]: a for a in self._assessments_for(incident_id)}
        alert_evidence = {a["message_id"]: set(a["evidence_refs"]) for a in self.alerts()}
        stored_observations = self.memory.investigation_observations()
        observation_alerts = {}
        observation_origins = {}
        for observation in stored_observations:
            observation_alerts.setdefault(observation["evidence_ref"], set()).add(observation["alert_id"])
            observation_origins.setdefault(observation["evidence_ref"], set()).add(observation["origin"])
        items, prior_refs = [], set()
        for version in versions:
            current_refs = set()
            findings = []
            for field, key in (("technique", "candidate_techniques"), ("stage", "stage_hypotheses")):
                for finding in version[key]:
                    refs = set(finding["evidence_refs"])
                    current_refs.update(refs)
                    findings.append((field, finding, refs))
            new_observations = []
            for field, finding, refs in findings:
                finding_alerts = [r[6:] for r in refs if r.startswith("alert:")]
                original_refs = set().union(*(alert_evidence.get(alert_id, set())
                                              for alert_id in finding_alerts))
                added_raw = sorted(ref for ref in refs - prior_refs
                                   if ref.startswith("raw_log:") and ref not in original_refs)
                if added_raw:
                    bound_alerts = sorted({alert_id for ref in added_raw
                                           for alert_id in observation_alerts.get(ref, set())})
                    origins = {origin for ref in added_raw for origin in observation_origins.get(ref, set())}
                    evidence_class = ("unverified_untracked" if not origins else
                                      "synthetic_demo" if "synthetic_demo" in origins else
                                      "unverified_legacy" if "unverified_legacy" in origins else
                                      "analyst_observation" if "analyst_observation" in origins else
                                      "raw_telemetry" if "raw_telemetry" in origins else "unverified_legacy")
                    new_observations.append({
                        "finding_type": field,
                        "finding": finding.get("technique_id", finding.get("stage")),
                        "support": finding["support"],
                        "alert_ids": bound_alerts,
                        "alert_binding_available": bool(bound_alerts),
                        "alerts_referenced": len(finding_alerts),
                        "evidence_refs": added_raw,
                        "evidence_class": evidence_class,
                    })
            assessment = assessments.get(version["version"])
            items.append({
                "message_id": version["message_id"], "version": version["version"],
                "created_at": version["created_at"], "alert_count": len(version["alert_ids"]),
                "confidence": version["confidence"], "status": version["status"],
                "severity": assessment["severity"] if assessment else None,
                "policy_rule_id": assessment["policy_rule_id"] if assessment else None,
                "new_observations": new_observations,
                # what the version says, so consecutive versions can be compared
                "techniques": {t["technique_id"]: t["support"] for t in version["candidate_techniques"]},
                "stages": {st["stage"]: st["support"] for st in version["stage_hypotheses"]},
                "ip_count": len(version["entities"].get("ips", [])),
                "start_time": version["start_time"], "end_time": version["end_time"],
            })
            prior_refs = current_refs
        return {"incident_id": incident_id, "items": items}

    def incident_evidence(self, incident_id: str, version: int | None = None, *,
                          limit: int = 100, offset: int = 0) -> dict:
        incident, _ = self._incident(incident_id, version)
        items = self.evidence.records_for_incident(incident_id, incident["version"],
                                                   limit=limit, offset=offset)
        return {"incident_id": incident_id, "version": incident["version"],
                "items": items, "total": self.evidence.count_for_incident(incident_id, incident["version"]),
                "offset": offset, "limit": limit}

    def incident_signals(self, incident_id: str, version: int | None = None, *,
                         limit: int = 100, offset: int = 0) -> dict:
        incident, _ = self._incident(incident_id, version)
        result = self.anomaly_signals.for_incident(incident_id, incident["version"],
                                                   limit=limit, offset=offset)
        return {"incident_id": incident_id, "version": incident["version"], **result}

    def incident_findings(self, incident_id: str, version: int | None = None, *, limit: int = 100,
                          offset: int = 0) -> dict:
        """The incident version's anomaly signals grouped into behavioural findings (model output only)."""
        incident, _ = self._incident(incident_id, version)
        grouped = self.anomaly_signals.findings_for_incident(incident_id, incident["version"])
        findings = sorted(grouped["findings"], key=lambda f: (-f["signals"], f["first_seen"]))
        page = findings[offset:offset + limit]
        for f in page:
            f["evidence_refs_total"] = len(f["evidence_refs"])
            f["evidence_refs"] = f["evidence_refs"][:20]
        return {"incident_id": incident_id, "version": incident["version"], "findings": page,
                "total": len(findings), "signals": grouped["signals"], "sustained": grouped.get("sustained", 0),
                "isolated": grouped.get("isolated", 0),
                "persistent_across_windows": sum(f["adjacent_windows"] > 1 for f in findings),
                "direct_alert_overlap": sum(f["detection_overlap"] == "direct_alert_match" for f in findings),
                "no_direct_alert_match": sum(f["detection_overlap"] == "no_direct_alert_match" for f in findings),
                "limit": limit, "offset": offset,
                "note": "Behavioural findings group model anomaly signals by incident, source host, target service "
                        "and 15-minute window. 'Sustained' is a within-window flow-count label; adjacent-window "
                        "persistence is separate. No direct alert match is not proof of novelty or maliciousness. "
                        "Findings are not attack evidence and map no technique, stage or severity."}

    # ------------------------------------------------------------ behavioural findings
    @property
    def findings_path(self) -> Path:
        return Path(self.settings.findings_path or Path(self.settings.db_path).parent / "behavioral_findings.json")

    @cached_property
    def _findings_state(self) -> tuple[list[dict] | None, str | None]:
        """(findings, error). findings is None when there is no usable file; a file that cannot be
        parsed is reported as an error, never served as partial data."""
        path = self.findings_path
        if not path.is_file():
            return None, None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            items = data if isinstance(data, list) else list(data.get("findings", []))
            for f in items:
                for key in ("finding_id", "network", "source_host", "time_window", "evidence_refs", "alert_refs", "category"):
                    if key not in f:
                        raise ValueError(f"a finding has no '{key}'")
            return items, None
        except (ValueError, AttributeError, TypeError) as exc:
            return None, f"{path.name} could not be read: {exc}"

    @property
    def findings(self) -> list[dict]:
        """Behavioural findings from the file (read-only); [] when there is no usable file."""
        return self._findings_state[0] or []

    @property
    def findings_available(self) -> bool:
        return self._findings_state[0] is not None

    @staticmethod
    def _finding_view(finding: dict, max_refs: int | None) -> dict:
        out = dict(finding)
        if max_refs is not None:
            out["evidence_refs"] = finding["evidence_refs"][:max_refs]
            out["alert_refs"] = finding["alert_refs"][:max_refs]
        out["evidence_refs_total"] = len(finding["evidence_refs"])
        out["alert_refs_total"] = len(finding["alert_refs"])
        return out

    FINDING_SORTS = {
        "start": lambda f: (f["time_window"]["start"], f["finding_id"]),
        "score": lambda f: (-f.get("anomaly_score", {}).get("peak", 0.0), f["finding_id"]),
        "flows": lambda f: (-f.get("supporting_flows", 0), f["finding_id"]),
        "unalerted": lambda f: (-(f.get("supporting_flows", 0) - f.get("detection_overlap", {}).get("alerted_flows", 0)),
                                f["finding_id"]),
    }

    def list_findings(self, *, network=None, category=None, host=None, limit=None, offset=0, sort="start",
                      sustained=None, incident=None) -> dict:
        items = [f for f in self.findings
                 if (network is None or f.get("network") == network)
                 and (category is None or f.get("category") == category)
                 and (host is None or f.get("source_host") == host)
                 and (sustained is None or f["time_window"].get("sustained") == sustained)
                 and (incident is None or incident in (f.get("incident_refs") or []))]
        items.sort(key=self.FINDING_SORTS[sort])
        page = items[offset: None if limit is None else offset + limit]
        return {"source": str(self.findings_path), "available": self.findings_available,
                "error": self._findings_state[1], "sort": sort,
                "notice": "Behavioural findings are observations of a label-free model, not alerts or verdicts.",
                "total": len(items), "offset": offset,
                "by_category": dict(Counter(f["category"] for f in items)),
                "findings": [self._finding_view(f, PREVIEW) for f in page]}

    @staticmethod
    def _rollup_key(f: dict) -> tuple:
        """Findings belong together only when the same host shows the same behaviour: same network,
        source host, category and primary deviation (feature and direction)."""
        devs = (f.get("behavior") or {}).get("deviations") or []
        primary = f"{devs[0]['feature']} {devs[0]['direction']}" if devs else "no deviation recorded"
        return f.get("network"), f["source_host"], f["category"], primary

    def rollup_findings(self, *, network=None, category=None, host=None, limit=None, offset=0) -> dict:
        """Per-host roll-up of findings. A view only: the findings themselves are not changed or merged,
        every finding ID stays listed under its group, and each stays reachable through /api/findings."""
        items = [f for f in self.findings
                 if (network is None or f.get("network") == network)
                 and (category is None or f.get("category") == category)
                 and (host is None or f.get("source_host") == host)]
        groups: dict[tuple, dict] = {}
        for f in sorted(items, key=lambda f: (f["time_window"]["start"], f["finding_id"])):
            key = self._rollup_key(f)
            g = groups.setdefault(key, {"network": key[0], "source_host": key[1], "category": key[2],
                                        "primary_deviation": key[3], "occurrences": 0, "finding_ids": [],
                                        "first_start": f["time_window"]["start"], "last_end": f["time_window"]["end"],
                                        "services": Counter(), "supporting_flows": 0, "alerted_flows": 0,
                                        "sustained_occurrences": 0, "incident_refs": set(), "peak_score": None})
            g["occurrences"] += 1
            g["finding_ids"].append(f["finding_id"])
            g["last_end"] = max(g["last_end"], f["time_window"]["end"])
            g["services"].update(f.get("services") or {})
            g["supporting_flows"] += f.get("supporting_flows", 0)
            g["alerted_flows"] += (f.get("detection_overlap") or {}).get("alerted_flows", 0)
            g["sustained_occurrences"] += bool(f["time_window"].get("sustained"))
            g["incident_refs"].update(f.get("incident_refs") or [])
            peak = (f.get("anomaly_score") or {}).get("peak")
            if peak is not None:
                g["peak_score"] = peak if g["peak_score"] is None else max(g["peak_score"], peak)
        rows = sorted(groups.values(), key=lambda g: (-g["occurrences"], g["first_start"]))
        for g in rows:
            g["group_id"] = "fgroup-" + hashlib.sha256("|".join(map(str, (g["network"], g["source_host"], g["category"],
                                                                        g["primary_deviation"]))).encode()).hexdigest()[:16]
            g["services"] = dict(g["services"].most_common())
            g["incident_refs"] = sorted(g["incident_refs"])
        page = rows[offset: None if limit is None else offset + limit]
        return {"available": self.findings_available, "error": self._findings_state[1],
                "notice": "A roll-up groups findings of the same host, category and primary deviation. Each finding is "
                          "kept and listed by ID; open it through /api/findings/{finding_id}.",
                "groups_total": len(rows), "findings_total": len(items), "offset": offset, "groups": page}

    def get_finding(self, finding_id: str, *, max_refs: int | None = None, refs_offset: int = 0) -> dict:
        """One finding. By default every reference; max_refs / refs_offset page the flow and alert refs
        (totals are always given), for findings with tens of thousands of supporting flows."""
        for f in self.findings:
            if f["finding_id"] == finding_id:
                if max_refs is None and not refs_offset:
                    return self._finding_view(f, None)
                end = None if max_refs is None else refs_offset + max_refs
                out = self._finding_view(f, None)
                out["evidence_refs"] = f["evidence_refs"][refs_offset:end]
                out["alert_refs"] = f["alert_refs"][refs_offset:end]
                out["refs_offset"] = refs_offset
                return out
        raise NotFound(f"finding {finding_id} not found")

    def _hubs(self) -> dict:
        """Network-wide hub hosts (all stored alerts and findings), once per message count."""
        key = message_count(self.settings.db_path)
        cached = getattr(self, "_hub_cache", None)
        if cached is None or cached[0] != key:
            cached = self._hub_cache = (key, network_hubs(self.alerts(), self.findings))
        return cached[1]

    def finding_alerts(self, finding_id: str, *, limit: int = 50, offset: int = 0) -> dict:
        """Alerts linked to one finding by the alert<->finding correlation model, strongest first."""
        finding = next((f for f in self.findings if f["finding_id"] == finding_id), None)
        if finding is None:
            raise NotFound(f"finding {finding_id} not found")
        key = (finding_id, message_count(self.settings.db_path))
        cache = self.__dict__.setdefault("_finding_links_cache", {})
        if key not in cache:
            if len(cache) >= 64:
                cache.pop(next(iter(cache)))
            cache[key] = self._finding_links(finding)
        res = cache[key]
        return {**{k: v for k, v in res.items() if k != "links"}, "offset": offset,
                "links": res["links"][offset: offset + limit]}

    def _finding_links(self, finding: dict) -> dict:
        net = finding["network"]
        start = pd.Timestamp(finding["time_window"]["start"]) - pd.Timedelta(seconds=LinkConfig().time_margin_s)
        end = pd.Timestamp(finding["time_window"]["end"]) + pd.Timedelta(seconds=LinkConfig().time_margin_s)
        refs = set(finding["alert_refs"])
        host = finding["source_host"]
        cands = [a for a in self.alerts() if a.get("network") == net and (
            a["message_id"] in refs or ((a.get("src_ip") == host or a.get("dst_ip") == host)
                                        and start <= pd.Timestamp(a["first_seen"]) < end))]
        linked = link_alerts_to_findings(cands, [finding], hubs=self._hubs())
        links = sorted(linked["links"], key=lambda l: (-l["strength"], l["alert_id"]))
        return {"finding_id": finding["finding_id"], "total": len(links),
                "links_by_relation": linked["links_by_relation"], "links_by_level": linked["links_by_level"],
                "rejected": linked["rejected"], "link_model": linked["version"],
                "missing_alert_refs": sorted(refs - {a["message_id"] for a in cands}),
                "links": links}

    def incident_investigation(self, incident_id: str, version: int | None = None) -> dict:
        """The structured investigation workflow for one incident version (read-only)."""
        incident, _ = self._incident(incident_id, version)
        reviews = self.reviews.history(incident_id=incident_id)
        # messages are append-only and the findings file is replaced as a whole: the result only
        # changes when the message count, the reviews or the findings file change
        key = (incident_id, incident["version"], message_count(self.settings.db_path),
               tuple(r["review_id"] for r in reviews), self.findings_available)
        cache = self.__dict__.setdefault("_investigation_cache", {})
        if key not in cache:
            if len(cache) >= 32:
                cache.pop(next(iter(cache)))
            cache[key] = investigate_incident(incident, self._stored_alerts(incident),
                                              self.findings if self.findings_available else None, reviews,
                                              hubs=self._hubs())
        return cache[key]

    def _stored_alerts(self, incident: dict) -> list[dict]:
        """The incident's stored alerts, oldest first (one read of the alert table)."""
        wanted = set(incident["alert_ids"])
        alerts = [a for a in self.alerts() if a["message_id"] in wanted]
        alerts.sort(key=lambda a: (a["first_seen"], a["message_id"]))
        return alerts

    def incident_alerts(self, incident_id: str, version: int | None = None, *, limit: int | None = None,
                        offset: int = 0, sort: str = "time", detector: str | None = None,
                        kind: str | None = None, alert_id: str | None = None) -> dict:
        """All alerts by default; limit/offset page them, sort="score" puts the highest RF
        score first, detector/kind filter. Counts per detector and per type are always given.
        With alert_id, `contains_alert` says whether that alert belongs to this version."""
        incident, _ = self._incident(incident_id, version)
        alerts = self._stored_alerts(incident)
        detectors = Counter(a["detector"] for a in alerts)
        kinds = Counter(alert_kind(a) for a in alerts)
        if detector:
            alerts = [a for a in alerts if a["detector"] == detector]
        if kind:
            alerts = [a for a in alerts if alert_kind(a) == kind]
        if sort == "score":
            alerts.sort(key=lambda a: -(a["rf_score"] if a["rf_score"] is not None else -1))
        total = len(alerts)
        page = alerts[offset:] if limit is None else alerts[offset:offset + limit]
        items = [{**a, "kind": alert_kind(a)} for a in page] if limit is not None else page
        return {"incident_id": incident_id, "version": incident["version"], "items": items, "total": total,
                "offset": offset, "limit": limit, "detector_counts": dict(detectors),
                "kind_counts": dict(kinds.most_common()),
                "contains_alert": None if alert_id is None else alert_id in set(incident["alert_ids"])}

    def incident_timeline(self, incident_id: str, version: int | None = None,
                          max_events: int | None = None) -> dict:
        """One event per alert. With max_events and a larger incident, the alerts are grouped
        instead: `story` lists each alert type in order of first appearance, and `buckets`
        counts alerts per time period and type (`events` is then empty)."""
        incident, _ = self._incident(incident_id, version)
        alerts = self._stored_alerts(incident)
        if max_events is not None and len(alerts) > max_events:
            return self._grouped_timeline(incident, alerts)
        links: dict[str, list[dict]] = {}
        for link in incident["link_reasons"]:
            links.setdefault(link["alert_id"], []).append(link)
        events = []
        for alert in alerts:
            events.append({
                "time": alert["first_seen"],
                "last_seen": alert["last_seen"],
                "alert_id": alert["message_id"],
                "kind": alert_kind(alert),
                "summary": alert["summary"],
                "detector": alert["detector"],
                "src_ip": alert["src_ip"],
                "dst_ip": alert["dst_ip"],
                "host_ip": alert["host_ip"],
                "hostname": alert["hostname"],
                "rf_score": alert["rf_score"],
                "context_score": (alert.get("context") or {}).get("score"),
                "rule_hits": alert["rule_hits"],
                "links": links.get(alert["message_id"], []),
            })
        return {"incident_id": incident_id, "version": incident["version"],
                "start_time": incident["start_time"], "end_time": incident["end_time"], "events": events,
                "grouped": False, "events_total": len(events)}

    def _grouped_timeline(self, incident: dict, alerts: list[dict], top_kinds: int = 6,
                          max_buckets: int = 60) -> dict:
        story: dict[str, dict] = {}
        for a in alerts:   # oldest first, so the first alert of a type is its first appearance
            k = alert_kind(a)
            s = story.setdefault(k, {"kind": k, "alerts": 0, "first_seen": a["first_seen"],
                                     "last_seen": a["last_seen"], "first_alert": a["message_id"],
                                     "max_rf_score": None, "detectors": Counter(), "targets": Counter()})
            s["alerts"] += 1
            s["last_seen"] = max(s["last_seen"], a["last_seen"])
            if a["rf_score"] is not None:
                s["max_rf_score"] = max(s["max_rf_score"] or 0.0, a["rf_score"])
            s["detectors"][a["detector"]] += 1
            s["targets"][a.get("dst_ip") or a.get("host_ip") or "-"] += 1
        steps = sorted(story.values(), key=lambda s: s["first_seen"])
        rules_of = {}
        for a in alerts:
            rules_of.setdefault(alert_kind(a), set()).update(a["rule_hits"])
        for s in steps:
            s["detectors"] = dict(s["detectors"])
            s["top_targets"] = [ip for ip, _ in s.pop("targets").most_common(3)]
            s.update(self._step_frameworks(incident, rules_of.get(s["kind"], set())))

        busiest = {s["kind"] for s in sorted(steps, key=lambda s: -s["alerts"])[:top_kinds]}
        times = [_parse_ts(a["first_seen"]) for a in alerts]
        size = _bucket_minutes((max(times) - min(times)).total_seconds() / 60, max_buckets)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        counts = Counter()
        for a, t in zip(alerts, times):
            minute = int((t - epoch).total_seconds() // 60)
            k = alert_kind(a)
            counts[(minute - minute % size, k if k in busiest else "Other types")] += 1
        buckets = [{"start": datetime.fromtimestamp(m * 60, timezone.utc).isoformat().replace("+00:00", "Z"),
                    "kind": k, "alerts": n} for (m, k), n in sorted(counts.items())]
        return {"incident_id": incident["incident_id"], "version": incident["version"],
                "start_time": incident["start_time"], "end_time": incident["end_time"],
                "grouped": True, "events": [], "events_total": len(alerts),
                "bucket_minutes": size, "buckets": buckets, "story": steps,
                "order_notes": self._order_notes(steps)}

    def _step_frameworks(self, incident: dict, rule_ids: set[str]) -> dict:
        """The ATT&CK technique a step's detection rules map to (O-1), with the support the
        incident gives it, and the Kill Chain stage: a hypothesis only if the incident has one."""
        kb = self.knowledge
        by_rule = {rid: tid for tid, rule in kb["rules"].items() for rid in rule.get("detection_rule_ids", [])}
        support = {t["technique_id"]: t["support"] for t in incident["candidate_techniques"]}
        stages = {s["stage"]: s["support"] for s in incident["stage_hypotheses"]}
        techniques = []
        for tid in sorted({by_rule[r] for r in rule_ids if r in by_rule}):
            possible = [h["stage"] for h in kb["rules"][tid].get("stage_hypotheses", [])]
            orders = [kb["stages"].get(st, {}).get("order") for st in possible]
            techniques.append({
                "technique_id": tid, "name": kb["techniques"].get(tid, {}).get("name", tid),
                "support": support.get(tid, "not mapped"),
                "possible_stages": possible,
                "stage_hypotheses": {st: stages[st] for st in possible if st in stages},
                "expected_order": min((o for o in orders if o), default=None),
            })
        return {"techniques": techniques}

    def _order_notes(self, steps: list[dict]) -> list[str]:
        """Where the real order differs from the Kill Chain order of the steps' possible stages."""
        notes, latest = [], None
        stage_name = lambda st: self.knowledge["stages"].get(st, {}).get("name", st.replace("_", " ").title())
        for s in steps:
            for t in s["techniques"]:
                if t["expected_order"] is None:
                    continue
                if latest and t["expected_order"] < latest[0]:
                    notes.append(f"{s['kind']} ({t['technique_id']}, {stage_name(t['possible_stages'][0])}) first "
                                 f"appears at {s['first_seen']}, after {latest[1]} ({latest[2]}), which the Kill "
                                 f"Chain places later. The actual order is shown.")
                if latest is None or t["expected_order"] > latest[0]:
                    latest = (t["expected_order"], s["kind"], stage_name(t["possible_stages"][0]))
        return notes

    def _classify_ref(self, ref: str, incident_alerts: set[str], stored_alerts: set[str] | None = None) -> dict:
        """stored_alerts: IDs of every stored Alert, when the caller classifies many references."""
        kind, _, item = ref.partition(":")
        if kind == "alert":
            found = (item in stored_alerts) if stored_alerts is not None else \
                ((m := self.memory.get(item)) is not None and m["message_type"] == "Alert")
            if not found:
                status = "missing"
            elif incident_alerts and item not in incident_alerts:
                status = "outside_incident"
            else:
                status = "resolved"
        elif kind == "flow":
            status = "not_checked" if self.flow_ids is None else ("resolved" if item in self.flow_ids else "missing")
        elif kind in ("incident", "assessment"):
            status = "resolved" if self.memory.get(item) or (kind == "incident" and self.memory.latest_incident(item)) else "missing"
        elif kind == "rule":
            status = "not_verified"
        else:
            status = "not_checked"
        return {"ref": ref, "kind": kind, "id": item, "status": status}

    def _benign_explanations(self, incident: dict) -> list[dict]:
        """Documented limitations from the O-1 knowledge base for each candidate technique."""
        rules = self.knowledge["rules"]
        out = []
        for t in incident["candidate_techniques"]:
            rule = rules.get(t["technique_id"])
            text = rule and rule.get("technique_evidence", {}).get("limitations")
            if text:
                out.append({"technique_id": t["technique_id"], "text": text,
                            "source": f"O-1 knowledge base ({rule['mapping_rule_id']})"})
        return out

    def incident_frameworks(self, incident_id: str, version: int | None = None,
                            max_evidence: int | None = None) -> dict:
        """max_evidence: list at most this many references per technique/stage; every
        reference is still checked and counted in evidence_total / evidence_status."""
        incident, _ = self._incident(incident_id, version)
        alert_ids = set(incident["alert_ids"])
        stored = self.memory.message_ids("Alert")
        kb = self.knowledge
        reviewed_refs = {o["evidence_ref"] for o in self.memory.investigation_observations()
                         if o["origin"] == "analyst_observation" and
                         o["verification_status"] == "verified"}

        def evidence(refs):
            checked = [self._classify_ref(r, alert_ids, stored) for r in refs]
            return {"evidence": _preview(checked, max_evidence), "evidence_total": len(checked),
                    "evidence_status": dict(Counter(e["status"] for e in checked)),
                    # Only provenance-tagged, verified analyst observations count as reviewed evidence.
                    "reviewed_evidence": bool(set(refs) & reviewed_refs)}

        techniques = []
        for t in incident["candidate_techniques"]:
            info = kb["techniques"].get(t["technique_id"], {})
            rule = kb["rules"].get(t["technique_id"], {})
            techniques.append({
                **t,
                "evidence_refs": _preview(t["evidence_refs"], max_evidence),
                "tactics": info.get("tactics", []),
                "reference_url": info.get("source_url"),
                "in_knowledge_base": bool(info),
                "possible_stages": [h["stage"] for h in rule.get("stage_hypotheses", [])],
                **evidence(t["evidence_refs"]),
            })
        hypotheses = {}
        for h in incident["stage_hypotheses"]:
            hypotheses.setdefault(h["stage"], []).append(h)
        stages = []
        for stage in KILL_CHAIN_STAGES:
            found = hypotheses.get(stage, [])
            rank = {"strong": 2, "weak": 1, "unmapped": 0}
            best = max((h["support"] for h in found), key=rank.get, default=None)
            refs = sorted({r for h in found for r in h["evidence_refs"]})
            stages.append({
                "stage": stage,
                "name": kb["stages"].get(stage, {}).get("name", stage.replace("_", " ").title()),
                "order": kb["stages"].get(stage, {}).get("order"),
                "description": kb["stages"].get(stage, {}).get("description"),
                "support": best or "no_hypothesis",
                **evidence(refs),
            })
        return {
            "incident_id": incident_id,
            "version": incident["version"],
            "techniques": techniques,
            "kill_chain": stages,
            "note": "Techniques and stages are hypotheses written by the Investigation Agent, not confirmed findings. "
                    "A technique can point to zero, one or several stages.",
        }

    # ------------------------------------------------------------ assessments
    def list_assessments(self, incident_id: str | None = None, current_only: bool = False,
                         max_refs: int | None = None) -> dict:
        groups = self._incident_groups()
        items = []
        for a in self._messages("Assessment"):
            if incident_id is not None and a["incident_id"] != incident_id:
                continue
            versions = groups.get(a["incident_id"])
            latest_version = versions[-1]["version"] if versions else None
            view = self._assessment_view(a, latest_version, max_refs)
            if current_only and not view["is_current"]:
                continue
            items.append(view)
        return {"items": items, "total": len(items)}

    def get_assessment(self, assessment_id: str) -> dict:
        a = self.memory.get(assessment_id)
        if a is None or a["message_type"] != "Assessment":
            raise NotFound(f"assessment {assessment_id} not found")
        latest = self.memory.latest_incident(a["incident_id"])
        return self._assessment_view(a, latest["version"] if latest else None)

    # ------------------------------------------------------------ reviews
    def pending_reviews(self) -> dict:
        items = []
        for a in self.list_assessments(current_only=True)["items"]:
            for rec in a["recommendations"]:
                if rec["review_decision"] == "pending":
                    items.append({"assessment_id": a["message_id"], "incident_id": a["incident_id"],
                                  "incident_version": a["incident_version"], "severity": a["severity"],
                                  **{k: rec[k] for k in ("index", "action", "reason", "recommendation_ref")}})
        return {"items": items, "total": len(items)}

    def record_review(self, **kwargs) -> tuple[dict, bool]:
        return self.reviews.record(self.memory, **kwargs)

    def review_history(self, assessment_id=None, incident_id=None) -> dict:
        groups = self._incident_groups()
        items = []
        for r in self.reviews.history(assessment_id=assessment_id, incident_id=incident_id):
            versions = groups.get(r["incident_id"])
            latest = versions[-1]["version"] if versions else None
            items.append({**r, "applies_to_latest_version": r["incident_version"] == latest})
        return {"items": items, "total": len(items)}

    # ------------------------------------------------------------ reports
    def _report_path(self, request_id: str) -> Path:
        """Path of a report file, only inside the configured reports folder."""
        if not REPORT_ID_RE.fullmatch(request_id or ""):
            raise NotFound("invalid report id")
        base = Path(self.settings.reports_dir).resolve()
        path = (base / f"{request_id}.md").resolve()
        if path.parent != base:
            raise NotFound("invalid report id")
        return path

    def _report_entry(self, request: dict, groups, assessments) -> dict:
        path = self._report_path(request["message_id"])
        assessment = assessments.get(request["assessment_id"])
        versions = groups.get(request["incident_id"])
        latest = versions[-1]["version"] if versions else None
        exists = path.is_file()
        stat = path.stat() if exists else None
        return {
            "request_id": request["message_id"],
            "incident_id": request["incident_id"],
            "assessment_id": request["assessment_id"],
            "requested_at": request["created_at"],
            "requested_by": request["producer"],
            "reason": request["requested_by_reason"],
            "format": request["format"],
            "severity": assessment["severity"] if assessment else None,
            "assessment_incident_version": assessment["incident_version"] if assessment else None,
            "latest_incident_version": latest,
            "is_current": bool(assessment) and assessment["incident_version"] == latest,
            "generated": exists,
            "size_bytes": stat.st_size if stat else None,
            "generated_at": datetime.fromtimestamp(int(stat.st_mtime), timezone.utc).isoformat().replace("+00:00", "Z")
            if stat else None,
            "data_source": self.data_source,
            "is_demo_data": self.data_source == "fixtures",
        }

    def list_reports(self) -> dict:
        groups = self._incident_groups()
        assessments = {a["message_id"]: a for a in self._messages("Assessment")}
        items = [self._report_entry(r, groups, assessments) for r in self._messages("ReportRequest")]
        items.sort(key=lambda r: r["requested_at"], reverse=True)
        return {"items": items, "total": len(items)}

    def _request(self, request_id: str) -> dict:
        self._report_path(request_id)  # validates the id format first
        request = self.memory.get(request_id)
        if request is None or request["message_type"] != "ReportRequest":
            raise NotFound(f"report {request_id} not found")
        return request

    def get_report(self, request_id: str) -> dict:
        request = self._request(request_id)
        groups = self._incident_groups()
        assessments = {a["message_id"]: a for a in self._messages("Assessment")}
        entry = self._report_entry(request, groups, assessments)
        path = self._report_path(request_id)
        entry["content"] = path.read_text(encoding="utf-8") if path.is_file() else None
        entry["has_evidence_export"] = path.with_name(f"{request_id}.evidence.csv").is_file()
        # A report is a snapshot: say so when an analyst acted on the incident after it was written.
        later = self._analyst_actions_after(request["incident_id"], entry["generated_at"]) \
            if entry["generated_at"] else []
        entry["newer_analyst_actions"] = later
        entry["is_stale"] = bool(later)
        return entry

    def _analyst_actions_after(self, incident_id: str, since: str) -> list[dict]:
        """Analyst undo/approve decisions and recommendation reviews on this incident newer than
        `since` (ISO UTC). Reports are written once; these are what they cannot show yet."""
        actions = [{"kind": "containment", "id": m["message_id"], "at": m["created_at"],
                    "analyst": m.get("analyst"), "what": f"{m['operation']} {m.get('action_id', '')}".strip()}
                   for m in self.memory.read("ContainmentAction")
                   if m["incident_id"] == incident_id and m.get("producer") == "analyst"]
        actions += [{"kind": "review", "id": r["review_id"], "at": r["reviewed_at"], "analyst": r.get("analyst"),
                     "what": f"{r['decision']} {r['recommendation_ref']}"}
                    for r in self.reviews.history(incident_id=incident_id)]
        cutoff = since.replace("+00:00", "Z")
        return sorted((a for a in actions if (a["at"] or "") > cutoff), key=lambda a: a["at"])

    def report_evidence_file(self, request_id: str) -> Path:
        """The report's complete evidence export (<request_id>.evidence.csv, large incidents only)."""
        self._request(request_id)
        path = self._report_path(request_id).with_name(f"{request_id}.evidence.csv")
        if not path.is_file():
            raise NotFound(f"report {request_id} has no evidence export")
        return path

    def report_file(self, request_id: str) -> Path:
        self._request(request_id)
        path = self._report_path(request_id)
        if not path.is_file():
            raise NotFound(f"report {request_id} has not been generated yet")
        return path

    def report_pdf(self, request_id: str) -> tuple[str, bytes]:
        from sentinelai.platform.monitor import run_state
        from sentinelai.reporting.pdf import available, report_pdf
        path = self.report_file(request_id)
        if not available():
            raise AssistantUnavailable("PDF export needs one more package: python -m pip install reportlab")
        written = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        return f"{path.stem}.pdf", report_pdf(path.read_text(encoding="utf-8"), label=run_state(self)["source"]["label"],
                                              generated_at=written)

    def generate_report(self, assessment_id: str) -> dict:
        """Run the existing Reporting Agent for an assessment.

        Reuses the ReportRequest already stored for that assessment (as the
        orchestrator does); otherwise writes a new one from the analyst.
        """
        assessment = self.memory.get(assessment_id)
        if assessment is None or assessment["message_type"] != "Assessment":
            raise NotFound(f"assessment {assessment_id} not found")
        latest = self.memory.latest_incident(assessment["incident_id"])
        if latest is None or latest["version"] != assessment["incident_version"]:
            raise Conflict("assessment does not match the latest incident version; no report generated")
        validation = self.validator.validate(self.memory, self.flow_ids)
        if not validation["valid"]:
            raise Conflict("evidence validation failed; no report generated: " + "; ".join(validation["errors"][:5]))

        request = next((r for r in self._messages("ReportRequest") if r["assessment_id"] == assessment_id), None)
        if request is None:
            request = {
                "message_id": f"repreq-{uuid4().hex}",
                "message_type": "ReportRequest",
                "schema_version": SCHEMA_VERSION,
                "created_at": _utc_now(),
                "producer": "analyst",
                "evidence_refs": [f"incident:{assessment['incident_id']}", f"assessment:{assessment_id}"],
                "incident_id": assessment["incident_id"],
                "assessment_id": assessment_id,
                "requested_by_reason": "Requested from the dashboard",
                "format": "markdown",
            }
            self.memory.write(request)
        agent = ReportingAgent(self.settings.reports_dir, flow_ids=self.flow_ids)
        try:
            agent.run(request, self.memory)
        except ValueError as exc:
            raise Conflict(f"Reporting Agent did not generate the report: {exc}") from exc
        return self.get_report(request["message_id"])

    # ------------------------------------------------------------ validation
    def validation(self) -> dict:
        # Messages are append-only, so the result only changes when the message count does.
        key = message_count(self.settings.db_path)
        cached = getattr(self, "_validation_cache", None)
        if cached is None or cached[0] != key:
            cached = self._validation_cache = (key, self.validator.validate(self.memory, self.flow_ids))
        result = cached[1]
        return {
            **result,
            "scope": "entire database",
            "flow_ids_available": len(self.flow_ids) if self.flow_ids is not None else 0,
            "rule_definitions_verified": False,
            "limitations": VALIDATION_LIMITATIONS,
            "data_source": self.data_source,
        }
