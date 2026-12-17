"""ALL-1 (b): the message contract for the shared incident state.

Agents never call each other. They write these four message types to shared
memory (Lama's SQLite store) and read the ones they need:

    Detection Agent      --Alert-->           shared memory
    Investigation Agent  --IncidentUpdate-->  shared memory
    Response Agent       --Assessment-->      shared memory
    Orchestrator/analyst --ReportRequest-->   shared memory -> Reporting Agent
    Response Agent/analyst --ContainmentAction--> shared memory (simulated layer)

ContainmentAction (added 14 Dec 2026, v1.0-compatible: older bundles without it stay
valid) records an action on the SIMULATED enforcement layer, never a real network change.

Every message is a plain JSON object with a common envelope plus a payload.
validate_message() checks one message; validate_bundle() checks that all
evidence references between messages resolve.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from datetime import datetime

SCHEMA_VERSION = "1.0"

MESSAGE_TYPES = ("Alert", "IncidentUpdate", "Assessment", "ReportRequest", "ContainmentAction")

PRODUCERS = {
    "Alert": {"detection_agent", "ait_ids_loader"},
    "IncidentUpdate": {"investigation_agent"},
    "Assessment": {"response_agent"},
    "ReportRequest": {"orchestrator", "analyst"},
    "ContainmentAction": {"response_agent", "analyst"},
}

ID_PREFIX = {
    "Alert": "alert-",
    "IncidentUpdate": "incupd-",
    "Assessment": "assess-",
    "ReportRequest": "repreq-",
    "ContainmentAction": "contain-",
}

# Evidence references are "<kind>:<id>", e.g. "flow:f-000123", "alert:alert-0001".
# "containment" (14 Dec 2026) cites a ContainmentAction message, e.g. from its undo.
EVIDENCE_KINDS = {"flow", "alert", "incident", "assessment", "rule", "raw_log", "technique", "containment"}

# Containment (simulated enforcement layer only; sentinelai/response/containment.py).
CONTAINMENT_ACTIONS = ("log_only", "raise_monitoring", "rate_limit_dns", "block_ip", "isolate_host",
                       "alert_immediately")
# apply = the action is in force on the simulated layer; hold = waiting for the analyst's
# confirmation (critical asset); revert = undone by the analyst (or a held action declined).
CONTAINMENT_OPERATIONS = ("apply", "hold", "revert")
CONTAINMENT_TARGET_KINDS = ("host", "ip", "none")

DETECTORS = {"rf", "rules", "hybrid", "ids", "context"}  # ids = Wazuh/Suricata/AMiner (AIT-ADS)
# Detection Agent detectors (flow alerts). "context": raised only by the contextual second
# stage (sentinelai/detection/context.py), i.e. neither the RF threshold nor a rule fired.
FLOW_DETECTORS = ("rf", "rules", "hybrid", "context")
IDS_SOURCES = {"wazuh", "suricata", "aminer"}
SUPPORT_LEVELS = {"strong", "weak", "unmapped"}
CONFIDENCE = {"high", "medium", "low"}
LINK_STRENGTH = {"strong", "weak"}
INCIDENT_STATUS = {"open", "closed"}
SEVERITIES = ("Low", "Medium", "High", "Critical")
REVIEW_STATUS = {"pending", "approved", "rejected"}
TRIAGE_ASSESSMENTS = {"likely_attack", "uncertain", "likely_benign_noise", "not_estimated"}
RISK_CATEGORIES = {"confirmed_malicious", "high_confidence_suspicious", "insufficient_evidence", "unclassified"}
KILL_CHAIN_STAGES = (
    "reconnaissance",
    "weaponization",
    "delivery",
    "exploitation",
    "installation",
    "command_and_control",
    "actions_on_objectives",
)

_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
ENVELOPE_FIELDS = ("message_id", "message_type", "schema_version", "created_at", "producer", "evidence_refs")


# ---------------------------------------------------------------- helpers
def _is_utc(ts) -> bool:
    if not isinstance(ts, str) or not ts.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def _is_ip(v) -> bool:
    try:
        ipaddress.ip_address(str(v))
        return True
    except ValueError:
        return False


def _check_refs(refs, errors, where):
    if not isinstance(refs, list):
        errors.append(f"{where}: evidence_refs must be a list")
        return
    for r in refs:
        if not isinstance(r, str) or ":" not in r or r.split(":", 1)[0] not in EVIDENCE_KINDS:
            errors.append(f"{where}: bad evidence ref {r!r} (use kind:id, kind in {sorted(EVIDENCE_KINDS)})")


def _require(msg, keys, errors, where):
    for k in keys:
        if k not in msg:
            errors.append(f"{where}: missing field {k!r}")


# ---------------------------------------------------------------- per type
def _validate_alert(m, e, w):
    _require(m, ("network", "detector", "first_seen", "last_seen", "host_ip", "src_ip", "dst_ip",
                 "src_port", "dst_port", "protocol", "rf_score", "rule_hits", "ids_source",
                 "signature", "user", "hostname", "summary"), e, w)
    if e:
        return
    if m["detector"] not in DETECTORS:
        e.append(f"{w}: detector must be one of {sorted(DETECTORS)}")
    # IPs are never dropped. Detection Agent alerts always come from a flow, so
    # src_ip and dst_ip are required. IDS alerts (AIT-ADS) keep every IP the
    # source record has; when it has no src/dst (e.g. the CSV export), the IP
    # of the host that raised the alert (host_ip) is required instead.
    for k in ("src_ip", "dst_ip", "host_ip"):
        if m[k] is not None and not _is_ip(m[k]):
            e.append(f"{w}: {k} is not a valid IP")
    if m["detector"] == "ids":
        if m["host_ip"] is None and (m["src_ip"] is None or m["dst_ip"] is None):
            e.append(f"{w}: ids alerts need host_ip, or both src_ip and dst_ip")
    else:
        for k in ("src_ip", "dst_ip"):
            if m[k] is None:
                e.append(f"{w}: {k} is required (IPs are never dropped)")
    for k in ("first_seen", "last_seen"):
        if not _is_utc(m[k]):
            e.append(f"{w}: {k} must be ISO 8601 UTC ending in Z")
    if m["rf_score"] is not None and not (0.0 <= float(m["rf_score"]) <= 1.0):
        e.append(f"{w}: rf_score must be between 0 and 1 or null")
    if m["detector"] in ("rf", "hybrid") and m["rf_score"] is None:
        e.append(f"{w}: rf/hybrid alerts need an rf_score")
    if m["detector"] in ("rules", "hybrid") and not m["rule_hits"]:
        e.append(f"{w}: rules/hybrid alerts need at least one rule hit")
    if m["detector"] == "ids" and m["ids_source"] not in IDS_SOURCES:
        e.append(f"{w}: ids alerts need ids_source in {sorted(IDS_SOURCES)}")
    # Optional (v1.0-compatible): the contextual second stage's score and its reasons.
    context = m.get("context")
    if m["detector"] == "context" and (context is None or m["rf_score"] is None):
        e.append(f"{w}: context alerts need an rf_score and a context block")
    if context is not None:
        if not isinstance(context, dict):
            e.append(f"{w}: context must be an object or null")
        else:
            for k in ("score", "threshold"):
                v = context.get(k)
                if not isinstance(v, (int, float)) or not 0.0 <= float(v) <= 1.0:
                    e.append(f"{w}: context.{k} must be a number between 0 and 1")
            if not isinstance(context.get("model"), str) or not context.get("model"):
                e.append(f"{w}: context.model must name the model version")
            if not isinstance(context.get("factors", []), list):
                e.append(f"{w}: context.factors must be a list")
    # Optional (v1.0-compatible, 14 Dec 2026): which rule-threshold version was in force
    # when this alert was raised (adaptive rules, sentinelai/detection/adaptive.py).
    rules = m.get("rules")
    if rules is not None:
        if not isinstance(rules, dict):
            e.append(f"{w}: rules must be an object or null")
        else:
            version = rules.get("version")
            if type(version) is not int or version < 1:
                e.append(f"{w}: rules.version must be a positive integer")
            if not isinstance(rules.get("set_id"), str) or not rules.get("set_id"):
                e.append(f"{w}: rules.set_id must name the threshold set")
            for key in ("thresholds", "values"):
                block = rules.get(key)
                if not isinstance(block, dict) or not all(
                        isinstance(v, (int, float)) and not isinstance(v, bool) for v in block.values()):
                    e.append(f"{w}: rules.{key} must map names to numbers")
            if not isinstance(rules.get("adaptive"), bool):
                e.append(f"{w}: rules.adaptive must be true or false")
    if not m["evidence_refs"]:
        e.append(f"{w}: an alert must cite at least one flow, raw_log or rule")


def _validate_incident(m, e, w):
    _require(m, ("incident_id", "version", "status", "network", "alert_ids", "entities",
                 "start_time", "end_time", "link_reasons", "candidate_techniques",
                 "stage_hypotheses", "confidence", "uncertainty_notes"), e, w)
    if e:
        return
    if not str(m["incident_id"]).startswith("inc-"):
        e.append(f"{w}: incident_id must start with 'inc-'")
    if m["status"] not in INCIDENT_STATUS:
        e.append(f"{w}: status must be open/closed")
    if m["confidence"] not in CONFIDENCE:
        e.append(f"{w}: confidence must be high/medium/low")
    if not m["alert_ids"]:
        e.append(f"{w}: an incident needs at least one alert")
    for ip in m["entities"].get("ips", []):
        if not _is_ip(ip):
            e.append(f"{w}: entities.ips has invalid IP {ip!r}")
    for lr in m["link_reasons"]:
        _require(lr, ("alert_id", "linked_to", "shared_entity", "gap_seconds", "strength"), e, w + ".link_reasons")
        if lr.get("strength") not in LINK_STRENGTH:
            e.append(f"{w}: link strength must be strong/weak")
    for t in m["candidate_techniques"]:
        _require(t, ("technique_id", "name", "support", "evidence_refs"), e, w + ".technique")
        if not _TECHNIQUE_RE.match(str(t.get("technique_id", ""))):
            e.append(f"{w}: bad ATT&CK id {t.get('technique_id')!r}")
        if t.get("support") not in SUPPORT_LEVELS:
            e.append(f"{w}: technique support must be strong/weak/unmapped")
        if t.get("support") != "unmapped" and not t.get("evidence_refs"):
            e.append(f"{w}: technique {t.get('technique_id')} has no evidence")
        _check_refs(t.get("evidence_refs", []), e, w + ".technique")
    for s in m["stage_hypotheses"]:
        _require(s, ("stage", "support", "evidence_refs"), e, w + ".stage")
        if s.get("stage") not in KILL_CHAIN_STAGES:
            e.append(f"{w}: unknown Kill Chain stage {s.get('stage')!r}")
        if s.get("support") not in SUPPORT_LEVELS:
            e.append(f"{w}: stage support must be strong/weak/unmapped")
        _check_refs(s.get("evidence_refs", []), e, w + ".stage")


def _validate_assessment(m, e, w):
    _require(m, ("incident_id", "incident_version", "severity", "policy_rule_id",
                 "severity_reasons", "recommendations", "review_status"), e, w)
    if e:
        return
    if m["severity"] not in SEVERITIES:
        e.append(f"{w}: severity must be one of {SEVERITIES}")
    if not m["severity_reasons"]:
        e.append(f"{w}: severity needs at least one reason")
    if m["review_status"] not in REVIEW_STATUS:
        e.append(f"{w}: review_status must be pending/approved/rejected")
    triage = m.get("triage")              # optional (v1.0-compatible), advisory only
    if triage is not None:
        if not isinstance(triage, dict):
            e.append(f"{w}: triage must be an object or null")
        else:
            if triage.get("kind") != "model_estimate":
                e.append(f"{w}: triage.kind must be 'model_estimate'")
            if triage.get("priority") not in (1, 2, 3):
                e.append(f"{w}: triage.priority must be 1, 2 or 3")
            if triage.get("assessment") not in TRIAGE_ASSESSMENTS:
                e.append(f"{w}: triage.assessment must be one of {sorted(TRIAGE_ASSESSMENTS)}")
            for reason in triage.get("reasons", []):
                _check_refs(reason.get("evidence_refs", []), e, w + ".triage")
    risk = m.get("risk")                  # optional (v1.0-compatible), kept apart from severity
    if risk is not None:
        if not isinstance(risk, dict):
            e.append(f"{w}: risk must be an object or null")
        else:
            if risk.get("kind") != "evidence_assessment":
                e.append(f"{w}: risk.kind must be 'evidence_assessment'")
            if risk.get("category") not in RISK_CATEGORIES:
                e.append(f"{w}: risk.category must be one of {sorted(RISK_CATEGORIES)}")
            for reason in risk.get("reasons", []):
                _check_refs(reason.get("evidence_refs", []), e, w + ".risk")
    for r in m["recommendations"]:
        _require(r, ("action", "reason", "requires_human_approval"), e, w + ".recommendation")
        if r.get("requires_human_approval") is not True:
            e.append(f"{w}: every recommendation must require human approval (advice only)")


def _validate_report_request(m, e, w):
    _require(m, ("incident_id", "assessment_id", "requested_by_reason", "format"), e, w)
    if e:
        return
    if m["format"] not in ("markdown", "html"):
        e.append(f"{w}: format must be markdown or html")


def _validate_containment(m, e, w):
    _require(m, ("network", "incident_id", "incident_version", "assessment_id", "action_id", "action", "operation",
                 "target", "severity", "catalogue_rule", "technique_ids", "reason", "undo", "simulated",
                 "reversible", "requires_confirmation", "analyst", "responds_to"), e, w)
    if e:
        return
    if not str(m["incident_id"]).startswith("inc-"):
        e.append(f"{w}: incident_id must start with 'inc-'")
    if type(m["incident_version"]) is not int or m["incident_version"] < 1:
        e.append(f"{w}: incident_version must be a positive integer")
    if not str(m["assessment_id"]).startswith("assess-"):
        e.append(f"{w}: assessment_id must start with 'assess-'")
    if not isinstance(m["action_id"], str) or not m["action_id"].startswith("act-"):
        e.append(f"{w}: action_id must start with 'act-'")
    if m["action"] not in CONTAINMENT_ACTIONS:
        e.append(f"{w}: action must be one of {CONTAINMENT_ACTIONS}")
    if m["operation"] not in CONTAINMENT_OPERATIONS:
        e.append(f"{w}: operation must be one of {CONTAINMENT_OPERATIONS}")
    if m["severity"] not in SEVERITIES:
        e.append(f"{w}: severity must be one of {SEVERITIES}")
    # Never a real network change, and every action can be undone.
    if m["simulated"] is not True:
        e.append(f"{w}: containment is simulated only (simulated must be true)")
    if m["reversible"] is not True:
        e.append(f"{w}: every containment action must be reversible")
    if not isinstance(m["requires_confirmation"], bool):
        e.append(f"{w}: requires_confirmation must be true or false")
    for k in ("reason", "undo", "catalogue_rule"):
        if not isinstance(m[k], str) or not m[k].strip():
            e.append(f"{w}: {k} must be a non-empty text")
    if not isinstance(m["technique_ids"], list) or not all(_TECHNIQUE_RE.match(str(t)) for t in m["technique_ids"]):
        e.append(f"{w}: technique_ids must be a list of ATT&CK ids")
    target = m["target"]
    if not isinstance(target, dict) or target.get("kind") not in CONTAINMENT_TARGET_KINDS:
        e.append(f"{w}: target.kind must be one of {CONTAINMENT_TARGET_KINDS}")
    elif target["kind"] == "none":
        if target.get("value") is not None:
            e.append(f"{w}: target.value must be null when target.kind is none")
    elif not _is_ip(target.get("value")):
        e.append(f"{w}: target.value must be an IP address")
    refs = m["evidence_refs"] if isinstance(m["evidence_refs"], list) else []
    if m["operation"] in ("apply", "hold") and m["producer"] == "response_agent":
        # The automatic step must say which assessment and which observations it acted on.
        if f"assessment:{m['assessment_id']}" not in refs:
            e.append(f"{w}: an automatic action must cite its assessment")
        if not any(str(r).split(":", 1)[0] in ("alert", "flow", "raw_log") for r in refs):
            e.append(f"{w}: an automatic action must cite at least one alert, flow or raw log")
    if m["operation"] == "hold" and m["requires_confirmation"] is not True:
        e.append(f"{w}: a held action must require confirmation")
    if m["producer"] == "analyst":
        if m["operation"] == "hold":
            e.append(f"{w}: only the Response Agent holds an action for confirmation")
        if not isinstance(m["responds_to"], str) or not m["responds_to"].startswith("contain-"):
            e.append(f"{w}: an analyst action must name the action message it undoes or confirms (responds_to)")
        elif f"containment:{m['responds_to']}" not in refs:
            e.append(f"{w}: an analyst action must cite containment:{m['responds_to']}")
        if not isinstance(m["analyst"], str):
            e.append(f"{w}: analyst must be a text label (may be empty)")
    elif m["operation"] == "revert":
        e.append(f"{w}: only an analyst can revert an action")
    elif m["responds_to"] is not None or m["analyst"] is not None:
        e.append(f"{w}: responds_to and analyst are null on Response Agent actions")


_VALIDATORS = {
    "Alert": _validate_alert,
    "IncidentUpdate": _validate_incident,
    "Assessment": _validate_assessment,
    "ReportRequest": _validate_report_request,
    "ContainmentAction": _validate_containment,
}


def validate_message(msg: dict) -> list[str]:
    """Returns a list of problems with one message; empty list = valid."""
    errors: list[str] = []
    where = str(msg.get("message_id", "<no id>"))
    _require(msg, ENVELOPE_FIELDS, errors, where)
    if errors:
        return errors
    mtype = msg["message_type"]
    if mtype not in MESSAGE_TYPES:
        return [f"{where}: unknown message_type {mtype!r}"]
    if not msg["message_id"].startswith(ID_PREFIX[mtype]):
        errors.append(f"{where}: {mtype} ids must start with {ID_PREFIX[mtype]!r}")
    if msg["schema_version"] != SCHEMA_VERSION:
        errors.append(f"{where}: schema_version must be {SCHEMA_VERSION}")
    if not _is_utc(msg["created_at"]):
        errors.append(f"{where}: created_at must be ISO 8601 UTC ending in Z")
    if msg["producer"] not in PRODUCERS[mtype]:
        errors.append(f"{where}: producer {msg['producer']!r} may not write {mtype}")
    _check_refs(msg["evidence_refs"], errors, where)
    _VALIDATORS[mtype](msg, errors, where)
    return errors


def validate_bundle(messages: list[dict], flow_ids: set[str] | None = None) -> list[str]:
    """Checks every message, then checks that references between them resolve."""
    errors: list[str] = []
    for m in messages:
        errors += validate_message(m)
    ids = [m.get("message_id") for m in messages]
    counts = Counter(ids)          # linear; ids.count() per id was quadratic (minutes at 100k messages)
    dupes = {i for i, n in counts.items() if n > 1}
    if dupes:
        errors.append(f"duplicate message ids: {sorted(dupes)}")

    alerts = {m["message_id"] for m in messages if m.get("message_type") == "Alert"}
    incidents = {}
    for m in messages:
        if m.get("message_type") == "IncidentUpdate":
            incidents.setdefault(m["incident_id"], set()).add(m["version"])
    assessments = {m["message_id"]: m for m in messages if m.get("message_type") == "Assessment"}

    containments = {m["message_id"]: m for m in messages if m.get("message_type") == "ContainmentAction"}
    known = {"alert": alerts, "incident": set(incidents), "assessment": set(assessments),
             "containment": set(containments)}
    if flow_ids is not None:
        known["flow"] = flow_ids

    def resolve(ref, where):
        kind, _, rid = ref.partition(":")
        if kind in known and rid not in known[kind]:
            errors.append(f"{where}: reference {ref} points to nothing")

    for m in messages:
        w = m.get("message_id")
        for ref in m.get("evidence_refs", []):
            resolve(ref, w)
        if m.get("message_type") == "IncidentUpdate":
            for a in m["alert_ids"]:
                if a not in alerts:
                    errors.append(f"{w}: alert {a} not found")
            for part in m["candidate_techniques"] + m["stage_hypotheses"]:
                for ref in part["evidence_refs"]:
                    resolve(ref, w)
        if m.get("message_type") == "Assessment":
            if m["incident_id"] not in incidents:
                errors.append(f"{w}: incident {m['incident_id']} not found")
            elif m["incident_version"] not in incidents[m["incident_id"]]:
                errors.append(f"{w}: incident version {m['incident_version']} not found")
        if m.get("message_type") == "ReportRequest":
            if m["incident_id"] not in incidents:
                errors.append(f"{w}: incident {m['incident_id']} not found")
            a = assessments.get(m["assessment_id"])
            if a is None:
                errors.append(f"{w}: assessment {m['assessment_id']} not found")
            elif a["incident_id"] != m["incident_id"]:
                errors.append(f"{w}: assessment is for a different incident")
        if m.get("message_type") == "ContainmentAction":
            a = assessments.get(m["assessment_id"])
            if a is None:
                errors.append(f"{w}: assessment {m['assessment_id']} not found")
            elif (a["incident_id"], a["incident_version"]) != (m["incident_id"], m["incident_version"]):
                errors.append(f"{w}: assessment is for a different incident or version")
            elif a["severity"] != m["severity"] and m["producer"] == "response_agent":
                errors.append(f"{w}: severity differs from its assessment")
            if m["responds_to"] is not None:
                earlier = containments.get(m["responds_to"])
                if earlier is None:
                    errors.append(f"{w}: containment {m['responds_to']} not found")
                elif earlier["action_id"] != m["action_id"]:
                    errors.append(f"{w}: responds to a different action")
    return errors
