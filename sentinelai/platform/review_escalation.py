"""Raise a Low incident with analyst-reviewed evidence (14 Dec 2026).

Detector alerts alone only ever give WEAK technique support, so on AIT every incident is
rated Low and containment can only log and watch. The severity policy is evidence-based and
stays unchanged; what moves an incident up is reviewed evidence. This module is the way to
give it:

1. The analyst looks at the real logs behind an alert (web server, DNS server, host audit)
   and confirms a technique on the dashboard (Containment page) or with
   ``POST /api/incidents/{id}/evidence``, naming the log they checked as a ``raw_log:``
   reference. Optionally a second, independent log confirms the Kill Chain stage.
2. That is stored as an analyst-verified EvidenceObservation (append-only table, the same
   route the O-3 mapper and Reem's Investigation Agent already use: strong support needs an
   ``analyst_observation`` that is ``verified`` and cites a ``raw_log:``).
3. The Investigation Agent re-investigates the network: the technique becomes STRONG (and the
   stage, when a stage log is given), a new IncidentUpdate version is written, the unchanged
   policy re-rates it (one strong technique -> Medium SEV-STRONG-EVIDENCE; three linked stages
   with strong Actions on Objectives -> High), and the containment step escalates by itself
   (Medium: monitoring + DNS rate limit; High: block the source / isolate the host).

A running live replay picks the new evidence up within a second (EventDispatcher). For a
finished run, the API applies it at once, or use ``scripts/apply_reviewed_evidence.py``.
The analyst's name and comment are self-reported labels; there is no authentication.
"""
from __future__ import annotations

from sentinelai.frameworks.mapper import _OBSERVATION_RULES

REVIEWABLE_TECHNIQUES = {t: {"verified_kind": strong, "stage_kind": stage_kind, "stage": stage}
                         for t, (_weak, strong, stage_kind, stage) in _OBSERVATION_RULES.items()}


class ReviewError(ValueError):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status


def _clean_ref(ref: str | None, what: str) -> str | None:
    if ref is None or not str(ref).strip():
        return None
    ref = str(ref).strip()
    if not ref.startswith("raw_log:"):
        ref = "raw_log:" + ref
    if len(ref) <= len("raw_log:") or len(ref) > 300 or any(c in ref for c in "\n\r\t"):
        raise ReviewError(422, f"{what} must name the log you checked, e.g. raw_log:dns-server/queries.log#2022-01-18T13")
    return ref


def record_reviewed_evidence(memory, incident_id: str, alert_id: str, technique_id: str, evidence_ref: str,
                             stage_evidence_ref: str | None = None, analyst: str = "") -> list[dict]:
    """Store analyst-verified observations for one alert of an incident. Returns what was stored."""
    incident = memory.latest_incident(incident_id)
    if incident is None:
        raise ReviewError(404, f"incident {incident_id} not found")
    if alert_id not in set(incident["alert_ids"]):
        raise ReviewError(422, f"{alert_id} is not an alert of {incident_id} (latest version)")
    rule = REVIEWABLE_TECHNIQUES.get(technique_id)
    if rule is None:
        raise ReviewError(422, f"technique must be one of {sorted(REVIEWABLE_TECHNIQUES)}")
    ref = _clean_ref(evidence_ref, "evidence_ref")
    if ref is None:
        raise ReviewError(422, "evidence_ref is required: the log that shows the technique")
    stage_ref = _clean_ref(stage_evidence_ref, "stage_evidence_ref")
    if stage_ref is not None and rule["stage_kind"] is None:
        raise ReviewError(422, f"{technique_id} has no Kill Chain stage; leave stage_evidence_ref empty")
    if stage_ref is not None and stage_ref == ref:
        raise ReviewError(422, "the stage needs a second, independent log (a different raw_log reference)")
    source = f"analyst:{analyst.strip()}" if analyst.strip() else "analyst"
    observations = [{"kind": rule["verified_kind"], "alert_id": alert_id, "evidence_ref": ref,
                     "origin": "analyst_observation", "verification_status": "verified", "source_id": source}]
    if stage_ref is not None:
        observations.append({"kind": rule["stage_kind"], "alert_id": alert_id, "evidence_ref": stage_ref,
                             "origin": "analyst_observation", "verification_status": "verified",
                             "source_id": source})
    memory.add_investigation_observations(observations)
    return observations


def observation_keys(memory) -> set[tuple]:
    return {(o["kind"], o["alert_id"], o["evidence_ref"], o["origin"], o["source_id"])
            for o in memory.investigation_observations()}


def explain(memory, incident_id: str, technique_id: str) -> dict:
    """Support of the confirmed technique after re-investigation, and why it is not strong."""
    incident = memory.latest_incident(incident_id)
    found = next((t for t in (incident or {}).get("candidate_techniques", []) if t["technique_id"] == technique_id),
                 None)
    support = found["support"] if found else "not proposed"
    note = None
    if support != "strong":
        note = (f"{technique_id} is still {support}. "
                + ("A scan only becomes strong when its source is declared outside the network "
                   "(--external-sources, or an asset inventory); a known internal source stays weak by design."
                   if technique_id == "T1595" else
                   "The incident's current version does not contain the reviewed alert any more, "
                   "or the observation did not match it."))
    return {"technique_id": technique_id, "support_after": support, "note": note}


def apply_reviewed_evidence(memory, dispatcher, networks) -> dict:
    """Re-investigate the networks and carry every new message through the other agents."""
    before = memory.read_since(0)
    start = before[-1][0] if before else 0
    dispatcher.cursor = start
    dispatcher.mark_reviews_seen()
    for network in sorted(networks):
        dispatcher.investigation_agent.investigate_network(network, memory)
    dispatcher.drain()
    dispatcher.flush_reports(force=True)
    new = [m for _, m in memory.read_since(start)]
    return {"new_messages": len(new),
            "incident_updates": [f"{m['incident_id']} v{m['version']}" for m in new
                                 if m["message_type"] == "IncidentUpdate"],
            "assessments": [{"incident_id": m["incident_id"], "version": m["incident_version"],
                             "severity": m["severity"], "policy_rule_id": m["policy_rule_id"]}
                            for m in new if m["message_type"] == "Assessment"],
            "containment": [f"{m['action']} {m['operation']} {m['target']['value'] or ''}".strip()
                            for m in new if m["message_type"] == "ContainmentAction"],
            "errors": dispatcher.errors}
