"""Detection / investigation boundaries (final validation): behavioural findings and the investigation
workflow may describe an incident, never change it, and only a human writes an analyst conclusion."""
from __future__ import annotations

import copy

from sentinelai.investigation.workflow import investigate_incident
from test_phase3_evidence import _incident, _scenario


def test_workflow_never_changes_the_incident_alerts_or_findings_it_reads():
    _, findings, alerts = _scenario()
    incident = _incident(alerts)
    before = copy.deepcopy((incident, alerts, findings))
    inv = investigate_incident(incident, alerts, findings)
    assert (incident, alerts, findings) == before
    # techniques and stages are only quoted from the incident, with their source; never added
    quoted = inv["attack_indicators"]["candidate_techniques"]
    assert [q["technique_id"] for q in quoted] == [t["technique_id"] for t in incident["candidate_techniques"]]
    assert all(q["source"] == "incident.candidate_techniques" for q in quoted)
    assert all(q["support"] == "weak" for q in quoted)


def test_only_recorded_human_reviews_become_analyst_conclusions():
    _, findings, alerts = _scenario()
    incident = _incident(alerts)
    none = investigate_incident(incident, alerts, findings)
    assert [s["statement"] for s in none["analyst_conclusions"]] == ["No analyst decision recorded yet."]
    assert none["conclusion"]["kind"] == "hypothesis" and none["conclusion"]["status"] == "workflow_summary"
    review = {"review_id": "review-1", "incident_id": incident["incident_id"], "decision": "approved",
              "recommendation_ref": "assess-1#0", "comment": "checked the flows"}
    other = dict(review, review_id="review-2", incident_id="inc-other")
    rec = investigate_incident(incident, alerts, findings, [review, other])
    concl = rec["analyst_conclusions"]
    assert len(concl) == 1 and concl[0]["kind"] == "analyst_conclusion" and concl[0]["evidence_refs"] == ["review-1"]
    # a human decision does not lower the machine summary's uncertainty or change its kind
    assert rec["conclusion"]["uncertainty"] == none["conclusion"]["uncertainty"]
    assert rec["conclusion"]["kind"] == "hypothesis"
