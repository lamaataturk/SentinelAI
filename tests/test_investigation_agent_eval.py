"""Investigation Agent evaluation (final validation): traceability of workflow statements and the
evaluation script's checks, on small fixtures."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

from sentinelai.investigation.workflow import investigate_incident
from test_phase3_evidence import _alert, _incident, _scenario

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import evaluate_investigation_agent as E  # noqa: E402

SECTIONS = ("observed_facts", "verified_detection_evidence", "model_observations", "unexplained_observations",
            "cross_host_and_time", "hypotheses")


def _two_host_case():
    _, findings, alerts = _scenario()
    alerts = alerts + [_alert("other-1", "10.0.0.77", "10.0.0.21", 2222, "2026-01-10T00:20:00Z")]
    other = copy.deepcopy(findings[0])
    other["finding_id"] = findings[0]["finding_id"] + "-b"
    other["source_host"] = "10.0.0.77"
    return alerts, findings + [other]


def test_every_workflow_statement_cites_evidence():
    """Regression: the cross-host statement ("N hosts show behavioural findings ...") had no references."""
    alerts, findings = _two_host_case()
    inv = investigate_incident(_incident(alerts), alerts, findings)
    assert inv["cross_host_and_time"], "fixture must produce the cross-host statement"
    for section in SECTIONS:
        for s in inv[section]:
            assert s["evidence_refs"], (section, s["statement"])
    cross = inv["cross_host_and_time"][0]
    assert {r[8:] for r in cross["evidence_refs"]} >= {f["finding_id"] for f in findings[-1:]}


def test_evaluation_checks_accept_a_clean_record_and_flag_violations():
    alerts, findings = _two_host_case()
    ids = {"alert": {a["message_id"] for a in alerts}, "finding": {f["finding_id"] for f in findings},
           "flow": {r[5:] for f in findings for r in f["evidence_refs"]} | {r[5:] for a in alerts
                                                                            for r in a["evidence_refs"] if r.startswith("flow:")},
           "incident": {"inc-net-1"}}
    inv = investigate_incident(_incident(alerts), alerts, findings)
    clean = E.check_workflow(inv, ids)
    assert clean.get("unsupported_statements", 0) == 0
    assert clean.get("hypothesis_names_technique_or_stage", 0) == 0
    assert clean.get("claims_unavailable_telemetry", 0) == 0
    assert clean["declares_required_gaps"] == 1 and clean["all_steps_present"] == 1
    bad = copy.deepcopy(inv)
    bad["hypotheses"].append({"kind": "hypothesis", "statement": "Possible T1048 exfiltration.", "evidence_refs": []})
    bad["observed_facts"].append({"kind": "observed_fact", "statement": "The host queried domain evil.example.",
                                  "evidence_refs": ["alert:alert-does-not-exist"]})
    flagged = E.check_workflow(bad, ids)
    assert flagged["unsupported_statements"] == 2
    assert flagged["hypothesis_names_technique_or_stage"] == 1
    assert flagged["claims_unavailable_telemetry"] == 1


def test_reference_resolution():
    ids = {"alert": {"alert-0123456789abcdef"}, "finding": {"fnd-1"}, "flow": {"f-1"}, "incident": {"inc-1"}}
    assert E.resolve("alert-0123456789abcdef", ids) and E.resolve("alert:alert-0123456789abcdef", ids)
    assert E.resolve("finding:fnd-1", ids) and E.resolve("flow:f-1", ids) and E.resolve("incident:inc-1", ids)
    assert not E.resolve("finding:fnd-2", ids) and not E.resolve("something", ids)


def test_weak_links_alone_are_named_and_never_count_as_behavioural_support():
    """Weak alert-finding links (4.4% consistent with labels on the six real runs) may bring a finding
    into the record as a lead, but must say so and must not be reported as behavioural support."""
    _, findings, _ = _scenario()
    host = findings[0]["source_host"]
    when = findings[0]["time_window"]["start"]
    service_port = findings[0]["destinations"]["top_ports"][0]["port"]
    victim_side = _alert("victim-1", "10.0.0.99", host, service_port, when)   # finding host is the DESTINATION
    inc = _incident([victim_side], entities={"ips": ["10.0.0.99", host], "hosts": ["10.0.0.99"]})
    inv = investigate_incident(inc, [victim_side], findings)
    levels = {s["finding_id"]: s["by_level"] for s in inv["linked_findings"]["linked_by_alerts"]}
    assert levels and all(set(v) == {"weak"} for v in levels.values()), levels
    assert inv["linked_findings"]["on_incident_hosts"] == 0
    assert inv["confidence"]["behavioral_support"] == "weak links only"
    obs = [s for s in inv["model_observations"] if s["finding_id"] in levels]
    assert obs and all(s["strongest_link"] == "weak" and "weak link(s) only" in s["statement"] for s in obs)
    assert inv["conclusion"]["uncertainty"] == "high"
