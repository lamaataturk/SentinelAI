"""Research Phase 3 (synthetic data only): alert<->finding correlation, detection context,
investigation workflow v2, window offsets, findings API. Real-data checks live in
tests/test_phase3_real_data.py and run only when the real runs exist."""
from __future__ import annotations

import copy
import json
import re

import numpy as np
import pandas as pd
import pytest

from sentinelai.investigation import behavior as B
from sentinelai.investigation.evidence_links import LinkConfig, link_alerts_to_findings
from sentinelai.investigation.findings import alert_id_for_flow, build_findings, detection_context
from sentinelai.investigation.workflow import STEPS, TELEMETRY_SOURCES, TIMELINE_MAX_EVENTS, investigate_incident

from test_behavioral_findings import _flows, _toy_findings


def _alert(flow_id, src, dst, port, when, detector="rules", rules=("R-MANY-PORTS-5MIN",), net="net", proto=6):
    return {"message_id": alert_id_for_flow(flow_id), "message_type": "Alert", "network": net, "detector": detector,
            "evidence_refs": [f"flow:{flow_id}"] + [f"rule:{r}" for r in rules], "rule_hits": list(rules),
            "src_ip": src, "dst_ip": dst, "dst_port": port, "protocol": proto, "first_seen": when, "last_seen": when,
            "rf_score": 0.9 if detector in ("rf", "hybrid") else None}


def _scenario():
    flows, w, idx, s, z, alerted = _toy_findings()
    findings = build_findings(flows, w, idx, s, z, threshold=float(np.sort(s)[-4]), alerted=alerted)
    alerts = [_alert(r.flow_id, r.src_ip, r.dst_ip, r.dst_port, r.start_time)
              for r in flows[alerted].itertuples()]
    # an alert from the scanning host that is NOT one of the finding's flows, inside its span
    alerts.append(_alert("extra-1", "10.0.0.66", "10.0.0.21", 2222, "2026-01-10T00:30:00Z"))
    # an alert far away in time from the same host
    alerts.append(_alert("late-1", "10.0.0.66", "10.0.0.21", 2222, "2026-01-11T09:00:00Z"))
    return flows, findings, alerts


# ------------------------------------------------------------------ correlation model
def test_links_distinguish_direct_and_correlated_evidence():
    _, findings, alerts = _scenario()
    res = link_alerts_to_findings(alerts, findings)
    scan = next(f for f in findings if f["source_host"] == "10.0.0.66")
    mine = [l for l in res["links"] if l["finding_id"] == scan["finding_id"]]
    direct = {l["alert_id"] for l in mine if l["relation"] == "direct"}
    assert direct == set(scan["alert_refs"]) and len(direct) == 10
    assert all(l["evidence_type"] == "direct_evidence" and l["strength"] == 1.0 for l in mine if l["relation"] == "direct")
    near = [l for l in mine if l["alert_id"] == alert_id_for_flow("extra-1")]
    assert len(near) == 1 and near[0]["relation"] == "same_host_time" and near[0]["evidence_type"] == "correlated_evidence"
    assert 0.0 < near[0]["strength"] < 1.0 and near[0]["supporting"]
    assert alert_id_for_flow("late-1") not in {l["alert_id"] for l in res["links"]}
    assert res["rejected"]["same_host_time: outside the finding's time span +- margin"] >= 1
    assert res["unmatched_alerts"] == 1


def test_duplicate_evidence_does_not_inflate_links():
    _, findings, alerts = _scenario()
    once = link_alerts_to_findings(alerts, findings)
    twice = link_alerts_to_findings(alerts + copy.deepcopy(alerts), findings + copy.deepcopy(findings))
    assert once["links_by_relation"] == twice["links_by_relation"] and once["alerts"] == twice["alerts"]
    assert once["findings"] == twice["findings"]


def test_same_ip_on_another_network_is_never_linked():
    _, findings, alerts = _scenario()
    other = [dict(a, network="other-net", message_id=a["message_id"] + "x") for a in alerts]
    res = link_alerts_to_findings(other, findings)
    assert res["links"] == []
    assert any(k.startswith("different network") for k in res["rejected"])


def test_hub_destination_links_are_rejected():
    flows = _flows([("10.0.0.5", "10.0.0.53", 53, 17, m, 80) for m in range(30)])
    w, idx = B.host_windows(flows)
    z = np.zeros((len(w), len(B.WINDOW_FEATURES)))
    findings = build_findings(flows, w, idx, np.ones(len(w)), z, 0.5, alerted=np.zeros(len(flows), bool))
    # many hosts contact the finding's host -> it is a hub, links through it are not specific
    alerts = [_alert(f"h{i}", f"10.0.1.{i}", "10.0.0.5", 53, "2026-01-10T00:05:00Z", proto=17) for i in range(10)]
    res = link_alerts_to_findings(alerts, findings, LinkConfig(hub_min_sources=5, hub_share=0.25))
    assert res["links"] == []
    assert res["rejected"]["target_host_time through a hub host (not specific)"] == 10
    assert "10.0.0.5" in res["hubs"]["net"]


def test_alert_referenced_by_finding_but_missing_is_reported():
    _, findings, alerts = _scenario()
    res = link_alerts_to_findings(alerts[3:], findings)
    assert res["rejected"]["alert referenced by the finding is not in the alert store"] == 3


def test_link_model_reads_no_labels():
    _, findings, alerts = _scenario()
    labelled = [dict(a, label=1, label_raw="scan") for a in alerts]
    assert link_alerts_to_findings(labelled, findings)["links"] == link_alerts_to_findings(alerts, findings)["links"]


# ------------------------------------------------------------------ detection context
def test_detection_context_aligns_stored_alerts_and_latest_incidents():
    flows, _, alerts = _scenario()
    updates = [{"incident_id": "inc-net-a", "version": 1, "alert_ids": [alerts[0]["message_id"]]},
               {"incident_id": "inc-net-a", "version": 2, "alert_ids": [alerts[1]["message_id"]]}]
    ctx = detection_context(flows, alerts + [alerts[0]], updates)
    assert int(ctx["alerted"].sum()) == 10                       # extra-1 / late-1 have no flow in the table
    assert sorted(ctx["alerts_without_flow"]) == sorted([alert_id_for_flow("extra-1"), alert_id_for_flow("late-1")])
    assert ctx["incidents_by_alert"] == {alerts[1]["message_id"]: ["inc-net-a"]}   # latest version only
    assert set(ctx["detectors"][ctx["alerted"]]) == {"rules"}


# ------------------------------------------------------------------ windows
def test_window_offset_zero_is_the_phase2_window():
    flows = _toy_findings()[0]
    a, ia = B.host_windows(flows)
    b, ib = B.host_windows(flows, B.WINDOW_S, 0)
    pd.testing.assert_frame_equal(a, b)
    c, _ = B.host_windows(flows, B.WINDOW_S, 450)
    assert set((c["window_start"] - 450) % B.WINDOW_S) == {0}


# ------------------------------------------------------------------ workflow v2
def _incident(alerts, **extra):
    return {"incident_id": "inc-net-1", "version": 1, "network": "net", "alert_ids": [a["message_id"] for a in alerts],
            "entities": {"ips": ["10.0.0.66", "10.0.0.20"], "hosts": ["10.0.0.66"]},
            "start_time": "2026-01-10T00:00:00Z", "end_time": "2026-01-10T00:44:00Z", "confidence": "medium",
            "uncertainty_notes": [], "candidate_techniques": [{"technique_id": "T1595", "support": "weak",
                                                               "evidence_refs": [f"alert:{a['message_id']}" for a in alerts]}],
            "stage_hypotheses": [], **extra}


def test_workflow_has_the_ten_steps_and_keeps_kinds_apart():
    _, findings, alerts = _scenario()
    inv = investigate_incident(_incident(alerts), alerts, findings)
    assert inv["steps"] == list(STEPS) and len(STEPS) == 10
    kinds = {"observed_fact", "verified_detection", "model_observation", "statistical_deviation", "hypothesis",
             "analyst_conclusion"}
    for key in ("observed_facts", "verified_detection_evidence", "model_observations", "statistical_deviations",
                "unexplained_observations", "cross_host_and_time", "repeated_behaviour", "conflicting_evidence",
                "hypotheses", "analyst_conclusions"):
        assert {s["kind"] for s in inv[key]} <= kinds, key
    assert inv["conclusion"]["kind"] == "hypothesis" and inv["conclusion"]["status"] == "workflow_summary"
    assert inv["conclusion"]["uncertainty"] in ("medium", "high")
    assert not re.search(r"\bT1\d{3}\b", json.dumps(inv["hypotheses"]))
    assert inv["attack_indicators"]["candidate_techniques"][0]["source"] == "incident.candidate_techniques"
    assert inv["linked_findings"]["links_by_relation"]["direct"] == 10
    events = inv["timeline"]["events"]
    assert [pd.Timestamp(e["time"]) for e in events] == sorted(pd.Timestamp(e["time"]) for e in events)
    assert {e["evidence_type"] for e in events} <= {"direct_evidence", "model_observation"}


def test_workflow_ignores_duplicate_evidence():
    _, findings, alerts = _scenario()
    inc = _incident(alerts)
    a = investigate_incident(inc, alerts, findings)
    b = investigate_incident(inc, alerts + copy.deepcopy(alerts), findings + copy.deepcopy(findings))
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_workflow_reports_missing_evidence_instead_of_crashing():
    _, findings, alerts = _scenario()
    inc = _incident(alerts)
    inv = investigate_incident(inc, alerts[:5], None)
    assert inv["linked_alerts"]["missing"] == len(alerts) - 5
    assert inv["linked_findings"]["available"] is False
    assert any("No behavioural findings file" in m for m in inv["missing_evidence"])
    assert inv["conclusion"]["uncertainty"] == "high"
    empty = investigate_incident(_incident([]), [], [])
    assert empty["linked_alerts"]["stored"] == 0 and empty["timeline"]["events"] == []


def test_workflow_marks_unavailable_telemetry_and_invents_none():
    _, findings, alerts = _scenario()
    inv = investigate_incident(_incident(alerts), alerts, findings)
    assert set(inv["telemetry"]) == set(TELEMETRY_SOURCES)
    assert inv["telemetry"]["netflow"]["available"] is True
    assert all(not v["available"] for k, v in inv["telemetry"].items() if k != "netflow")
    text = json.dumps({k: v for k, v in inv.items() if k not in ("telemetry", "missing_evidence")})
    assert not re.search(r"user ?name|process name|command line|http://|\.exe\b", text, re.I)
    later = investigate_incident(_incident(alerts), alerts, findings, available_telemetry=("netflow", "dns_query_logs"))
    assert later["telemetry"]["dns_query_logs"]["available"] is True


def test_workflow_groups_a_large_incident_and_stays_small():
    alerts = [_alert(f"big-{i}", "10.0.0.66", "10.0.0.20", 1000 + i % 50, f"2026-01-10T{i // 600:02d}:{(i // 10) % 60:02d}:00Z",
                     detector="hybrid") for i in range(5000)]
    inv = investigate_incident(_incident(alerts), alerts, [])
    assert inv["timeline"]["grouped"] and len(inv["timeline"]["events"]) < TIMELINE_MAX_EVENTS
    assert sum(e["alerts"] for e in inv["timeline"]["events"]) == 5000
    assert len(json.dumps(inv)) < 200_000
    assert inv["linked_alerts"]["stored"] == 5000


# ------------------------------------------------------------------ API
@pytest.fixture
def phase3_api(demo_settings, tmp_path):
    from dataclasses import replace

    from fastapi.testclient import TestClient
    from sentinelai.platform.api import create_app

    flows, w, idx, s, z, alerted = _toy_findings()
    out = build_findings(flows.assign(network="fixture-net"), w, idx, s, z, threshold=-1.0, alerted=alerted)
    path = tmp_path / "behavioral_findings.json"
    path.write_text(json.dumps(out))
    with TestClient(create_app(replace(demo_settings, findings_path=path))) as client:
        yield client, out, path


def test_findings_sorting_filters_and_pagination(phase3_api):
    api, out, _ = phase3_api
    by_flows = api.get("/api/findings", params={"sort": "flows"}).json()["findings"]
    assert [f["supporting_flows"] for f in by_flows] == sorted((f["supporting_flows"] for f in out), reverse=True)
    page1 = api.get("/api/findings", params={"limit": 2, "offset": 0}).json()
    page2 = api.get("/api/findings", params={"limit": 2, "offset": 2}).json()
    assert page1["total"] == page2["total"] == len(out)
    assert not {f["finding_id"] for f in page1["findings"]} & {f["finding_id"] for f in page2["findings"]}
    sustained = api.get("/api/findings", params={"sustained": True}).json()
    assert sustained["total"] == sum(f["time_window"]["sustained"] for f in out)
    assert api.get("/api/findings", params={"sort": "bogus"}).status_code == 422
    assert api.get("/api/findings", params={"incident_id": "inc-0001"}).json()["total"] == 0


def test_finding_alerts_endpoint(phase3_api):
    api, out, _ = phase3_api
    fid = out[0]["finding_id"]
    body = api.get(f"/api/findings/{fid}/alerts").json()
    assert body["finding_id"] == fid and "links" in body and body["link_model"].startswith("evidence-links")
    assert api.get("/api/findings/fnd-nothere/alerts").status_code == 404


def test_corrupt_findings_file_is_reported_not_served(demo_settings, tmp_path):
    from dataclasses import replace

    from fastapi.testclient import TestClient
    from sentinelai.platform.api import create_app

    path = tmp_path / "behavioral_findings.json"
    path.write_text("{not json")
    with TestClient(create_app(replace(demo_settings, findings_path=path))) as api:
        body = api.get("/api/findings").json()
        assert body["available"] is False and body["total"] == 0 and "could not be read" in body["error"]
        inv = api.get("/api/incidents/inc-0001/investigation").json()
        assert inv["linked_findings"]["available"] is False
    path.write_text(json.dumps([{"finding_id": "fnd-x"}]))          # parses, but is not a finding
    with TestClient(create_app(replace(demo_settings, findings_path=path))) as api:
        assert "has no" in api.get("/api/findings").json()["error"]


def test_workflow_reads_string_uncertainty_notes_as_one_note():
    _, findings, alerts = _scenario()
    note = "No ATT&CK technique supported by the available evidence."
    inv = investigate_incident(_incident(alerts, uncertainty_notes=note, benign_explanations="Backup job at night."),
                               alerts, findings)
    assert inv["confidence"]["uncertainty"][0] == note
    assert any(s["statement"] == "Stored benign explanation: Backup job at night." for s in inv["conflicting_evidence"])


def test_subset_linking_uses_network_wide_hubs():
    from sentinelai.investigation.evidence_links import network_hubs

    flows = _flows([("10.0.0.5", "10.0.0.53", 53, 17, m, 80) for m in range(30)])
    w, idx = B.host_windows(flows)
    z = np.zeros((len(w), len(B.WINDOW_FEATURES)))
    findings = build_findings(flows, w, idx, np.ones(len(w)), z, 0.5, alerted=np.zeros(len(flows), bool))
    everyone = [_alert(f"h{i}", f"10.0.1.{i}", "10.0.0.5", 53, "2026-01-10T00:05:00Z", proto=17) for i in range(10)]
    subset = everyone[:2]                       # e.g. one incident: on its own, .5 does not look like a hub
    assert link_alerts_to_findings(subset, findings)["links"]
    hubs = network_hubs(everyone, findings)
    res = link_alerts_to_findings(subset, findings, hubs=hubs)
    assert res["links"] == [] and res["rejected"]["target_host_time through a hub host (not specific)"] == 2
