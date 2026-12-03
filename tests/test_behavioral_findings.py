"""Research Phase 2: label-free baselines, behavioural findings, investigation workflow, API."""
from __future__ import annotations

import json
import re

import numpy as np
import pandas as pd
import pytest

from sentinelai.investigation import behavior as B
from sentinelai.investigation.findings import CATEGORIES, FindingsConfig, alert_id_for_flow, build_findings
from sentinelai.investigation.workflow import investigate_incident


def _flows(rows):
    df = pd.DataFrame(rows, columns=["src_ip", "dst_ip", "dst_port", "protocol", "minute", "bytes"])
    t0 = pd.Timestamp("2026-01-10T00:00:00Z")
    df["start_time"] = [(t0 + pd.Timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ") for m in df["minute"]]
    df["end_time"] = df["start_time"]
    df["flow_id"] = [f"f-{i:05d}" for i in range(len(df))]
    df["network"] = "net"
    df["packets"] = 2
    df["duration_s"] = 0.1
    return df.drop(columns="minute")


def test_service_groups():
    g = B.service_group([53, 5353, 137, 443, 123], [17, 17, 17, 6, 17])
    assert list(g) == ["dns", "local_discovery", "local_discovery", "tcp", "other_udp"]


def test_host_windows_new_destinations_are_past_only():
    f = _flows([("10.0.0.1", "10.0.0.9", 80, 6, 0, 100),      # window 0: first window -> 0 by design
                ("10.0.0.1", "10.0.0.9", 80, 6, 16, 100),     # window 1: seen before
                ("10.0.0.1", "10.0.0.8", 22, 6, 17, 100)])    # window 1: new host, new port
    w, idx = B.host_windows(f)
    assert len(w) == 2 and list(idx) == [0, 1, 1]
    assert w.loc[0, "new_dst_host_share"] == 0.0
    assert w.loc[1, "new_dst_host_share"] == pytest.approx(0.5)
    assert w.loc[1, "new_dst_port_share"] == pytest.approx(0.5)
    assert w.loc[1, "flows"] == 2 and w.loc[1, "distinct_dst_ports"] == 2


@pytest.mark.parametrize("make", [B.RobustZ, B.QuantileTail, B.RobustCovariance, B.IForest, B.LocalDensity])
def test_scorers_rank_an_outlier_above_normal_points(make):
    rng = np.random.default_rng(0)
    X = rng.normal(0, 1, (600, 3))
    groups = np.where(np.arange(600) % 2 == 0, "a", "b")
    m = make(min_rows=50).fit(X, groups)
    s = m.score(np.vstack([np.zeros(3), np.full(3, 8.0)]), np.array(["a", "unseen"]))
    assert s[1] > s[0]


def test_iterative_trim_drops_exactly_the_requested_share():
    X = np.random.default_rng(1).normal(size=(1000, 2))
    _, hist = B.iterative_trim(B.RobustZ, X, rounds=2, trim=0.1)
    assert [int(k.sum()) for k in hist] == [1000, 900, 810]


def _toy_findings():
    rows = []
    for m in range(0, 45, 1):                      # host .66: 3 windows of many-port traffic
        rows.append(("10.0.0.66", "10.0.0.20", 1000 + m, 6, m, 60))
    for h in range(2, 10):                          # 8 quiet hosts, same small pattern
        for m in (1, 20, 40):
            rows.append((f"10.0.0.{h}", "10.0.0.53", 53, 17, m, 80))
    flows = _flows(rows)
    w, idx = B.host_windows(flows)
    X = B.window_matrix(w)
    scorer = B.RobustZ(min_rows=1).fit(X)
    s, z = scorer.score(X), scorer.zscores(X)
    alerted = np.zeros(len(flows), bool)
    alerted[flows["src_ip"].eq("10.0.0.66").to_numpy() & (np.arange(len(flows)) < 10)] = True
    return flows, w, idx, s, z, alerted


def test_findings_keep_evidence_and_never_carry_attack_attribution():
    flows, w, idx, s, z, alerted = _toy_findings()
    out = build_findings(flows, w, idx, s, z, threshold=float(np.sort(s)[-4]), alerted=alerted)
    assert out, "the scanning host should produce a finding"
    f = next(x for x in out if x["source_host"] == "10.0.0.66")
    assert f["kind"] == "behavioral_anomaly" and f["category"] in CATEGORIES
    assert f["time_window"]["windows"] == 3 and f["time_window"]["sustained"]
    assert len(f["evidence_refs"]) == f["supporting_flows"] == 45
    assert all(r.startswith("flow:f-") for r in f["evidence_refs"])
    assert f["alert_refs"] == sorted(alert_id_for_flow(x) for x in flows.loc[alerted, "flow_id"])
    assert f["detection_overlap"]["alerted_flows"] == 10
    assert f["category"] == "overlaps_alerts"
    text = json.dumps(out)
    assert not re.search(r"\bT1\d{3}\b|severity|kill.?chain|reconnaissance", text, re.I)
    assert f["investigation_status"] == "unreviewed" and f["model"]["findings_config"] == FindingsConfig().fingerprint()


def test_findings_refuse_labelled_input():
    flows, w, idx, s, z, alerted = _toy_findings()
    with pytest.raises(ValueError):
        build_findings(flows.assign(label=0), w, idx, s, z, 0.0, alerted=alerted)


def test_category_rules():
    flows, w, idx, s, z, alerted = _toy_findings()
    everything = build_findings(flows, w, idx, s, z, threshold=-1.0, alerted=np.zeros(len(flows), bool))
    cats = {f["source_host"]: f["category"] for f in everything}
    # every quiet host does the same thing in the same windows -> peer-wide pattern
    assert cats["10.0.0.2"] == "unusual_likely_benign"
    assert cats["10.0.0.66"] == "unexplained_suspicious"
    all_alerted = build_findings(flows, w, idx, s, z, threshold=-1.0, alerted=np.ones(len(flows), bool))
    assert {f["category"] for f in all_alerted} == {"explained_by_alerts"}


def test_workflow_separates_kinds_of_knowledge():
    flows, w, idx, s, z, alerted = _toy_findings()
    findings = build_findings(flows, w, idx, s, z, threshold=float(np.sort(s)[-4]), alerted=alerted)
    alerts = [{"message_id": alert_id_for_flow(x), "detector": "rules", "rule_hits": ["R-MANY-PORTS-5MIN"],
               "src_ip": "10.0.0.66", "dst_ip": "10.0.0.20", "first_seen": "2026-01-10T00:05:00Z"}
              for x in flows.loc[alerted, "flow_id"]]
    incident = {"incident_id": "inc-net-1", "version": 2, "network": "net", "alert_ids": [a["message_id"] for a in alerts],
                "entities": {"ips": ["10.0.0.66", "10.0.0.20"]}, "start_time": "2026-01-10T00:05:00Z",
                "end_time": "2026-01-10T00:10:00Z", "confidence": "medium", "uncertainty_notes": []}
    inv = investigate_incident(incident, alerts, findings)
    assert inv["incident_version"] == 2 and len(inv["steps"]) == 10
    assert {s["kind"] for s in inv["observed_facts"]} == {"observed_fact"}
    assert {s["kind"] for s in inv["verified_detection_evidence"]} == {"verified_detection"}
    assert inv["model_observations"] and {s["kind"] for s in inv["model_observations"]} == {"model_observation"}
    assert inv["hypotheses"] and all(h["kind"] == "hypothesis" and h["status"] == "to_check" for h in inv["hypotheses"])
    assert not re.search(r"\bT1\d{3}\b", json.dumps(inv["hypotheses"]))
    assert inv["analyst_conclusions"][0]["statement"] == "No analyst decision recorded yet."


# ------------------------------------------------------------------ API
@pytest.fixture
def findings_api(demo_settings, tmp_path):
    from dataclasses import replace

    from fastapi.testclient import TestClient
    from sentinelai.platform.api import create_app

    flows, w, idx, s, z, alerted = _toy_findings()
    out = build_findings(flows.assign(network="fixture-net"), w, idx, s, z, threshold=-1.0, alerted=alerted)
    path = tmp_path / "behavioral_findings.json"
    path.write_text(json.dumps(out))
    with TestClient(create_app(replace(demo_settings, findings_path=path))) as client:
        yield client, out


def test_findings_endpoints(findings_api):
    api, out = findings_api
    body = api.get("/api/findings").json()
    assert body["total"] == len(out) and "not alerts" in body["notice"]
    one = api.get("/api/findings", params={"host": "10.0.0.66"}).json()["findings"][0]
    full = api.get(f"/api/findings/{one['finding_id']}").json()
    assert full["evidence_refs_total"] == len(full["evidence_refs"]) == 45
    assert api.get("/api/findings/fnd-doesnotexist").status_code == 404
    assert api.get("/api/findings", params={"category": "bogus"}).status_code == 422


def test_no_findings_file_means_empty_list(api):
    body = api.get("/api/findings").json()
    assert body["available"] is False and body["total"] == 0


def test_incident_investigation_endpoint(api):
    r = api.get("/api/incidents/inc-0001/investigation")
    assert r.status_code == 200
    inv = r.json()
    assert inv["incident_id"] == "inc-0001" and inv["incident_version"] == 2
    assert inv["verified_detection_evidence"] and inv["model_observations"] == []
    assert api.get("/api/incidents/inc-0001/investigation", params={"version": 1}).json()["incident_version"] == 1
    assert api.get("/api/incidents/inc-9999/investigation").status_code == 404
