"""Attack Simulation Lab: synthetic flows through the real feature pipeline and agents, isolated DB."""
from __future__ import annotations

import ipaddress

import pytest

from sentinelai.lab.generator import SCENARIOS, generate_flows
from sentinelai.platform.config import Settings
from sentinelai.streaming.replay import FLOW_COLUMNS


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_generator_writes_raw_flows_only(scenario):
    flows = generate_flows(scenario, run_number=1, start_ms=1_766_000_000_000.0, seed=3)
    assert list(flows.columns) == FLOW_COLUMNS                      # no label, score, alert or severity
    assert flows["flow_id"].str.startswith("f-lab-synthetic-0001-").all()
    assert (flows["network"] == "lab").all()
    assert flows["start_ms"].is_monotonic_increasing
    for ip in set(flows["src_ip"]) | set(flows["dst_ip"]):
        assert ipaddress.ip_address(ip).is_private                  # no real or public address


def test_each_run_uses_its_own_private_segment():
    a = generate_flows("port_scan", 1, 0.0, seed=1)
    b = generate_flows("port_scan", 2, 0.0, seed=1)
    assert not (set(a["src_ip"]) & set(b["src_ip"]))


def test_lab_database_is_separate_from_demo_and_live():
    lab, demo, live = (Settings.for_mode(m) for m in ("lab", "demo", "live"))
    assert len({lab.db_path, demo.db_path, live.db_path}) == 3
    assert len({lab.reports_dir, demo.reports_dir, live.reports_dir}) == 3
    assert "lab" in lab.db_path.parts


def test_runner_refuses_a_non_lab_database(tmp_path):
    from sentinelai.lab.runner import LabRunner
    with pytest.raises(ValueError):
        LabRunner(Settings.for_mode("live", db_path=tmp_path / "x.db", reports_dir=tmp_path / "r"), "unused")


@pytest.fixture()
def lab_api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from sentinelai.platform.api import create_app
    from sentinelai.streaming.synthetic import train_synthetic_bundle

    model = train_synthetic_bundle(tmp_path / "model.joblib")   # tests only; the lab uses the trained RF
    monkeypatch.setenv("SENTINELAI_LAB_MODEL", str(model))
    settings = Settings.for_mode("lab", db_path=tmp_path / "lab" / "lab.db", reports_dir=tmp_path / "lab" / "reports")
    with TestClient(create_app(settings)) as client:
        yield client


def test_scenarios_run_through_every_agent_and_can_be_repeated(lab_api):
    assert lab_api.get("/api/system").json()["data_source"] == "lab_synthetic"
    normal = lab_api.post("/api/lab/runs", json={"scenario": "normal"}).json()
    scan = lab_api.post("/api/lab/runs", json={"scenario": "port_scan"}).json()
    again = lab_api.post("/api/lab/runs", json={"scenario": "port_scan"}).json()
    assert normal["status"] == scan["status"] == again["status"] == "finished"
    assert (normal["run_id"], scan["run_id"], again["run_id"]) == ("labrun-0001", "labrun-0002", "labrun-0003")
    res = scan["result"]
    assert res["flows_generated"] > 0 and res["record_origin"] == "synthetic"
    # whatever the agents decided is read back from shared memory, not set by the lab
    alerts = lab_api.get("/api/alerts", params={"limit": 500}).json()["items"]
    stored = {a["message_id"] for a in alerts}
    assert set(res["example_alerts"]) <= stored
    if res["alerts"]:
        assert res["incidents"], "alerts were raised but the Investigation Agent made no incident"
        incidents = {i["incident_id"] for i in lab_api.get("/api/incidents").json()["items"]}
        assert {i["incident_id"] for i in res["incidents"]} <= incidents
        for report in res["reports"]:
            assert lab_api.get(f"/api/reports/{report}").json()["generated"]
        alert = lab_api.get(f"/api/alerts/{res['example_alerts'][0]}").json()
        flow_ref = next(e for e in alert["evidence"] if e["kind"] == "flow")
        assert flow_ref["status"] == "resolved"
        flow = lab_api.get(f"/api/flows/{flow_ref['id']}").json()
        assert flow["record_origin"] == "synthetic" and "win5_distinct_dst_ports" in flow
    runs = lab_api.get("/api/lab/runs").json()["items"]
    assert [r["run_id"] for r in runs] == ["labrun-0003", "labrun-0002", "labrun-0001"]
    sample = lab_api.get("/api/lab/runs/labrun-0002/flows").json()
    assert sample["total"] == res["flows_generated"] and "win5_conn_count" in sample["items"][0]
    assert lab_api.get("/api/validation").json()["valid"]


def test_unknown_scenarios_are_refused(lab_api):
    assert lab_api.post("/api/lab/runs", json={"scenario": "ransomware"}).status_code == 422


def test_lab_endpoints_do_not_exist_on_demo_or_live(api):
    assert api.post("/api/lab/runs", json={"scenario": "normal"}).status_code == 404
    assert api.get("/api/lab/runs").status_code == 404
    assert api.get("/api/lab/scenarios").json()["available"] is False
