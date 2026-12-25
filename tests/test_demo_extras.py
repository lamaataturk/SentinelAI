"""Demo Mode DEMONSTRATION extras: every tab has data, every reference resolves, reset restores it."""
from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinelai.platform.api import create_app
from sentinelai.platform.config import Settings

FIX = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture()
def demo_api(tmp_path):
    from init_demo import initialise
    db, reports = tmp_path / "demo" / "sentinelai_demo.db", tmp_path / "demo" / "reports"
    initialise(db, reports, log=lambda *_: None, extras=True)
    with TestClient(create_app(Settings.for_mode("demo", db_path=db, reports_dir=reports))) as client:
        yield client


def test_live_feed_status_is_labelled_and_derived_from_the_fixtures(demo_api):
    live = demo_api.get("/api/live").json()
    status = live["status"]
    assert status["demonstration"] is True and "DEMONSTRATION" in status["note"]
    with open(FIX / "features_sample.csv", newline="") as fh:
        flows = sum(1 for _ in csv.DictReader(fh))
    assert status["flows_total"] == status["flows_processed"] == flows
    assert status["alerts_written"] == live["counts"]["Alert"]
    assert status["dispatcher"]["ContainmentAction"] == live["counts"]["ContainmentAction"]


def test_adaptive_rules_have_versions_reasons_and_feedback(demo_api):
    rules = demo_api.get("/api/rules").json()["networks"][0]
    assert rules["version"] == 3 and rules["initial"]["R-MANY-PORTS-5MIN"] == 10.0
    history = demo_api.get("/api/rules/history").json()
    assert {i["source"] for i in history["items"]} >= {"initial", "baseline", "analyst_feedback"}
    assert all(i["reason"].startswith("DEMONSTRATION") for i in history["items"])
    assert history["events"] and history["feedback"]


def test_timings_exist_and_follow_the_illustrative_offsets(demo_api):
    timing = demo_api.get("/api/timing").json()
    extras = json.loads((FIX / "demo_extras.json").read_text())["illustrative_timings_s"]
    assert timing["alerts_measured"] == demo_api.get("/api/stats").json()["total_alerts"]
    expected = extras["ingest_after_event"] + extras["feature_extraction_and_scoring"] + extras["alert_written_after_scoring"]
    assert timing["summary"]["detection_latency_s"]["mean"] == pytest.approx(expected, abs=1e-3)


def test_findings_cover_the_three_categories_and_their_evidence_resolves(demo_api):
    body = demo_api.get("/api/findings").json()
    assert body["available"] and set(body["by_category"]) == {"explained_by_alerts", "unexplained_suspicious",
                                                              "insufficient_evidence"}
    with open(FIX / "features_sample.csv", newline="") as fh:
        flows = {r["flow_id"] for r in csv.DictReader(fh)}
    alerts = {a["message_id"] for a in demo_api.get("/api/alerts").json()["items"]}
    incidents = {i["incident_id"] for i in demo_api.get("/api/incidents").json()["items"]}
    for f in body["findings"]:
        full = demo_api.get(f"/api/findings/{f['finding_id']}").json()
        assert {r[5:] for r in full["evidence_refs"]} <= flows
        assert set(full["alert_refs"]) <= alerts and set(full["incident_refs"]) <= incidents


def test_demo_evaluation_is_computed_from_the_fixture_labels(demo_api):
    ev = demo_api.get("/api/evaluation").json()
    assert ev["demonstration"] is True and "NOT the trained Random Forest" in ev["note"]
    total = next(r for r in ev["per_network"] if r["network"] == "ALL TEST" and r["approach"].startswith("Hybrid OR"))
    with open(FIX / "features_sample.csv", newline="") as fh:
        labels = {r["flow_id"]: int(r["label"]) for r in csv.DictReader(fh)}
    flagged = {ref[5:] for a in json.loads((FIX / "alerts.json").read_text()) for ref in a["evidence_refs"]
               if ref.startswith("flow:")}
    tp = sum(1 for f, y in labels.items() if y and f in flagged)
    fp = sum(1 for f, y in labels.items() if not y and f in flagged)
    assert (total["tp"], total["fp"]) == (tp, fp)
    assert total["tp"] + total["fp"] + total["fn"] + total["tn"] == len(labels)
    assert total["precision"] == pytest.approx(tp / (tp + fp))


def test_held_action_can_be_approved_and_blocks_can_be_undone(demo_api):
    items = {i["action_id"]: i for i in demo_api.get("/api/containment").json()["items"]}
    held = next(i for i in items.values() if i["status"] == "waiting for confirmation")
    block = next(i for i in items.values() if i["action"] == "block_ip")
    assert block["status"] == "active" and demo_api.get("/api/containment").json()["blocklist"]
    assert demo_api.post(f"/api/containment/{held['action_id']}/approve",
                         json={"analyst": "test", "comment": ""}).status_code == 201
    assert demo_api.post(f"/api/containment/{block['action_id']}/undo",
                         json={"analyst": "test", "comment": ""}).status_code == 201
    after = demo_api.get("/api/containment").json()
    states = {i["action_id"]: i["status"] for i in after["items"]}
    assert states[held["action_id"]] == "active" and states[block["action_id"]] == "undone"
    assert not after["blocklist"]
    assert any(r["action_id"] == held["action_id"] and r["active"] for r in after["firewall_rules"])
    audit = demo_api.get("/api/audit").json()
    assert audit["status"] == "intact" and not audit["problems"]

    # the reset restores the original demonstration state
    reset = demo_api.post("/api/demo/reset", json={}).json()
    assert reset["reset"] and reset["validation_passed"]
    states = {i["action_id"]: i["status"] for i in demo_api.get("/api/containment").json()["items"]}
    assert states[held["action_id"]] == "waiting for confirmation" and states[block["action_id"]] == "active"


def test_demo_reset_is_refused_outside_demo_mode(tmp_path):
    live = Settings.for_mode("live", db_path=tmp_path / "live.db", reports_dir=tmp_path / "r", flows_csv=None)
    with TestClient(create_app(live)) as client:
        assert client.post("/api/demo/reset", json={}).status_code == 404
