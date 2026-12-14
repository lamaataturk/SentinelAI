"""API for the live features: live feed, adaptive rules (history, feedback, reset),
containment (list, report, undo, confirm) and timing."""
import pytest

from sentinelai.contracts.messages import validate_bundle
from sentinelai.detection.adaptive import ThresholdStore
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.response.enforcement import SimulatedEnforcement

TUNED = {"R-MANY-PORTS-5MIN": 10.0, "R-DNS-VOLUME-HIGH": 1000.0, "R-DNS-LARGE-QUERY": 450.0}


def test_containment_list_shows_the_simulated_layer(api):
    body = api.get("/api/containment").json()
    assert body["total"] == 6 and "Simulated" in body["note"]
    by_action = {i["action"]: i for i in body["items"] if i["incident_id"] == "inc-0001"}
    assert by_action["isolate_host"]["status"] == "undone"              # reverted in the fixtures
    assert by_action["block_ip"]["status"] == "active"
    assert [b["ip"] for b in body["blocklist"]] == ["203.0.113.66"]
    assert all(r["rule_text"].startswith("SIMULATED") for r in body["firewall_rules"])
    watch = next(i for i in body["items"] if i["catalogue_rule"] == "CONTAIN-LOW-WATCH")
    assert watch["target"]["value"] == "10.0.1.5" and watch["status"] == "active"
    assert not any(r["rule_kind"] == "isolate" for r in body["firewall_rules"])
    assert api.get("/api/system").json()["simulated_containment_actions"] == 7


def test_incident_containment_report(api):
    body = api.get("/api/incidents/inc-0001/containment").json()
    assert body["total"] == 4 and body["report"].startswith("# Containment report: inc-0001")
    assert "## How to undo" in body["report"]
    assert api.get("/api/incidents/inc-0003/containment").json() == {**api.get(
        "/api/incidents/inc-0003/containment").json(), "total": 0, "report": None}


def test_undo_then_conflict_then_not_found(api, demo_settings):
    action = next(i for i in api.get("/api/containment").json()["items"] if i["action"] == "block_ip")
    r = api.post(f"/api/containment/{action['action_id']}/undo", json={"analyst": "Lama", "comment": "test"})
    assert r.status_code == 201
    message = r.json()
    assert message["operation"] == "revert" and message["producer"] == "analyst" and message["simulated"] is True
    assert api.get("/api/containment").json()["blocklist"] == []
    assert api.post(f"/api/containment/{action['action_id']}/undo", json={}).status_code == 409
    assert api.post("/api/containment/act-0000000000000000/undo", json={}).status_code == 404
    assert api.post("/api/containment/not-an-action/undo", json={}).status_code == 422
    assert api.post(f"/api/containment/{action['action_id']}/approve", json={}).status_code == 409
    memory = SharedMemory(str(demo_settings.db_path))
    assert validate_bundle(memory.read()) == []


def test_confirming_a_held_action(api, demo_settings):
    memory = SharedMemory(str(demo_settings.db_path))
    # a Response Agent action held for confirmation (isolating a critical asset)
    hold = {**next(m for m in memory.read("ContainmentAction") if m["action"] == "raise_monitoring"),
            "message_id": "contain-hold-test", "action_id": "act-" + "1" * 16, "action": "isolate_host",
            "operation": "hold", "requires_confirmation": True, "target": {"kind": "host", "value": "10.0.1.53"},
            "catalogue_rule": "CONTAIN-HIGH-ISOLATE-HOST"}
    memory.write(hold)
    SimulatedEnforcement(demo_settings.db_path).enforce(hold)
    item = next(i for i in api.get("/api/containment").json()["items"] if i["action_id"] == hold["action_id"])
    assert item["status"] == "waiting for confirmation"
    r = api.post("/api/containment/act-1111111111111111/approve", json={"analyst": "Omar"})
    assert r.status_code == 201 and r.json()["operation"] == "apply" and r.json()["analyst"] == "Omar"
    rules = api.get("/api/containment").json()["firewall_rules"]
    assert any(x["rule_kind"] == "isolate" and "10.0.1.53" in x["rule_text"] for x in rules)
    assert validate_bundle(memory.read()) == []


def test_rules_empty_on_demo_data_then_history_feedback_and_reset(api, demo_settings):
    assert api.get("/api/rules").json()["networks"] == []
    assert api.post("/api/rules/reset", json={"network": "fixture-net"}).status_code == 404
    store = ThresholdStore(demo_settings.db_path)
    store.initialize("fixture-net", TUNED, "tuned")
    store.write_version("fixture-net", [{"rule_id": "R-DNS-LARGE-QUERY", "old": 450.0, "new": 405.0,
                                         "source": "baseline", "reason": "test"}], "2026-01-10T09:00:00.000Z")
    body = api.get("/api/rules").json()
    net = body["networks"][0]
    assert net["version"] == 2 and net["thresholds"]["R-DNS-LARGE-QUERY"] == 405.0
    assert net["initial"] == TUNED and body["bounds"]["R-DNS-LARGE-QUERY"] == {"min": 450.0, "max": 540.0}

    r = api.post("/api/alerts/alert-0007/feedback", json={"verdict": "rejected", "analyst": "Lama"})
    assert r.status_code == 201 and r.json()["verdict"] == "rejected"
    assert r.json()["rule_hits"] == ["R-DNS-VOLUME-HIGH", "R-DNS-LARGE-QUERY"]
    assert api.post("/api/alerts/alert-9999/feedback", json={"verdict": "rejected"}).status_code == 404
    assert api.post("/api/alerts/alert-0007/feedback", json={"verdict": "maybe"}).status_code == 422

    r = api.post("/api/rules/reset", json={"network": "fixture-net", "analyst": "Omar"})
    assert r.status_code == 201 and r.json()["version"] == 3 and r.json()["thresholds"] == TUNED
    history = api.get("/api/rules/history", params={"network": "fixture-net"}).json()
    assert [h["source"] for h in history["items"]][:3] == ["analyst_reset"] * 3
    assert history["feedback"][0]["alert_id"] == "alert-0007"
    assert api.get("/api/rules/history", params={"network": "bad network"}).status_code == 422


def test_live_and_timing_on_demo_data(api):
    live = api.get("/api/live").json()
    assert live["status"] is None and live["counts"]["Alert"] == 11
    assert len(live["recent_alerts"]) == 11 and live["recent_alerts"][0]["alert_id"] == "alert-0011"
    assert "not packet capture" in live["note"]
    timing = api.get("/api/timing").json()
    assert timing["alerts_measured"] == 0 and timing["summary"]["detection_latency_s"]["n"] == 0
    assert "| Detection latency" in timing["table_markdown"]


@pytest.mark.parametrize("path", ["/api/live?limit=0", "/api/timing?max_incidents=0",
                                  "/api/containment?incident_id=nope"])
def test_invalid_queries(api, path):
    assert api.get(path).status_code == 422
