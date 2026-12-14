"""Containment step (Response Agent) on the simulated enforcement layer: catalogue, critical
asset confirmation, undo, idempotence, report, and the unchanged default behaviour."""
import json
from pathlib import Path

import pytest

from sentinelai.contracts.messages import validate_bundle
from sentinelai.platform.orchestrator import Orchestrator
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.response.containment import (ContainmentEngine, ContainmentError, action_id_for,
                                             analyst_decision, containment_report)
from sentinelai.response.enforcement import SimulatedEnforcement
from sentinelai.response.response_agent import DEMO_ASSET_INVENTORY, ResponseAgent

FIX = Path(__file__).resolve().parents[1] / "fixtures"
FLOW_IDS = None


def _load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


@pytest.fixture
def memory(tmp_path):
    mem = SharedMemory(str(tmp_path / "c.db"))
    for name in ("alerts.json", "incident_updates.json", "assessments.json"):
        for message in _load(name):
            mem.write(message)
    return mem


@pytest.fixture
def enforcement(memory):
    return SimulatedEnforcement(memory.db_path)


def _assessment(memory, message_id):
    return memory.get(message_id)


def test_plan_matches_the_fixture_for_the_high_incident(memory):
    engine = ContainmentEngine(asset_inventory=DEMO_ASSET_INVENTORY)
    assessment = _assessment(memory, "assess-0001")
    incident = memory.latest_incident("inc-0001")
    alerts = {a["message_id"]: a for a in memory.read("Alert")}
    planned = {(p.action, p.target, p.catalogue_rule) for p in engine.plan(assessment, incident, alerts)}
    expected = {(m["action"], m["target"]["value"], m["catalogue_rule"])
                for m in _load("containment_actions.json")
                if m["producer"] == "response_agent" and m["incident_id"] == "inc-0001"}
    assert planned == expected
    # the victim web server is never blocked as "the attacker"
    assert ("block_ip", "10.0.1.20", "CONTAIN-HIGH-BLOCK-SOURCE") not in planned


def test_act_writes_valid_cited_messages_and_changes_only_simulated_tables(memory, enforcement):
    engine = ContainmentEngine(enforcement, DEMO_ASSET_INVENTORY)
    written = engine.act(_assessment(memory, "assess-0001"), memory)
    assert {m["action"] for m in written} == {"raise_monitoring", "rate_limit_dns", "block_ip", "isolate_host"}
    assert all(m["simulated"] and m["reversible"] and m["operation"] == "apply" for m in written)
    for m in written:     # every action cites its assessment and at least one alert of the incident
        assert "assessment:assess-0001" in m["evidence_refs"]
        assert any(r.startswith("alert:") for r in m["evidence_refs"])
        assert m["undo"] and m["reason"]
    assert validate_bundle(memory.read()) == []
    assert [b["ip"] for b in enforcement.blocklist()] == ["203.0.113.66"]
    kinds = sorted(r["rule_kind"] for r in enforcement.firewall_rules())
    assert kinds == ["block", "isolate", "monitor", "rate_limit"]
    assert all(r["rule_text"].startswith("SIMULATED") for r in enforcement.firewall_rules())


def test_act_is_idempotent(memory, enforcement):
    engine = ContainmentEngine(enforcement, DEMO_ASSET_INVENTORY)
    first = engine.act(_assessment(memory, "assess-0001"), memory)
    assert engine.act(_assessment(memory, "assess-0001"), memory) == []
    assert len(memory.read("ContainmentAction")) == len(first)
    assert len(enforcement.firewall_rules()) == 4


def test_low_severity_without_technique_only_logs(memory, enforcement):
    written = ContainmentEngine(enforcement).act(_assessment(memory, "assess-0003"), memory)
    assert [(m["action"], m["target"]["kind"]) for m in written] == [("log_only", "none")]
    assert enforcement.firewall_rules() == [] and enforcement.blocklist() == []


def test_low_severity_with_a_technique_logs_and_watches(memory, enforcement):
    """inc-0002: one weak T1595 alert from the monitoring host -> log and watch, nothing disruptive."""
    written = ContainmentEngine(enforcement).act(_assessment(memory, "assess-0002"), memory)
    assert [(m["action"], m["target"]["value"], m["catalogue_rule"]) for m in written] == [
        ("log_only", None, "CONTAIN-LOW-LOG"), ("raise_monitoring", "10.0.1.5", "CONTAIN-LOW-WATCH")]
    watch = written[1]
    assert watch["technique_ids"] == ["T1595"] and "alert:alert-0009" in watch["evidence_refs"]
    assert [r["rule_kind"] for r in enforcement.firewall_rules()] == ["monitor"]
    assert enforcement.blocklist() == []


def test_outdated_assessment_does_not_act(memory, enforcement):
    # assess for inc-0001 version 1 does not exist in the fixtures; fake an old one
    old = dict(_assessment(memory, "assess-0001"), incident_version=1)
    assert ContainmentEngine(enforcement).act(old, memory) == []


def test_critical_asset_isolation_waits_for_the_analyst(memory, enforcement):
    inventory = {"fixture-net": {"ip:10.0.1.20": "critical"}}
    engine = ContainmentEngine(enforcement, inventory)
    written = engine.act(_assessment(memory, "assess-0001"), memory)
    isolate = next(m for m in written if m["action"] == "isolate_host")
    assert isolate["operation"] == "hold" and isolate["requires_confirmation"] is True
    assert "critical asset" in isolate["reason"]
    assert not any(r["rule_kind"] == "isolate" for r in enforcement.firewall_rules())
    # the other actions are applied immediately
    assert any(r["rule_kind"] == "block" for r in enforcement.firewall_rules())

    approved = analyst_decision(memory, enforcement, isolate["action_id"], "approve", analyst="Omar",
                                comment="Confirmed with the asset owner")
    assert approved["operation"] == "apply" and approved["producer"] == "analyst"
    assert approved["responds_to"] == isolate["message_id"]
    assert any(r["rule_kind"] == "isolate" for r in enforcement.firewall_rules())
    assert enforcement.action(isolate["action_id"])["status"] == "active"
    assert validate_bundle(memory.read()) == []
    with pytest.raises(ContainmentError) as err:
        analyst_decision(memory, enforcement, isolate["action_id"], "approve")
    assert err.value.status == 409


def test_critical_named_host_also_needs_confirmation(memory, enforcement):
    engine = ContainmentEngine(enforcement, {"fixture-net": {"host:wordpress": "critical"}})
    written = engine.act(_assessment(memory, "assess-0001"), memory)
    assert next(m for m in written if m["action"] == "isolate_host")["operation"] == "hold"


def test_undo_reverts_the_simulated_layer_and_is_logged(memory, enforcement):
    engine = ContainmentEngine(enforcement, DEMO_ASSET_INVENTORY)
    written = engine.act(_assessment(memory, "assess-0001"), memory)
    block = next(m for m in written if m["action"] == "block_ip")
    undo = analyst_decision(memory, enforcement, block["action_id"], "undo", analyst="Lama",
                            comment="Authorised scanner")
    assert undo["operation"] == "revert" and f"containment:{block['message_id']}" in undo["evidence_refs"]
    assert "Authorised scanner" in undo["reason"]
    assert enforcement.blocklist() == []
    assert enforcement.blocklist(active_only=False)[0]["removed_at"] == undo["created_at"]
    assert not any(r["rule_kind"] == "block" for r in enforcement.firewall_rules())
    assert enforcement.action(block["action_id"])["status"] == "reverted"
    assert [row["operation"] for row in enforcement.log(block["action_id"])] == ["apply", "revert"]
    assert validate_bundle(memory.read()) == []
    with pytest.raises(ContainmentError) as err:
        analyst_decision(memory, enforcement, block["action_id"], "undo")
    assert err.value.status == 409
    with pytest.raises(ContainmentError) as err:
        analyst_decision(memory, enforcement, "act-0000000000000000", "undo")
    assert err.value.status == 404


def test_undone_action_is_not_reapplied_by_a_later_version(memory, enforcement):
    engine = ContainmentEngine(enforcement, DEMO_ASSET_INVENTORY)
    written = engine.act(_assessment(memory, "assess-0001"), memory)
    block = next(m for m in written if m["action"] == "block_ip")
    analyst_decision(memory, enforcement, block["action_id"], "undo")
    # a new incident version and assessment arrive (same content, version 3)
    v2 = memory.latest_incident("inc-0001")
    v3 = dict(v2, message_id="incupd-0001-v3", version=3)
    memory.write(v3)
    assessment = ResponseAgent().run(v3, memory)
    assert engine.act(assessment, memory) == []
    assert enforcement.blocklist() == []


def test_rebuild_recreates_the_layer_from_messages(memory, enforcement, tmp_path):
    engine = ContainmentEngine(enforcement, DEMO_ASSET_INVENTORY)
    written = engine.act(_assessment(memory, "assess-0001"), memory)
    analyst_decision(memory, enforcement, written[0]["action_id"], "undo")
    copy_db = tmp_path / "copy.db"
    other = SharedMemory(str(copy_db))
    for m in memory.read():
        other.write(m)
    rebuilt = SimulatedEnforcement(str(copy_db))
    assert rebuilt.rebuild(other) == len(memory.read("ContainmentAction"))
    assert rebuilt.rebuild(other) == 0
    strip = lambda rows: [{k: v for k, v in r.items() if k != "rule_id"} for r in rows]
    assert strip(rebuilt.firewall_rules(False)) == strip(enforcement.firewall_rules(False))
    assert rebuilt.actions() == enforcement.actions()


def test_default_response_agent_still_only_advises(memory):
    for update in memory.read("IncidentUpdate"):
        ResponseAgent().run(update, memory)
    assert memory.read("ContainmentAction") == []


def test_containment_does_not_change_severity_or_recommendations(tmp_path):
    def run(containment):
        mem = SharedMemory(str(tmp_path / f"{containment is not None}.db"))
        for name in ("alerts.json", "incident_updates.json"):
            for message in _load(name):
                mem.write(message)
        engine = ContainmentEngine(SimulatedEnforcement(mem.db_path)) if containment else None
        Orchestrator(mem, None, ResponseAgent(containment=engine), None).run_once()
        return mem, sorted((a["incident_id"], a["incident_version"], a["severity"], a["policy_rule_id"],
                            json.dumps(a["recommendations"], sort_keys=True)) for a in mem.read("Assessment"))
    plain_mem, plain = run(None)
    acting_mem, acting = run(True)
    assert plain == acting
    assert plain_mem.read("ContainmentAction") == []
    assert acting_mem.read("ContainmentAction")
    assert validate_bundle(acting_mem.read()) == []


def test_containment_report_and_reporting_section(memory, enforcement, tmp_path):
    engine = ContainmentEngine(enforcement, DEMO_ASSET_INVENTORY)
    written = engine.act(_assessment(memory, "assess-0001"), memory)
    analyst_decision(memory, enforcement, written[-1]["action_id"], "undo", analyst="Lama")
    text = containment_report(memory, "inc-0001")
    for heading in ("## What was detected", "## Severity and why", "## Actions taken (simulated) and when",
                    "## How to undo"):
        assert heading in text
    assert "SIMULATED" in text and "undone" in text
    # every content line cites its source message
    body = [line for line in text.splitlines() if line.startswith("- ") or line.startswith("  - ")]
    assert body and all("[" in line and "]" in line for line in body)
    assert containment_report(memory, "inc-0003") is None

    for request in _load("report_requests.json"):
        memory.write(request)
    path = ReportingAgent(tmp_path / "reports").run(memory.get("repreq-0001"), memory)
    report = path.read_text(encoding="utf-8")
    assert "## 12. Containment Actions (simulated)" in report and "### How to undo" in report
    path = ReportingAgent(tmp_path / "reports").run(memory.get("repreq-0002"), memory)
    assert "## 12." not in path.read_text(encoding="utf-8")       # inc-0002 has no actions here


def test_action_ids_are_stable():
    assert action_id_for("inc-1", "block_ip", "1.2.3.4") == action_id_for("inc-1", "block_ip", "1.2.3.4")
    assert action_id_for("inc-1", "block_ip", "1.2.3.4") != action_id_for("inc-2", "block_ip", "1.2.3.4")


def test_loopback_and_other_special_addresses_are_never_targets(memory):
    """fox: a host querying its own resolver (127.0.0.1) carried T1048; watching loopback means nothing."""
    import copy
    engine = ContainmentEngine()
    incident = copy.deepcopy(memory.latest_incident("inc-0001"))
    alerts = {a["message_id"]: dict(a) for a in memory.read("Alert")}
    for alert_id in ("alert-0007", "alert-0008"):
        alerts[alert_id]["src_ip"] = "127.0.0.1"
    for alert_id in ("alert-0001", "alert-0002", "alert-0003", "alert-0004"):
        alerts[alert_id]["src_ip"] = "224.0.0.251"
    targets = {p.target for p in engine.plan(memory.get("assess-0001"), incident, alerts)}
    assert not targets & {"127.0.0.1", "224.0.0.251"}
