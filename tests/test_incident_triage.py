"""Incident triage, Response Agent action policy and the report's triage section."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinelai.contracts.messages import validate_message
from sentinelai.investigation.triage import IncidentTriage, IsotonicCurve, load_triage_config
from sentinelai.platform.orchestrator import Orchestrator
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.response.response_agent import ResponseAgent, enforce_action_policy, triage_recommendations

FIX = Path(__file__).resolve().parents[1] / "fixtures"
CONFIG = {"calibrated_on": ["test"], "curves": {"with_rule": {"x": [0, 1], "y": [0.0, 1.0]},
                                                "without_rule": {"x": [0, 1], "y": [0.0, 0.5]}}}


def _load(name):
    return json.loads((FIX / name).read_text())


def _incident(alert_ids):
    inc = dict(_load("incident_updates.json")[-1])
    return dict(inc, alert_ids=list(alert_ids))


def _alert(i, score, rules=("R-MANY-PORTS-5MIN",), detector="hybrid", host="10.0.0.5", minute=0, **extra):
    base = dict(_load("alerts.json")[0])
    return dict(base, message_id=f"alert-t{i:04d}", rf_score=score, rule_hits=list(rules), detector=detector,
                src_ip=host, first_seen=f"2026-01-10T08:{minute:02d}:00.000Z", **extra)


def test_shipped_calibration_is_valid_and_monotone():
    cfg = load_triage_config()
    for curve in cfg["curves"].values():
        c = IsotonicCurve(curve["x"], curve["y"])
        values = c([0.0, 0.2, 0.4, 0.6, 0.8, 1.0])
        assert all(b >= a for a, b in zip(values, values[1:]))
    assert "santos" in cfg["calibrated_on"] and not {"fox", "harrison", "wardbeck", "wheeler", "wilson"} & set(
        cfg["calibrated_on"])


def test_probability_sources_in_order():
    t = IncidentTriage(CONFIG)
    assert t.alert_probability(_alert(1, 0.8, context={"score": 0.33}))== (0.33, "context_model")
    assert t.alert_probability(_alert(2, 0.8)) == (0.8, "stage_one_calibration")
    assert t.alert_probability(_alert(3, 0.8, rules=(), detector="rf"))[0] == pytest.approx(0.4)
    assert t.alert_probability(_alert(4, None, rules=(), detector="ids")) == (None, "not_estimated")


def test_assessment_classes_and_deterministic_interval():
    t = IncidentTriage(CONFIG)
    hot = [_alert(i, 0.95, host=f"10.0.0.{i % 3}", minute=i) for i in range(12)]
    cold = [_alert(i, 0.01, host=f"10.0.0.{i % 3}", minute=i) for i in range(12)]
    a = t.assess(_incident(x["message_id"] for x in hot), hot)
    assert a["assessment"] == "likely_attack" and a["priority"] == 1
    assert a == t.assess(_incident(x["message_id"] for x in hot), hot)              # same input, same output
    b = t.assess(_incident(x["message_id"] for x in cold), cold)
    assert b["assessment"] == "likely_benign_noise" and b["priority"] == 3
    assert b["expected_attack_share"]["high"] < 0.10
    for r in a["reasons"] + b["reasons"]:
        assert r["kind"] in {"observed_fact", "model_estimate", "hypothesis"} and r["evidence_refs"]


def test_ids_only_incident_is_not_guessed():
    t = IncidentTriage(CONFIG)
    ids = [_alert(1, None, rules=(), detector="ids")]
    a = t.assess(_incident(["alert-t0001"]), ids)
    assert a["assessment"] == "not_estimated" and a["expected_attack_share"] is None


def test_triage_only_counts_the_incident_alerts():
    t = IncidentTriage(CONFIG)
    alerts = [_alert(1, 0.9), _alert(2, 0.0)]
    a = t.assess(_incident(["alert-t0001"]), alerts)
    assert a["alerts"] == 1 and a["expected_attack_share"]["estimate"] == pytest.approx(0.9)


def test_action_policy_refuses_non_advisory_actions():
    recs = [{"action": "Isolate host 10.0.0.5 from the network", "reason": "x", "requires_human_approval": True},
            {"action": "Block the source at the firewall", "reason": "x", "requires_human_approval": True},
            {"action": "Preserve the logs", "reason": "x", "requires_human_approval": False},
            {"action": "Preserve the relevant network logs", "reason": "x", "requires_human_approval": True}]
    assert [r["action"] for r in enforce_action_policy(recs)] == ["Preserve the relevant network logs"]


def test_triage_advice_is_advisory():
    assert triage_recommendations(None) == []
    assert triage_recommendations({"assessment": "uncertain"}) == []
    for kind in ("likely_attack", "likely_benign_noise"):
        recs = triage_recommendations({"assessment": kind, "strongest_alerts": [{"alert_id": "alert-0001"}],
                                       "expected_attack_share": {"estimate": 0.5, "low": 0.4, "high": 0.6}})
        assert recs and all(r["requires_human_approval"] is True for r in recs)
        assert enforce_action_policy(recs) == recs


def test_assessment_contract_accepts_triage_and_rejects_bad_values():
    s = dict(_load("assessments.json")[0])
    good = {"kind": "model_estimate", "priority": 1, "assessment": "likely_attack",
            "reasons": [{"kind": "model_estimate", "text": "x", "evidence_refs": ["alert:alert-0001"]}]}
    assert validate_message(dict(s, triage=good)) == []
    assert validate_message(dict(s, triage=dict(good, priority=0)))
    assert validate_message(dict(s, triage=dict(good, kind="verdict")))
    assert validate_message(dict(s, triage=dict(good, reasons=[{"evidence_refs": ["bogus"]}])))


def test_pipeline_with_triage_writes_valid_assessments_and_report(tmp_path):
    memory = SharedMemory(str(tmp_path / "run.db"))
    memory.write_many(_load("alerts.json"))
    memory.write_many(_load("incident_updates.json"))
    reports = tmp_path / "reports"
    flows = {r[5:] for a in _load("alerts.json") for r in a["evidence_refs"] if r.startswith("flow:")}
    result = Orchestrator(memory, None, ResponseAgent(triage=IncidentTriage(CONFIG)),
                          ReportingAgent(reports, flow_ids=flows)).run_once()
    assert result["errors"] == []
    assessments = memory.read("Assessment")
    assert assessments and all("triage" in a and validate_message(a) == [] for a in assessments)
    assert all(a["severity"] in {"Low", "Medium", "High", "Critical"} for a in assessments)
    text = "\n".join(p.read_text() for p in reports.glob("*.md"))
    assert "### Triage priority (model estimate, not a verdict)" in text
    assert "severity above is unchanged by it" in text
    assert memory.verify_chain()["status"] == "intact"


def test_severity_is_identical_with_and_without_triage(tmp_path):
    def run(triage):
        memory = SharedMemory(str(tmp_path / f"{bool(triage)}.db"))
        memory.write_many(_load("alerts.json"))
        memory.write_many(_load("incident_updates.json"))
        Orchestrator(memory, None, ResponseAgent(triage=triage), None).run_once()
        return {(a["incident_id"], a["incident_version"]): (a["severity"], a["policy_rule_id"])
                for a in memory.read("Assessment")}
    assert run(None) == run(IncidentTriage(CONFIG))
