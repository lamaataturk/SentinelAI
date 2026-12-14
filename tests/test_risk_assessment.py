from sentinelai.response.risk import CATEGORIES, assess_risk, sensor_family


def _alert(mid, detector="ids", ids_source="wazuh"):
    a = {"message_id": mid, "detector": detector}
    if detector == "ids":
        a["ids_source"] = ids_source
    return a


def _incident(techniques):
    return {"incident_id": "inc-1", "candidate_techniques": [
        {"technique_id": t, "support": s, "evidence_refs": [f"alert:{r}" for r in refs]} for t, s, refs in techniques]}


def test_sensor_families():
    assert sensor_family(_alert("a", "rf")) == "network_flow"
    assert sensor_family(_alert("a", "ids", "suricata")) == "network_ids"
    assert sensor_family(_alert("a", "ids", "aminer")) == "host_ids"


def test_no_technique_is_unclassified_not_low_risk():
    r = assess_risk(_incident([]), [_alert("a", "rf")])
    assert r["category"] == "unclassified" and r["evidence_confidence"] == "none"
    assert r["potential_impact"] == "none"


def test_single_sensor_weak_evidence_is_insufficient_and_lists_missing_telemetry():
    r = assess_risk(_incident([("T1048", "weak", ["a"])]), [_alert("a", "rf")])
    assert r["category"] == "insufficient_evidence"
    assert r["potential_impact"] == "severe"  # what it would mean, not that it happened
    assert any("DNS query names" in m for m in r["missing_telemetry"])
    assert any("not evidence of low risk" in x["text"] for x in r["reasons"])


def test_two_independent_families_two_techniques_is_high_confidence_suspicious():
    alerts = [_alert("a", "rf"), _alert("b", "ids", "suricata"), _alert("c", "ids", "wazuh")]
    r = assess_risk(_incident([("T1595", "weak", ["a", "b"]), ("T1190", "weak", ["c"])]), alerts)
    assert r["category"] == "high_confidence_suspicious" and r["evidence_confidence"] == "high"


def test_confirmed_only_from_reviewed_strong_evidence():
    alerts = [_alert("a", "ids", "wazuh")]
    assert assess_risk(_incident([("T1190", "weak", ["a"])]), alerts)["category"] != "confirmed_malicious"
    assert assess_risk(_incident([("T1190", "strong", ["a"])]), alerts)["category"] == "confirmed_malicious"


def test_refs_to_unknown_alerts_are_ignored_and_reasons_are_typed():
    r = assess_risk(_incident([("T1595", "weak", ["missing"])]), [_alert("a", "rf")])
    assert r["techniques_with_evidence"] == [] and r["category"] in CATEGORIES
    assert {x["kind"] for x in r["reasons"]} <= {"observed_fact", "model_estimate", "hypothesis"}


def test_response_agent_risk_block_is_valid_and_leaves_severity_unchanged(tmp_path):
    import json
    from pathlib import Path

    from sentinelai.contracts.messages import RISK_CATEGORIES, validate_message
    from sentinelai.platform.orchestrator import Orchestrator
    from sentinelai.platform.shared_memory import SharedMemory
    from sentinelai.response.response_agent import ResponseAgent

    assert RISK_CATEGORIES == set(CATEGORIES)
    fixtures = Path(__file__).resolve().parents[1] / "fixtures"

    def run(risk):
        memory = SharedMemory(str(tmp_path / f"{risk}.db"))
        for name in ("alerts.json", "incident_updates.json"):
            memory.write_many(json.loads((fixtures / name).read_text()))
        assert Orchestrator(memory, None, ResponseAgent(risk=risk), None).run_once()["errors"] == []
        return memory.read("Assessment")

    plain, with_risk = run(False), run(True)
    assert all("risk" not in a for a in plain)
    assert with_risk and all(validate_message(a) == [] and a["risk"]["category"] in CATEGORIES for a in with_risk)
    key = lambda rows: {(a["incident_id"], a["incident_version"]): (a["severity"], a["policy_rule_id"]) for a in rows}
    assert key(plain) == key(with_risk)


def test_report_shows_risk_apart_from_severity(tmp_path):
    import json
    from pathlib import Path

    from sentinelai.platform.orchestrator import Orchestrator
    from sentinelai.platform.shared_memory import SharedMemory
    from sentinelai.reporting.reporting_agent import ReportingAgent
    from sentinelai.response.response_agent import ResponseAgent

    fixtures = Path(__file__).resolve().parents[1] / "fixtures"
    memory = SharedMemory(str(tmp_path / "r.db"))
    alerts = json.loads((fixtures / "alerts.json").read_text())
    memory.write_many(alerts)
    memory.write_many(json.loads((fixtures / "incident_updates.json").read_text()))
    flows = {r[5:] for a in alerts for r in a["evidence_refs"] if r.startswith("flow:")}
    result = Orchestrator(memory, None, ResponseAgent(risk=True), ReportingAgent(tmp_path / "rep", flow_ids=flows)).run_once()
    assert result["errors"] == []
    text = "\n".join(p.read_text() for p in (tmp_path / "rep").glob("*.md"))
    assert "### Risk assessment (evidence-based, separate from severity)" in text
    assert "Severity above is unchanged by it." in text
