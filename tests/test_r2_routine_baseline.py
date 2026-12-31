"""Rule 2 (routine filter) regression tests: attacks that are already running when the
capture starts.

On all 8 AIT networks the DNS exfiltration starts inside the first 24 h (on six of them
within the first 8 seconds), i.e. inside the routine baseline window. Version 2 of
Rule 2 therefore filtered it as "normal" (14,663 attack alerts on fox). The exception
(correlation.py, Rule 2) keeps Detection Agent alert types whose rule hits are O-1
technique evidence; RF-only detector alerts and IDS alerts are filtered as before.
"""
from __future__ import annotations

from dataclasses import replace

import pandas as pd
import pytest

from sentinelai.contracts.messages import validate_message
from sentinelai.investigation import InvestigationAgent, alerts_frame, investigate
from sentinelai.investigation.correlation import CorrelationConfig, technique_evidence_detector_type
from sentinelai.investigation.incident_updates import alert_message
from sentinelai.platform.orchestrator import Orchestrator
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.response.response_agent import ResponseAgent

T0 = pd.Timestamp("2022-01-15T00:00:00Z")
NET = "rt"


def iso(seconds: float) -> str:
    return (T0 + pd.Timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def detector_alert(i: int, seconds: float, src: str, dst: str, rules=(), score=None, dst_port=53, net=NET):
    rules = list(rules)
    detector = "hybrid" if rules and score is not None else "rules" if rules else "rf"
    return {
        "message_id": f"alert-{net}{i:011d}", "message_type": "Alert", "schema_version": "1.0",
        "created_at": iso(seconds), "producer": "detection_agent",
        "evidence_refs": [f"flow:f-{net}-udp_complete-{i:07d}"] + [f"rule:{r}" for r in rules],
        "network": net, "detector": detector, "first_seen": iso(seconds), "last_seen": iso(seconds),
        "src_ip": src, "dst_ip": dst, "host_ip": None, "src_port": 40000 + i % 1000, "dst_port": dst_port,
        "protocol": 17, "rf_score": score, "rule_hits": rules, "ids_source": None, "signature": None,
        "user": None, "hostname": None, "summary": f"{detector} detection",
    }


def exfil(start_s=0, hours=48, every_s=120, first_id=0, src="192.168.255.254"):
    """Low-and-slow DNS exfiltration: one large DNS flow every 2 minutes from the first second."""
    return [detector_alert(first_id + k, start_s + k * every_s, src, "192.168.255.1", ["R-DNS-LARGE-QUERY"])
            for k in range(int(hours * 3600 / every_s))]


def rf_noise(start_s=0, hours=48, every_s=300, first_id=500_000, src="10.0.0.9"):
    """Benign host the RF flags all the time (no rule hit, no technique meaning)."""
    return [detector_alert(first_id + k, start_s + k * every_s, src, "10.0.0.53", score=0.55, dst_port=443)
            for k in range(int(hours * 3600 / every_s))]


def scan(start_s, first_id=900_000, src="172.17.130.196", n=40):
    return [detector_alert(first_id + k, start_s + k, src, f"10.0.1.{k % 20 + 1}", ["R-MANY-PORTS-5MIN"],
                           score=0.9, dst_port=22 + k) for k in range(n)]


def run(messages, cfg=CorrelationConfig()):
    a, g, links, inc = investigate(alerts_frame(messages), cfg)
    routine = set(inc.loc[inc["routine"], "incident_id"]) if len(inc) else set()
    a = a.assign(routine=a["incident_id"].isin(routine))
    return a, g, inc


def accounted(memory, messages):
    """Every alert is in exactly one open incident or in a routine group; none twice."""
    latest = {}
    for u in memory.read("IncidentUpdate"):
        if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
            latest[u["incident_id"]] = u
    seen = [x for u in latest.values() if u["status"] == "open" for x in u["alert_ids"]]
    assert len(seen) == len(set(seen)), "an alert is in two incidents"
    a, _, _ = run(messages)
    routine = set(a.loc[a["routine"], "alert_id"])
    assert set(seen).isdisjoint(routine)
    assert set(seen) | routine == {m["message_id"] for m in messages}, "an alert was lost"
    return latest, routine


# ---------------------------------------------------------------- the alert-type test
def test_only_detector_types_with_technique_evidence_are_exempt():
    assert technique_evidence_detector_type("Detection Agent: R-DNS-LARGE-QUERY")
    assert technique_evidence_detector_type("Detection Agent: R-MANY-PORTS-5MIN + R-DNS-VOLUME-HIGH")
    assert not technique_evidence_detector_type("Detection Agent: Random Forest")
    assert not technique_evidence_detector_type("Suricata: Alert - ET SCAN Possible Nmap User-Agent Observed")
    assert not technique_evidence_detector_type(None)


# ---------------------------------------------------------------- attacks from the first second
def test_attack_starting_at_the_first_second_is_not_routine():
    messages = exfil(start_s=0)
    a, g, inc = run(messages)
    assert not a["routine"].any()
    assert g["baseline_persistent"].all() and (inc["baseline_persistent"] > 0).all()
    # The version-2 behaviour (no exception) filtered all of it: this is the fox defect.
    old, _, _ = run(messages, replace(CorrelationConfig(), keep_detector_technique_evidence=False))
    assert old["routine"].all()


def test_low_and_slow_exfiltration_reaches_one_low_incident_with_an_explanation(tmp_path):
    messages = exfil(start_s=2, hours=24 * 2.4, every_s=150)
    memory = SharedMemory(str(tmp_path / "m.db"))
    memory.write_many(messages)
    result = Orchestrator(memory, InvestigationAgent(), ResponseAgent(), None).run_once()
    assert result["errors"] == []
    latest, routine = accounted(memory, messages)
    assert not routine and len(latest) == 1
    incident = next(iter(latest.values()))
    assert validate_message(incident) == []
    assert "already present during the routine-baseline window" in incident["uncertainty_notes"]
    # Keeping evidence must not inflate severity: detector size evidence alone stays Low.
    assessment = memory.read("Assessment")[0]
    assert assessment["severity"] == "Low"


def test_normal_recurring_rf_noise_is_still_routine():
    a, _, inc = run(rf_noise())
    assert a["routine"].all() and len(inc[~inc["routine"]]) == 0


def test_normal_recurring_ids_traffic_is_still_routine():
    rows = [{"alert_id": f"alert-rt-ids-{k:05d}", "network": NET, "ts": T0.timestamp() + k * 600, "time": iso(k * 600),
             "ids_source": "wazuh", "signature": "Wazuh: ClamAV database update", "short": "W-Sys-Cav",
             "host": "mail", "host_ip": "10.0.0.25", "src_ip": None, "dst_ip": None} for k in range(288)]
    ids = [alert_message(r) for r in rows]
    a, _, _ = run(ids)
    assert a["routine"].all()


def test_ids_monitoring_scan_from_the_start_stays_routine():
    # Scenario 2 behaviour: an hourly Nmap monitoring scan (T1595-bearing IDS signature)
    # is routine; the exception is for detector evidence only.
    rows = [{"alert_id": f"alert-rt-nmap-{h:03d}-{i}", "network": NET, "ts": T0.timestamp() + h * 3600 + 900 + 2 * i,
             "time": iso(h * 3600 + 900 + 2 * i), "ids_source": "suricata",
             "signature": "Suricata: Alert - ET SCAN Possible Nmap User-Agent Observed", "short": "S-Flw-Nmp",
             "host": "inet-firewall", "host_ip": "10.0.1.1", "src_ip": "10.0.1.5", "dst_ip": f"10.0.1.{20 + i}"}
            for h in range(48) for i in range(10)]
    a, _, _ = run([alert_message(r) for r in rows])
    assert a["routine"].all()


# ---------------------------------------------------------------- warm-up, empty and incomplete captures
def test_type_first_seen_after_the_warm_up_is_kept():
    warm_up = rf_noise(hours=26)                                        # host 10.0.0.9 from t = 0
    late = rf_noise(start_s=30 * 3600, hours=6, first_id=700_000, src="10.0.0.77")
    a, _, _ = run(warm_up + late)
    late_ids = {m["message_id"] for m in late}
    assert a.loc[a["alert_id"].isin(late_ids), "routine"].eq(False).all()   # never seen in the baseline
    assert a.loc[~a["alert_id"].isin(late_ids), "routine"].all()


def test_rf_type_seen_in_too_few_baseline_slots_is_kept():
    few = rf_noise(hours=0.5, every_s=600)            # 3 slots < routine_min_bins (6)
    a, _, _ = run(few)
    assert not a["routine"].any()


def test_empty_capture(tmp_path):
    a, g, inc = run([])
    assert a.empty and g.empty and inc.empty
    memory = SharedMemory(str(tmp_path / "empty.db"))
    assert InvestigationAgent().investigate_network(NET, memory) == []


def test_incomplete_capture_shorter_than_the_baseline():
    # Two hours of capture: recurring RF noise is routine, technique evidence is kept,
    # and nothing is lost.
    messages = rf_noise(hours=2, every_s=300) + exfil(hours=2)
    a, _, _ = run(messages)
    rf = a["short"] == "DET-RF"
    assert a.loc[rf, "routine"].all() and not a.loc[~rf, "routine"].any()
    assert len(a) == len(messages)


# ---------------------------------------------------------------- mixed benign and malicious traffic
def test_mixed_capture_accounts_for_every_alert(tmp_path):
    messages = rf_noise() + exfil() + scan(start_s=40 * 3600)
    memory = SharedMemory(str(tmp_path / "mixed.db"))
    memory.write_many(messages)
    assert Orchestrator(memory, InvestigationAgent(), ResponseAgent(), None).run_once()["errors"] == []
    latest, routine = accounted(memory, messages)
    noise_ids = {m["message_id"] for m in rf_noise()}
    assert routine == noise_ids                                   # only the RF noise is filtered
    attack_ids = {m["message_id"] for m in exfil() + scan(start_s=40 * 3600)}
    assert attack_ids <= {x for u in latest.values() for x in u["alert_ids"]}
    rated = {(a["severity"], a["policy_rule_id"]) for a in memory.read("Assessment")}
    assert ("Medium", "SEV-CORROBORATED-SCAN") in rated                         # the scan
    assert all(s == "Low" for s, rule in rated if rule != "SEV-CORROBORATED-SCAN")   # not the DNS transfer


def test_switching_the_exception_off_reproduces_version_2(tmp_path):
    messages = rf_noise() + exfil()
    cfg = replace(CorrelationConfig(), keep_detector_technique_evidence=False)
    a, _, _ = run(messages, cfg)
    assert a["routine"].all()
    memory = SharedMemory(str(tmp_path / "v2.db"))
    memory.write_many(messages)
    assert InvestigationAgent(cfg).investigate_network(NET, memory) == []


@pytest.mark.parametrize("start_s", [0, 3600, 23 * 3600])
def test_exfiltration_starting_anywhere_in_the_baseline_is_kept(start_s):
    a, _, _ = run(exfil(start_s=start_s, hours=30))
    assert not a["routine"].any()
