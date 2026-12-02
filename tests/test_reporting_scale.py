"""Reporting at real-incident scale (fox: 52,214 alerts in one incident).

Small incidents keep the original one-entry-per-alert report. Above detail_limit the
report is a grouped summary and every alert with its evidence references is written to
<request_id>.evidence.csv, so nothing is dropped. These tests use contract-valid
Detection Agent alerts run through the real Investigation, Response and Reporting agents.
"""
from __future__ import annotations

import copy
import csv
import time
import tracemalloc

import pandas as pd

from sentinelai.investigation import InvestigationAgent
from sentinelai.platform.orchestrator import Orchestrator
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.reporting.traceability import EvidenceValidator
from sentinelai.response.response_agent import ResponseAgent

T0 = pd.Timestamp("2022-01-18T12:00:00Z")


def alert(i, seconds, src, dst, rules, score, dst_port, net="big"):
    t = (T0 + pd.Timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    detector = "hybrid" if rules and score is not None else "rules" if rules else "rf"
    return {"message_id": f"alert-{net}{i:012d}", "message_type": "Alert", "schema_version": "1.0",
            "created_at": t, "producer": "detection_agent",
            "evidence_refs": [f"flow:f-{net}-tcp_nocomplete-{i:07d}"] + [f"rule:{r}" for r in rules],
            "network": net, "detector": detector, "first_seen": t, "last_seen": t, "src_ip": src, "dst_ip": dst,
            "host_ip": None, "src_port": 40000 + i % 20000, "dst_port": dst_port, "protocol": 6,
            "rf_score": score, "rule_hits": list(rules), "ids_source": None, "signature": None, "user": None,
            "hostname": None, "summary": f"{detector} detection for flow f-{net}-tcp_nocomplete-{i:07d}"}


def big_attack(n):
    """One attacker scanning and probing a few servers for about an hour: one incident."""
    out = []
    for i in range(n):
        rules = ["R-MANY-PORTS-5MIN"] if i % 3 else []
        score = None if i % 5 == 0 and rules else round(0.4 + (i % 60) / 100, 4)
        out.append(alert(i, i * 3600 / n, "172.17.130.196", f"192.168.130.{i % 8 + 1}", rules, score, 22 + i % 900))
    return out


def run(tmp_path, messages, **reporting):
    memory = SharedMemory(str(tmp_path / "m.db"))
    memory.write_many(messages)
    reports = tmp_path / "reports"
    result = Orchestrator(memory, InvestigationAgent(), ResponseAgent(), ReportingAgent(reports, **reporting)).run_once()
    assert result["errors"] == []
    return memory, reports


def test_large_incident_report_is_a_summary_with_a_complete_evidence_export(tmp_path):
    messages = big_attack(20_000)
    original = copy.deepcopy(messages)
    tracemalloc.start()
    started = time.perf_counter()
    memory, reports = run(tmp_path, messages)
    seconds = time.perf_counter() - started
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    [incident] = memory.read("IncidentUpdate")
    rule_alerts = {m["message_id"] for m in original if m["rule_hits"]}
    # Every rule (technique evidence) alert is in the incident; the recurring RF-only
    # alerts of this synthetic hour are routine (Rule 2), so the incident holds the rest.
    assert rule_alerts <= set(incident["alert_ids"]) and len(incident["alert_ids"]) >= len(rule_alerts) > 13_000
    [report] = list(reports.glob("*.md"))
    [export] = list(reports.glob("*.evidence.csv"))
    text = report.read_text(encoding="utf-8")
    assert report.stat().st_size < 150_000, report.stat().st_size        # was about 700 bytes per alert
    for section in ("## 2. Event Timeline (summary)", "### Detection statistics", "### Detection rule contributions",
                    "### Random Forest scores", "### Source and destination context",
                    "### Evidence grouped by alert type", "### Representative alerts",
                    "### Investigation conclusions", "## 4. Possible MITRE ATT&CK Techniques",
                    "## 6. Severity Assessment", "## 10. Human Review", "## 11. Evidence Validation"):
        assert section in text, section
    assert export.name in text

    # Nothing is dropped: every alert of the incident, with all its references.
    with open(export, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(incident["alert_ids"])
    assert {r["alert_id"] for r in rows} == set(incident["alert_ids"])
    assert [r["first_seen"] for r in rows] == sorted(r["first_seen"] for r in rows)      # time order
    by_alert = {m["message_id"]: m for m in original}
    for r in rows[:: 997]:
        m = by_alert[r["alert_id"]]
        assert r["evidence_refs"] == ";".join(m["evidence_refs"])
        assert r["rule_hits"] == ";".join(m["rule_hits"])
        assert r["rf_score"] == ("" if m["rf_score"] is None else repr(m["rf_score"]))

    # Provenance: the stored alerts are exactly what the Detection Agent wrote.
    assert memory.read("Alert") == original
    assert seconds < 120 and peak < 1_500_000_000, (seconds, peak)


def test_small_incident_keeps_one_entry_per_alert(tmp_path):
    memory, reports = run(tmp_path, big_attack(30))
    [incident] = memory.read("IncidentUpdate")
    [report] = list(reports.glob("*.md"))
    text = report.read_text(encoding="utf-8")
    assert "## 2. Event Timeline\n" in text and "(summary)" not in text
    assert incident["alert_ids"] and all(f"### {a}" in text for a in incident["alert_ids"])
    assert not list(reports.glob("*.evidence.csv"))


def test_detail_limit_is_configurable(tmp_path):
    memory, reports = run(tmp_path, big_attack(30), detail_limit=10)
    assert len(list(reports.glob("*.evidence.csv"))) == 1


def test_evidence_validation_on_100k_messages_is_linear(tmp_path):
    memory = SharedMemory(str(tmp_path / "v.db"))
    memory.write_many(big_attack(100_000))
    started = time.perf_counter()
    result = EvidenceValidator().validate(memory)
    assert result["valid"] and result["messages_checked"] == 100_000
    assert time.perf_counter() - started < 60          # quadratic duplicate check took minutes
