"""Stage timestamps and latency calculations (detection latency, time to incident /
assessment / containment, end to end, percentiles), and the live CLI end to end."""
import json
from pathlib import Path

import pytest

from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.platform.timing import TimedMemory, TimingStore, latency_report, results_table, summarize

FIX = Path(__file__).resolve().parents[1] / "fixtures"


def _fixture(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


@pytest.fixture
def timed(tmp_path):
    memory = SharedMemory(str(tmp_path / "t.db"))
    timing = TimingStore(memory.db_path)
    return memory, timing


def _write_at(memory, timing, message, wall):
    memory.write(message)
    timing.record_messages([message], wall)


def test_summary_statistics():
    s = summarize([1.0, 2.0, 3.0, 4.0, 100.0])
    assert s["n"] == 5 and s["mean"] == 22.0 and s["p50"] == 3.0 and s["max"] == 100.0
    assert s["p95"] == pytest.approx(80.8)
    assert summarize([]) == {"n": 0, "mean": None, "p50": None, "p95": None, "max": None}
    assert summarize([None, 2.0])["n"] == 1


def test_latencies_from_known_timestamps(timed):
    memory, timing = timed
    alerts = {a["message_id"]: a for a in _fixture("alerts.json")}
    updates = {u["message_id"]: u for u in _fixture("incident_updates.json")}
    assessment = next(a for a in _fixture("assessments.json") if a["message_id"] == "assess-0001")
    contain = next(c for c in _fixture("containment_actions.json") if c["message_id"] == "contain-0003")
    # flows of alert-0001 .. alert-0004 reach the replay clock at 100, 101, 102, 103
    for i, alert_id in enumerate(["alert-0001", "alert-0002", "alert-0003", "alert-0004"]):
        flow = alerts[alert_id]["evidence_refs"][0][5:]
        timing.record_flows([(flow, alert_id, 5000.0 + i, 100.0 + i + 0.01, 100.0 + i + 0.02, 100.0 + i)])
        _write_at(memory, timing, alerts[alert_id], 100.0 + i + 0.05)
    _write_at(memory, timing, updates["incupd-0001"], 103.5)          # v1 holds alerts 1-4
    for i, alert_id in enumerate(["alert-0005", "alert-0006", "alert-0007", "alert-0008"]):
        flow = alerts[alert_id]["evidence_refs"][0][5:]
        timing.record_flows([(flow, alert_id, 6000.0 + i, 110.0 + i, 110.0 + i + 0.01, 110.0 + i)])
        _write_at(memory, timing, alerts[alert_id], 110.0 + i + 0.05)
    _write_at(memory, timing, updates["incupd-0002"], 114.0)          # v2 adds 5-8, newest flow at 113
    _write_at(memory, timing, assessment, 114.2)
    for m in _fixture("containment_actions.json"):
        if m["message_id"] in ("contain-0001", "contain-0002"):
            _write_at(memory, timing, m, 114.4)
    _write_at(memory, timing, contain, 114.5)
    timing.record_report("repreq-x", "inc-0001", 115.0)

    report = latency_report(memory, timing)
    s = report["summary"]
    assert s["detection_latency_s"]["n"] == 8 and s["detection_latency_s"]["max"] == pytest.approx(0.05)
    assert s["ingest_to_alert_s"]["mean"] == pytest.approx(0.045)        # 0.04 for 1-4, 0.05 for 5-8
    assert s["scoring_s"]["mean"] == pytest.approx(0.01)
    assert s["replay_lag_s"]["max"] == pytest.approx(0.01)
    inc = next(r for r in report["incidents"] if r["incident_id"] == "inc-0001")
    # trigger: the alert of version 1 that arrived last (alert-0004, event at 103.0)
    assert inc["trigger_alert"] == "alert-0004"
    assert inc["time_to_incident_s"] == pytest.approx(0.5)
    assert inc["time_to_assessment_s"] == pytest.approx(11.2)
    assert inc["time_to_containment_s"] == pytest.approx(11.4)
    assert inc["end_to_end_s"] == pytest.approx(12.0)
    assert s["incident_update_s"]["n"] == 1 and s["incident_update_s"]["mean"] == pytest.approx(1.0)
    table = results_table(report, "test")
    assert "| Detection latency (event to alert) | 8 |" in table and "50.0 ms" in table


def test_analyst_containment_does_not_count_as_time_to_containment(timed):
    memory, timing = timed
    alert = _fixture("alerts.json")[8]                                  # alert-0009 -> inc-0002
    flow = alert["evidence_refs"][0][5:]
    timing.record_flows([(flow, alert["message_id"], 1.0, 10.0, 10.0, 10.0)])
    _write_at(memory, timing, alert, 10.1)
    _write_at(memory, timing, next(u for u in _fixture("incident_updates.json") if u["incident_id"] == "inc-0002"),
              10.2)
    report = latency_report(memory, timing)
    inc = report["incidents"][0]
    assert inc["time_to_incident_s"] == pytest.approx(0.2)
    assert inc["time_to_assessment_s"] is None and inc["time_to_containment_s"] is None
    assert results_table(report).count("n/a") >= 3


def test_timed_memory_records_every_committed_message(timed):
    memory, timing = timed
    wrapped = TimedMemory(memory, timing)
    alerts = _fixture("alerts.json")
    wrapped.write(alerts[0])
    wrapped.write_many(alerts[1:3])
    rows = {r[1]: r for r in timing.rows()}
    assert set(rows) == {a["message_id"] for a in alerts[:3]}
    assert rows[alerts[0]["message_id"]][5] == alerts[0]["evidence_refs"][0][5:]      # ref = flow id
    assert wrapped.get(alerts[0]["message_id"]) == alerts[0]                            # delegation
    with pytest.raises(ValueError):                         # an invalid message is not timed either
        wrapped.write({"message_id": "alert-bad"})
    assert "alert-bad" not in {r[1] for r in timing.rows()}


def test_live_cli_on_synthetic_flows(tmp_path):
    import run_live
    out = tmp_path / "live"
    code = run_live.main(["--synthetic", "--speed", "max", "--out", str(out), "--report-interval", "0"])
    assert code == 0
    summary = json.loads((out / "live_summary.json").read_text())
    assert summary["contract_and_reference_errors"] == [] and summary["dispatcher_errors"] == []
    assert summary["status"]["flows_processed"] == summary["status"]["flows_total"] > 1000
    assert summary["messages"]["Alert"] > 0 and summary["messages"]["ContainmentAction"] >= 1
    assert summary["latency"]["detection_latency_s"]["n"] == summary["messages"]["Alert"]
    assert summary["audit_chain"]["status"] == "intact"
    assert "SYNTHETIC" in summary["source"] and "not live packet capture" in summary["note"]
    assert (out / "latency_results.md").read_text().startswith("**synth replay")
    assert list((out / "reports").glob("containment-*.md"))
    with pytest.raises(SystemExit):                       # never mixes two runs in one database
        run_live.main(["--synthetic", "--speed", "max", "--out", str(out)])
