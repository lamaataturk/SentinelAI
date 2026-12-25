"""Regression tests for the problems found in the 19 Dec 2026 dashboard audit.

Each test names the audit finding it guards (see SentinelAI_Dashboard_Test_Report.md)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

FIX = Path(__file__).resolve().parents[1] / "fixtures"


# ------------------------------------------------------------------ T-INC-03: evidence per version
def test_incident_alerts_say_whether_an_alert_belongs_to_the_version(api):
    """alert-0008 is in inc-0001 v2 only; the evidence explorer must not show it under v1."""
    v1 = api.get("/api/incidents/inc-0001/alerts", params={"version": 1, "limit": 100,
                                                            "alert_id": "alert-0008"}).json()
    v2 = api.get("/api/incidents/inc-0001/alerts", params={"version": 2, "limit": 100,
                                                            "alert_id": "alert-0008"}).json()
    assert v1["contains_alert"] is False and v2["contains_alert"] is True
    assert "alert-0008" not in {a["message_id"] for a in v1["items"]}
    plain = api.get("/api/incidents/inc-0001/alerts", params={"version": 1}).json()
    assert plain["contains_alert"] is None


def test_evidence_selection_is_keyed_per_incident_version():
    source = (Path(__file__).resolve().parents[1] / "sentinelai/dashboard/views/incidents.py").read_text("utf-8")
    assert 'key = f"ev-alert-{incident_id}-v{version}"' in source
    assert 'key = f"ev-alert-{incident_id}"\n' not in source


# ------------------------------------------------------------------ T-DET-06: live flow file
def test_live_mode_defaults_to_the_replayed_networks_feature_file(tmp_path):
    from sentinelai.platform.config import Settings, default_live_flows

    run = tmp_path / "live"
    run.mkdir()
    processed = tmp_path / "processed"
    processed.mkdir()
    (run / "live_summary.json").write_text(json.dumps({"network": "fox"}), encoding="utf-8")
    assert default_live_flows(run / "sentinelai.db", processed) is None          # file missing: nothing invented
    (processed / "features_fox.csv.gz").write_bytes(b"")
    assert default_live_flows(run / "sentinelai.db", processed) == processed / "features_fox.csv.gz"
    (run / "live_summary.json").write_text(json.dumps({"network": "../etc"}), encoding="utf-8")
    assert default_live_flows(run / "sentinelai.db", processed) is None          # no path tricks
    explicit = Settings.for_mode("live", db_path=run / "sentinelai.db", flows_csv=None)
    assert explicit.flows_csv is None                                            # an override always wins


def test_flow_404_says_when_no_feature_file_is_configured(tmp_path):
    from fastapi.testclient import TestClient
    from init_demo import initialise
    from sentinelai.platform.api import create_app
    from sentinelai.platform.config import Settings

    db, reports = tmp_path / "demo.db", tmp_path / "reports"
    initialise(db, reports, log=lambda *_: None)
    settings = Settings.for_mode("demo", db_path=db, reports_dir=reports, flows_csv=None)
    with TestClient(create_app(settings)) as client:
        r = client.get("/api/flows/f-000021")
    assert r.status_code == 404 and "no feature file is configured" in r.json()["detail"]


# ------------------------------------------------------------------ T-SYS-03: live dispatcher stats
def test_run_info_reports_the_live_dispatcher(demo_settings):
    from sentinelai.platform.service import PlatformService

    summary = {"network": "fox", "wall_s": 48.5, "detection_busy_s": 14.8, "dispatcher_errors": [],
               "status": {"flows_processed": 10, "dispatcher": {"Alert": 7, "Assessment": 2, "given_up": 0}}}
    (Path(demo_settings.db_path).parent / "live_summary.json").write_text(json.dumps(summary), encoding="utf-8")
    run = PlatformService(demo_settings).insights.run_info()
    assert run["orchestrator"] == {"Alert": 7, "Assessment": 2, "given_up": 0}
    assert run["orchestrator_errors"] == 0
    assert run["pipeline_timing_seconds"] == {"wall_s": 48.5, "detection_busy_s": 14.8}


# ------------------------------------------------------------------ T-REP-02/03/05: reports
def _review(api, index, decision, analyst="AUDIT-TEST", comment=""):
    r = api.post("/api/reviews", json={"assessment_id": "assess-0001", "recommendation_index": index,
                                       "incident_version": 2, "decision": decision, "analyst": analyst,
                                       "comment": comment})
    assert r.status_code == 201, r.text


def test_report_includes_review_decisions(api):
    _review(api, 1, "approved", comment="logs preserved")
    _review(api, 0, "rejected")
    report = api.post("/api/reports", json={"assessment_id": "assess-0001"}).json()
    text = report["content"]
    assert "Analyst decision: approved by AUDIT-TEST" in text and "logs preserved" in text
    assert "Analyst decision: rejected by AUDIT-TEST" in text
    assert "Analyst decision: pending" in text                      # the two undecided ones
    assert "partially reviewed (2 of 4 decided, 2 pending)" in text
    assert "Analyst decisions recorded when this report was generated" in text


def test_report_is_flagged_when_an_analyst_acts_after_it(api):
    import time
    report = api.post("/api/reports", json={"assessment_id": "assess-0001"}).json()
    assert report["is_stale"] is False
    time.sleep(1.1)                                     # report times have one-second resolution
    _review(api, 2, "approved")
    again = api.get(f"/api/reports/{report['request_id']}").json()
    assert again["is_stale"] is True
    assert again["newer_analyst_actions"][-1]["what"].startswith("approved assess-0001#rec-2")


def test_small_report_says_it_has_no_evidence_export(api):
    report = api.post("/api/reports", json={"assessment_id": "assess-0001"}).json()
    assert report["has_evidence_export"] is False


def test_containment_report_lists_the_main_hosts_first(tmp_path):
    from sentinelai.platform.shared_memory import SharedMemory
    from sentinelai.response.containment import containment_report

    memory = SharedMemory(str(tmp_path / "m.db"))
    memory.write_many(json.loads((FIX / "alerts.json").read_text()))
    memory.write_many(json.loads((FIX / "incident_updates.json").read_text()))
    memory.write_many(json.loads((FIX / "assessments.json").read_text()))
    memory.write_many(json.loads((FIX / "containment_actions.json").read_text()))
    hosts_line = next(line for line in containment_report(memory, "inc-0001").splitlines()
                      if line.startswith("- Hosts:"))
    # containment targets (10.0.1.20, 203.0.113.66) come before the other IPs
    listed = hosts_line[len("- Hosts: "):]
    assert listed.index("10.0.1.20") < listed.index("10.0.1.25")
    assert "alerts)" in listed


# ------------------------------------------------------------------ T-RAG-04/05/10/13: assistant corpus
@pytest.fixture()
def assistant_run(tmp_path):
    pytest.importorskip("langchain_chroma")
    from sentinelai.platform.orchestrator import Orchestrator
    from sentinelai.platform.shared_memory import SharedMemory
    from sentinelai.response.response_agent import ResponseAgent

    memory = SharedMemory(str(tmp_path / "run.db"))
    memory.write_many(json.loads((FIX / "alerts.json").read_text()))
    memory.write_many(json.loads((FIX / "incident_updates.json").read_text()))
    Orchestrator(memory, None, ResponseAgent(), None).run_once()
    return memory.read()


def test_containment_status_is_in_the_corpus(assistant_run):
    """Guards the user's own containment-retrieval fix (corpus._containment_docs)."""
    from sentinelai.assistant.corpus import build_corpus

    messages = assistant_run + json.loads((FIX / "containment_actions.json").read_text())
    docs = {d.doc_id: d for d in build_corpus(messages, with_workflow=False) if d.kind == "containment"}
    assert docs and all(d.startswith("containment:act-") for d in docs)
    undone = docs["containment:act-94b93a8965f2c37d"]       # isolate_host, applied then reverted
    assert "Current status: undone" in undone.text
    assert "Current status: active" in docs["containment:act-39bd4cfc84bd8cda"].text


def test_reviews_reports_signals_and_the_run_overview_are_in_the_corpus(assistant_run):
    from sentinelai.assistant.corpus import build_corpus

    assessment = next(m for m in assistant_run if m["message_type"] == "Assessment" and m["recommendations"])
    reviews = [{"review_id": "review-1", "assessment_id": assessment["message_id"],
                "incident_id": assessment["incident_id"], "recommendation_index": 0,
                "recommendation_ref": f"{assessment['message_id']}#rec-0", "decision": "approved",
                "analyst": "AUDIT-TEST", "comment": "checked", "reviewed_at": "2026-12-19T20:02:25Z"}]
    reports = [{"request_id": "repreq-1", "incident_id": assessment["incident_id"],
                "assessment_id": assessment["message_id"], "generated_at": "2026-12-19T17:32:43Z",
                "newer_analyst_actions": [{"what": "revert act-x", "at": "2026-12-19T17:55:08Z"}]}]
    incident = next(m for m in assistant_run if m["message_type"] == "IncidentUpdate"
                    and m["incident_id"] == assessment["incident_id"])
    signals = {(assessment["incident_id"], assessment["incident_version"]): {
        "signals": 38439, "min_score": 0.614, "max_score": 0.8, "threshold": 0.6141, "max_threshold": 0.6141,
        "model_id": "iforest-v1", "matched_alerts": 12, "first": "a", "last": "b"}}
    docs = {d.doc_id: d for d in build_corpus(assistant_run, with_workflow=False, reviews=reviews,
                                              reports=reports, signal_summary=signals)}
    review = docs[f"review:{assessment['message_id']}"]
    assert "approved by analyst AUDIT-TEST" in review.text and "pending" in review.text
    report = docs["report:repreq-1"]
    assert "OLDER than 1 analyst action" in report.text
    assert "38,439" in docs[f"signals:{assessment['incident_id']}"].text
    overview = docs["run:overview"]
    open_incidents = {m["incident_id"] for m in assistant_run if m["message_type"] == "IncidentUpdate"}
    assert f"{len(open_incidents)} open incident(s)" in overview.text
    assert all(i in overview.text for i in open_incidents)
    assert incident["incident_id"] in overview.text


def test_general_incident_questions_always_retrieve_the_run_overview(assistant_run):
    from sentinelai.assistant import build_assistant

    a = build_assistant(assistant_run, embeddings="tfidf", llm=None, with_workflow=False)
    hits = a.retriever.retrieve("List all incidents with their severity", None, k=4)
    assert any(h.doc.doc_id == "run:overview" for h in hits)


def test_verifier_rejects_unsupported_complete_lists_and_allows_negated_confirmation(assistant_run):
    from langchain_core.language_models.fake_chat_models import FakeListChatModel
    from sentinelai.assistant import build_assistant
    from sentinelai.assistant.assistant import _claims_complete_incident_list, _claims_confirmation

    assert _claims_complete_incident_list("The run contains a single incident, inc-0001.")
    assert _claims_complete_incident_list("All incidents are Low.")
    assert not _claims_complete_incident_list("Incident inc-0001 has 8 alerts.")
    assert _claims_confirmation("The compromise was confirmed.")
    assert not _claims_confirmation("The evidence does not confirm an attack.")

    a = build_assistant(assistant_run, embeddings="tfidf", llm=None, with_workflow=False)
    sources = [{"label": "P1", "doc_id": "incident:inc-0001", "text": "Incident inc-0001 groups 8 alerts.",
                "refs": ["incident:inc-0001"]}]
    from sentinelai.assistant.assistant import AssistantAnswer
    parsed = AssistantAnswer.model_validate({"answer": "x", "claims": [
        {"text": "The run contains a single incident, inc-0001.", "kind": "observed_fact", "citations": ["P1"]}]})
    result = a.verify(parsed, sources)
    assert not result["claims"] and "run overview" in result["rejected_claims"][0]["reason"]
    assert FakeListChatModel  # imported only to make sure the optional dependency is present


def test_assistant_index_is_rebuilt_after_a_review(api, demo_settings, monkeypatch):
    pytest.importorskip("langchain_chroma")
    from sentinelai.platform.service import PlatformService

    service = PlatformService(demo_settings)
    keys = []
    monkeypatch.setattr(PlatformService, "_build_assistant",
                        lambda self, key: keys.append(key) or setattr(self, "_assistant_cache", (key, object()))
                        or self._assistant_cache[1])
    service._assistant()
    _review(api, 3, "approved")
    service._assistant()
    assert len(keys) == 2 and keys[0] != keys[1]


# ------------------------------------------------------------------ alert details: rule evidence
def test_rule_evidence_uses_the_values_stored_in_the_alert():
    from sentinelai.dashboard.views.alerts import _rule_evidence

    alert = {"rule_hits": ["R-DNS-LARGE-QUERY"],
             "rules": {"set_id": "fox/v1", "thresholds": {"R-DNS-LARGE-QUERY": 450.0},
                       "values": {"win5_dns_avg_bytes": 1264.0}}}
    assert _rule_evidence(alert) == ["R-DNS-LARGE-QUERY: win5_dns_avg_bytes = 1,264 ≥ 450 (rule set fox/v1)"]
    assert _rule_evidence({"rule_hits": ["R-DNS-LARGE-QUERY"]}) == []


def test_version_changes_describe_what_changed():
    from sentinelai.dashboard.views.incidents import _version_changes

    v1 = {"alert_count": 59, "ip_count": 3, "techniques": {"T1048": "weak"}, "stages": {}, "end_time": "a",
          "confidence": "low", "severity": "Low", "new_observations": []}
    v3 = {"alert_count": 2657, "ip_count": 9, "techniques": {"T1048": "weak", "T1595": "weak"}, "stages": {},
          "end_time": "b", "confidence": "medium", "severity": "Low", "new_observations": []}
    lines = _version_changes(v1, v3)
    assert lines[0] == "alerts 59 → 2,657 (+2,598)"
    assert "technique T1595 added (weak support)" in lines
    assert "link confidence low → medium" in lines
