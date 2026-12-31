"""Regression tests for the bugs fixed in the audit of 31 December 2026 (docs/evaluation/audit_2026-12-31.md)."""
import hashlib
import json
import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]

from sentinelai.detection.rules import DNS_RULES, apply_rules, detect_rule_hits  # noqa: E402
from sentinelai.platform import insights, monitor  # noqa: E402
from sentinelai.platform.service import PlatformService  # noqa: E402

HEAVY_DNS = {"win5_distinct_dst_ports": 1, "win5_dns_count": 5000, "win5_dns_avg_bytes": 900}


# ---------------------------------------------------------------- detection rules
def test_dns_rules_fire_on_dns_flows_only():
    """The five-minute DNS counters belong to the device, so its web traffic was flagged as "large DNS" as well."""
    assert set(detect_rule_hits({**HEAVY_DNS, "dst_port": 53, "src_port": 40000})) == set(DNS_RULES)
    assert set(detect_rule_hits({**HEAVY_DNS, "dst_port": 40000, "src_port": 53})) == set(DNS_RULES)       # the answer
    assert detect_rule_hits({**HEAVY_DNS, "dst_port": 443, "src_port": 40000}) == []
    assert detect_rule_hits({**HEAVY_DNS, "win5_distinct_dst_ports": 50, "dst_port": 443}) == ["R-MANY-PORTS-5MIN"]
    assert set(detect_rule_hits(HEAVY_DNS)) == set(DNS_RULES)                              # no ports recorded: unchanged


def test_the_table_and_the_live_stream_apply_the_same_rules():
    rows = [{**HEAVY_DNS, "dst_port": p, "src_port": s} for p, s in ((53, 1), (443, 2), (5353, 53), (80, None))]
    assert apply_rules(pd.DataFrame(rows)) == [detect_rule_hits(r) for r in rows]


# ---------------------------------------------------------------- demo replay
@pytest.mark.parametrize("extras", [False, True])                   # True: the demo exactly as the launcher loads it
def test_the_demo_replay_ends_with_the_numbers_on_the_screen(tmp_path, extras):
    from init_demo import initialise
    from sentinelai.platform.config import Settings
    initialise(tmp_path / "demo.db", tmp_path / "reports", log=lambda *_: None, extras=extras)
    service = PlatformService(Settings.for_mode("demo", db_path=tmp_path / "demo.db", reports_dir=tmp_path / "reports"))
    stats, first, second = monitor.snapshot(service)["stats"], monitor.recording(service), monitor.recording(service)
    kinds = [e["kind"] for e in first["events"]]
    assert (kinds.count("flow"), kinds.count("Alert"), kinds.count("report")) == (
        stats["flows"], stats["alerts"], stats["reports"])
    assert [e["at"] for e in first["events"]] == sorted(e["at"] for e in first["events"])
    assert first == second and first["total"] == len(first["events"])                      # the same every time
    for request in (e for e in first["events"] if e["kind"] == "ReportRequest"):
        report = next(e for e in first["events"] if e["kind"] == "report" and e["report_id"] == request["message_id"])
        assert first["events"].index(report) > first["events"].index(request)              # asked for, then written


def test_demo_mode_has_no_way_to_a_real_firewall(api):
    for path in ("/api/capture/start", "/api/capture/stop"):
        assert api.post(path, json={"interface": "Wi-Fi", "respond": "firewall"}).status_code in (400, 401, 403, 404, 409)
    actions = api.get("/api/containment").json()
    assert not actions.get("lab", {}).get("rules") and all("real" not in a["enforcement"] for a in actions["items"]
                                                           if "enforcement" in a)


# ---------------------------------------------------------------- reports
def test_a_report_can_be_downloaded_as_a_pdf(api):
    pypdf = pytest.importorskip("pypdf")
    pytest.importorskip("reportlab")
    import io
    answer = api.get("/api/reports/repreq-0001/pdf")
    assert answer.status_code == 200 and answer.headers["content-type"] == "application/pdf"
    text = "".join(p.extract_text() for p in pypdf.PdfReader(io.BytesIO(answer.content)).pages)
    assert "inc-0001" in text and "ynthetic" in text                                       # says that it is demo data
    assert api.get("/api/reports/repreq-9999/pdf").status_code == 404
    assert api.get("/api/reports/..%2F..%2Fsecret/pdf").status_code in (400, 404, 422)


# ---------------------------------------------------------------- model evaluation
def test_the_shown_evaluation_belongs_to_the_installed_model_and_adds_up(monkeypatch):
    folder = ROOT / "docs" / "evaluation" / "held_out" / "evaluation"
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    split = manifest["split"]
    assert not set(split["test"]) & set(split["train"] + split["validation"]) and "fox" in split["test"]
    model = ROOT / "outputs" / "malak_random_forest.joblib"
    if model.is_file():
        assert hashlib.sha256(model.read_bytes()).hexdigest() == manifest["model_sha256"]
    table = pd.read_csv(folder / "confusion_per_network.csv")
    counted = table[["tp", "fp", "fn", "tn"]].sum(axis=1)
    assert (table.loc[table["network"].isin(split["test"]), "precision"] <= 1).all() and (counted > 0).all()
    shown = table["tp"] / (table["tp"] + table["fp"])
    assert (shown - table["precision"]).abs().max() < 6e-4                                 # derived, never typed in


def test_without_an_evaluation_nothing_is_invented(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELAI_EVALUATION_DIR", str(tmp_path))
    monkeypatch.setattr(insights, "EVALUATION_DIR", tmp_path)
    assert insights.held_out_dir() == tmp_path and insights._evaluation_files(tmp_path)["per_network"] in (None, [])


# ---------------------------------------------------------------- wording
@pytest.mark.parametrize("rule, support, level", [
    ("SEV-LOW-DEFAULT", "weak", "suspicious"), ("SEV-CORROBORATED-SCAN", "weak", "corroborated"),
    ("SEV-MULTISTAGE", "strong", "supported"), ("SEV-CRITICAL-ASSET-EXPLOIT", "strong", "confirmed")])
def test_only_reviewed_evidence_is_called_a_confirmed_attack(rule, support, level):
    incident = {"candidate_techniques": [{"support": support}], "stage_hypotheses": []}
    said = monitor.evidence_level(incident, {"policy_rule_id": rule})
    assert said["level"] == level and ("onfirmed" not in said["text"] or level == "confirmed" or "Not a confirmed" in said["text"])


# ---------------------------------------------------------------- the three environments
def test_a_recorded_dataset_is_never_presented_as_live(tmp_path):
    import run_platform
    from test_live_monitor import capture
    assert run_platform.is_dataset(capture(tmp_path, "s1").parent) is False
    assert run_platform.is_dataset(tmp_path / "fox") is True                               # nothing says it was captured
    page = (ROOT / "sentinelai" / "web" / "monitor.js").read_text(encoding="utf-8")
    assert 'dataset() ? "Dataset replay" : "Live Mode"' in page


# ---------------------------------------------------------------- the assistant
def test_what_to_check_next_starts_with_the_most_serious_incident(demo_settings):
    pytest.importorskip("chromadb")
    pytest.importorskip("langchain_chroma")
    from sentinelai.assistant.retriever import intent_kinds
    assert intent_kinds("What should I check next?")[0] == "assessment"
