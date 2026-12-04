"""H-7: end-to-end tests across all four agents.

Every test runs the REAL agents through Lama's orchestrator and shared memory:

    Detection Agent (Malak) or AIT-style IDS alerts
      -> Investigation Agent (Reem, live adapter: sentinelai/investigation/live.py)
      -> Response Agent (Omar)
      -> Reporting Agent (Lama)  -> report files, API

Inputs are the team fixtures (fixtures/features_sample.csv) and Reem's demo
scenarios with their written ground truth (sentinelai/investigation/scenarios.py).
The last test repeats the flow on Habiba's real AIT feature files and is skipped,
with the reason, when data/processed/ has not been built.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import RandomForestClassifier

from sentinelai.contracts.messages import validate_bundle, validate_message
from sentinelai.detection.agent import DetectionAgent, load_model_bundle
from sentinelai.detection.data import FEATURE_COLUMNS, load_feature_tables
from sentinelai.detection.rules import PROVISIONAL_RULE_THRESHOLDS, apply_rules
from sentinelai.detection.training import save_model_bundle
from sentinelai.investigation import InvestigationAgent, alert_message, alerts_frame, investigate
from sentinelai.investigation.scenarios import (EXPECTED, EXTERNAL_SOURCES, build_scenario_1,
                                                build_scenario_2, reviewed_evidence_scenario_1)
from sentinelai.platform.api import create_app
from sentinelai.platform.config import Settings, load_flow_ids
from sentinelai.platform.metadata import set_meta
from sentinelai.platform.orchestrator import Orchestrator
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.reporting.traceability import EvidenceValidator
from sentinelai.response.response_agent import ResponseAgent

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ROOT / "fixtures" / "features_sample.csv"
PROCESSED = ROOT / "data" / "processed"


# ---------------------------------------------------------------- helpers
def pipeline(tmp_path, investigation=None, flow_ids=None, name="e2e"):
    memory = SharedMemory(str(tmp_path / f"{name}.db"))
    investigation = investigation or InvestigationAgent()
    reports = tmp_path / f"{name}_reports"
    orchestrator = Orchestrator(memory, investigation, ResponseAgent(),
                                ReportingAgent(reports, flow_ids=flow_ids))
    return memory, orchestrator, reports


def scenario_alerts(build):
    alerts, truth = build()
    return alerts, truth, [alert_message(r) for r in alerts.to_dict("records")]


def latest_by_incident(memory):
    latest = {}
    for update in memory.read("IncidentUpdate"):
        known = latest.get(update["incident_id"])
        if known is None or update["version"] > known["version"]:
            latest[update["incident_id"]] = update
    return latest


def current_assessment(memory, incident):
    found = [a for a in memory.read("Assessment") if a["incident_id"] == incident["incident_id"]
             and a["incident_version"] == incident["version"]]
    assert len(found) == 1, f"one assessment per incident version, got {len(found)}"
    return found[0]


def check_pipeline_consistency(memory, reports, flow_ids=None):
    """Invariants that must hold after any full run, whatever the input."""
    messages = memory.read()
    assert validate_bundle(messages, flow_ids) == []
    assert EvidenceValidator().validate(memory, flow_ids)["valid"]

    alerts = {m["message_id"]: m for m in memory.read("Alert")}
    open_incidents = [i for i in latest_by_incident(memory).values() if i["status"] == "open"]

    # No alert is in two open incidents (no duplication across incidents).
    seen = {}
    for incident in open_incidents:
        for alert_id in incident["alert_ids"]:
            assert alert_id not in seen, f"{alert_id} is in {seen.get(alert_id)} and {incident['incident_id']}"
            seen[alert_id] = incident["incident_id"]
        assert len(incident["alert_ids"]) == len(set(incident["alert_ids"]))

    for incident in open_incidents:
        members = [alerts[a] for a in incident["alert_ids"]]       # every reference resolves
        # Timestamps: the incident spans exactly its alerts (to the second).
        firsts = sorted(pd.Timestamp(a["first_seen"]).floor("s") for a in members)
        assert pd.Timestamp(incident["start_time"]) == firsts[0]
        assert pd.Timestamp(incident["end_time"]) == firsts[-1]
        # IPs are never dropped: every alert IP appears in the incident entities.
        ips = {a[k] for a in members for k in ("src_ip", "dst_ip", "host_ip") if a[k]}
        assert ips <= set(incident["entities"]["ips"])
        # Network and identifiers propagate.
        assert {a["network"] for a in members} == {incident["network"]}
        assert incident["incident_id"].startswith(f"inc-{incident['network']}-")

        # Response: exactly one assessment of the latest version, advice only.
        assessment = current_assessment(memory, incident)
        assert assessment["producer"] == "response_agent"
        assert all(r["requires_human_approval"] is True for r in assessment["recommendations"])
        assert f"incident:{incident['incident_id']}" in assessment["evidence_refs"]

        # Reporting: a report request and a report that states the same severity.
        requests = [r for r in memory.read("ReportRequest") if r["assessment_id"] == assessment["message_id"]]
        assert len(requests) == 1
        report = (reports / f"{requests[0]['message_id']}.md").read_text(encoding="utf-8")
        assert f"**Assigned severity:** {assessment['severity']}" in report
        assert incident["incident_id"] in report
    return open_incidents


# ---------------------------------------------------------------- scenario 1
def test_scenario_1_full_pipeline_on_ids_evidence(tmp_path):
    alerts, truth, messages = scenario_alerts(build_scenario_1)
    memory, orchestrator, reports = pipeline(tmp_path, InvestigationAgent(external_sources=EXTERNAL_SOURCES))
    for message in messages:
        memory.write(message)

    result = orchestrator.run_once()
    assert result["errors"] == []
    assert result["alerts_processed"] == len(messages)

    incidents = check_pipeline_consistency(memory, reports)
    expect = EXPECTED["scenario1"]
    assert len(incidents) == expect["expected_agent_v2"]["non_routine_incidents"] == 2

    gt = truth.set_index("alert_id")["gt_incident"]
    attack = next(i for i in incidents if "GT-1" in set(gt[i["alert_ids"]]))
    typo = next(i for i in incidents if i is not attack)
    # The whole attack story is one incident; the coincidental typo stays alone.
    assert set(gt[attack["alert_ids"]]) == {"GT-1", "GT-2"}
    assert set(gt[typo["alert_ids"]]) == {"benign-1"}
    # No attack alert outside routine traffic was dropped.
    a, _, _, inc = investigate(alerts_frame(messages))
    routine = set(inc.loc[inc["routine"], "incident_id"])
    attack_alerts = set(a.loc[a["alert_id"].map(gt).isin(["GT-1", "GT-2"]) & ~a["incident_id"].isin(routine), "alert_id"])
    assert attack_alerts <= set(attack["alert_ids"])

    techniques = {t["technique_id"]: t["support"] for t in attack["candidate_techniques"]}
    assert sorted(techniques) == expect["expected_agent_v2"]["techniques_all_weak"]
    assert set(techniques.values()) == {"weak"}
    assert [s["stage"] for s in attack["stage_hypotheses"]] == expect["expected_agent_v2"]["stages"]

    want = expect["expected_assessment"]
    severity = current_assessment(memory, attack)
    assert (severity["severity"], severity["policy_rule_id"]) == (
        want["attack_ids_evidence_only"]["severity"], want["attack_ids_evidence_only"]["policy_rule_id"])
    typo_severity = current_assessment(memory, typo)
    assert (typo_severity["severity"], typo_severity["policy_rule_id"]) == ("Low", "SEV-SINGLE-UNMAPPED")


def test_scenario_1_reviewed_evidence_gives_a_new_version_rated_high(tmp_path):
    alerts, _, messages = scenario_alerts(build_scenario_1)
    agent = InvestigationAgent(external_sources=EXTERNAL_SOURCES)
    memory, orchestrator, reports = pipeline(tmp_path, agent)
    for message in messages:
        memory.write(message)
    assert orchestrator.run_once()["errors"] == []
    before = {i["incident_id"]: i for i in latest_by_incident(memory).values()}
    attack_id = max(before, key=lambda k: len(before[k]["alert_ids"]))

    # The analyst reviews the logs; the agent re-investigates with the reviewed findings.
    agent.add_reviewed_observations(reviewed_evidence_scenario_1(alerts))
    written = agent.investigate_network("scenario1", memory)
    assert [(m["incident_id"], m["version"]) for m in written] == [(attack_id, 2)]
    assert orchestrator.run_once()["errors"] == []

    after = latest_by_incident(memory)[attack_id]
    assert after["alert_ids"] == before[attack_id]["alert_ids"]          # same alerts, more evidence
    stages = {s["stage"]: s["support"] for s in after["stage_hypotheses"]}
    assert stages == {"reconnaissance": "weak", "exploitation": "strong", "actions_on_objectives": "strong"}

    want = EXPECTED["scenario1"]["expected_assessment"]["attack_after_review"]
    v2 = current_assessment(memory, after)
    assert (v2["severity"], v2["policy_rule_id"]) == (want["severity"], want["policy_rule_id"])
    # The version-1 assessment is kept (history), still Medium.
    v1 = current_assessment(memory, before[attack_id])
    assert v1["severity"] == "Medium"
    assert memory.investigation_observations()
    assert next(u for u in memory.read("IncidentUpdate")
                if u["incident_id"] == attack_id and u["version"] == 1) == before[attack_id]

    # A fresh InvestigationAgent reloads the append-only observations from the same SQLite
    # memory; it must not write a later version that forgets the analyst's evidence.
    restarted = InvestigationAgent(external_sources=EXTERNAL_SOURCES)
    assert restarted.investigate_network("scenario1", memory) == []
    assert memory.latest_incident(attack_id) == after
    check_pipeline_consistency(memory, reports)

    # The API serves the latest version and its High assessment.
    db = Path(memory.db_path)
    set_meta(db, "data_source", "agents")
    api = TestClient(create_app(Settings.for_mode("live", db_path=db, reports_dir=reports, flows_csv="none")))
    detail = api.get(f"/api/incidents/{attack_id}").json()
    assert detail["version"] == 2 and detail["current_assessment"]["severity"] == "High"
    assert api.get("/api/validation").json()["valid"] is True


def test_partial_review_stays_medium(tmp_path):
    # Strong evidence for only one step is Medium: High needs the linked multi-stage objective.
    alerts, _, messages = scenario_alerts(build_scenario_1)
    reviewed = [o for o in reviewed_evidence_scenario_1(alerts) if "exfiltration" in o.kind or "theft" in o.kind]
    agent = InvestigationAgent(external_sources=EXTERNAL_SOURCES, reviewed_observations=reviewed)
    memory, orchestrator, _ = pipeline(tmp_path, agent)
    for message in messages:
        memory.write(message)
    assert orchestrator.run_once()["errors"] == []
    severities = sorted(a["severity"] for a in memory.read("Assessment"))
    assert severities == ["Low", "Medium"]
    assert {a["policy_rule_id"] for a in memory.read("Assessment")} == {"SEV-SINGLE-UNMAPPED", "SEV-STRONG-EVIDENCE"}


# ---------------------------------------------------------------- scenario 2
def test_scenario_2_every_incident_is_low(tmp_path):
    _, truth, messages = scenario_alerts(build_scenario_2)
    memory, orchestrator, reports = pipeline(tmp_path)
    for message in messages:
        memory.write(message)
    assert orchestrator.run_once()["errors"] == []

    incidents = check_pipeline_consistency(memory, reports)
    assert len(incidents) == EXPECTED["scenario2"]["expected_agent_v2"]["non_routine_incidents"]
    severities = [current_assessment(memory, i)["severity"] for i in incidents]
    assert severities and set(severities) == {"Low"}
    # The hourly monitoring scan is routine and never becomes an incident.
    gt = truth.set_index("alert_id")["gt_incident"]
    assert all("benign-monitoring" not in set(gt[i["alert_ids"]]) for i in incidents)


# ---------------------------------------------------------------- Detection Agent -> report
@pytest.fixture
def detection_model(tmp_path):
    table = load_feature_tables([FEATURES])
    model = RandomForestClassifier(n_estimators=25, random_state=0).fit(table[FEATURE_COLUMNS], table["label"])
    path = tmp_path / "model.joblib"
    # The fixture rows were hand-written for the provisional rule thresholds (its DNS
    # exfiltration has 300-410 DNS flows of about 240 bytes), so the bundle pins them.
    save_model_bundle(model, {"threshold": 0.5}, path, rule_thresholds=PROVISIONAL_RULE_THRESHOLDS)
    return path, table


def test_tuned_rule_thresholds_do_not_fire_dns_rules_on_the_fixture_exfiltration():
    # Recorded consequence of the real-data tuning (docs/specs/2_detection_agent.md):
    # AIT's DNS exfiltration is low and slow, so the tuned DNS volume rule stays quiet,
    # and the O-3 T1048 detector route (which needs both DNS rules) cannot fire.
    exfil = load_feature_tables([FEATURES]).query("label_raw == 'data_exfiltration'")
    assert all(not any(h.startswith("R-DNS-") for h in hits) for hits in apply_rules(exfil))
    assert all({"R-DNS-VOLUME-HIGH", "R-DNS-LARGE-QUERY"} <= set(h)
               for h in apply_rules(exfil, PROVISIONAL_RULE_THRESHOLDS))


def test_detection_alerts_flow_through_all_four_agents(tmp_path, detection_model):
    model_path, table = detection_model
    flow_ids = load_flow_ids(FEATURES)
    agent = InvestigationAgent(external_sources={"fixture-net": ["203.0.113.66"]})
    memory, orchestrator, reports = pipeline(tmp_path, agent, flow_ids=flow_ids)

    runtime = table.drop(columns=["label", "label_raw"])                # agents never see labels
    alerts = DetectionAgent(model_path, memory).run(runtime)
    assert alerts and all(a["producer"] == "detection_agent" for a in alerts)
    # Every flow is scored, so every alert carries its RF score, rule-only alerts included
    # (their score is simply under the model's threshold).
    assert all(isinstance(a["rf_score"], float) and 0.0 <= a["rf_score"] <= 1.0 for a in alerts)
    rules_only = [a for a in alerts if a["detector"] == "rules"]
    threshold = load_model_bundle(model_path)["threshold"]
    assert rules_only and all(a["rf_score"] < threshold for a in rules_only)

    result = orchestrator.run_once()
    assert result["errors"] == []
    assert result["alerts_processed"] == len(alerts)
    incidents = check_pipeline_consistency(memory, reports, flow_ids)
    assert incidents

    by_id = {a["message_id"]: a for a in alerts}
    labels = table.set_index("flow_id")["label"]
    for incident in incidents:
        members = [by_id[a] for a in incident["alert_ids"]]
        assert all(a["detector"] in {"rf", "rules", "hybrid"} for a in members)
        # The adapter keeps the Detection Agent's evidence: techniques cite the
        # flows and detector rules of the incident's own alerts.
        cited = {r for t in incident["candidate_techniques"] for r in t["evidence_refs"]}
        member_refs = {r for a in members for r in a["evidence_refs"]}
        assert {r for r in cited if r.startswith(("flow:", "rule:R-"))} <= member_refs

    # The external scan and the DNS exfiltration are mapped from the detector's rule hits.
    techniques = {t["technique_id"]: t for i in incidents for t in i["candidate_techniques"]}
    assert {"T1595", "T1048"} <= set(techniques)
    assert any(r.startswith("rule:R-MANY-PORTS-5MIN") for r in techniques["T1595"]["evidence_refs"])
    assert any(r.startswith("rule:R-DNS-") for r in techniques["T1048"]["evidence_refs"])
    # Two distinct targets scanned from the declared outside source: strong scan evidence.
    assert techniques["T1595"]["support"] == "strong"

    # Every attack flow the detector flagged reaches an incident (nothing dropped).
    flagged_attack = {a["message_id"] for a in alerts
                      if labels[a["evidence_refs"][0].split(":", 1)[1]] == 1}
    in_incidents = {a for i in incidents for a in i["alert_ids"]}
    assert flagged_attack <= in_incidents

    # Severity reaches the report together with the detector evidence.
    report_text = "\n".join(p.read_text(encoding="utf-8") for p in reports.glob("*.md"))
    assert "Random Forest score:" in report_text and "R-MANY-PORTS-5MIN" in report_text


def test_restarted_orchestrator_writes_no_duplicates(tmp_path):
    _, _, messages = scenario_alerts(build_scenario_1)
    memory, orchestrator, reports = pipeline(tmp_path, InvestigationAgent(external_sources=EXTERNAL_SOURCES))
    for message in messages:
        memory.write(message)
    orchestrator.run_once()
    counts = {t: len(memory.read(t)) for t in ("IncidentUpdate", "Assessment", "ReportRequest")}

    restarted = Orchestrator(memory, InvestigationAgent(external_sources=EXTERNAL_SOURCES), ResponseAgent(),
                             ReportingAgent(reports))
    assert restarted.run_once()["errors"] == []
    assert {t: len(memory.read(t)) for t in counts} == counts


def test_alerts_arriving_in_two_batches_end_like_one_batch(tmp_path):
    alerts, _, messages = scenario_alerts(build_scenario_1)
    agent = InvestigationAgent(external_sources=EXTERNAL_SOURCES)
    memory, orchestrator, reports = pipeline(tmp_path, agent)
    half = len(messages) // 2
    for message in messages[:half]:
        memory.write(message)
    assert orchestrator.run_once()["errors"] == []
    first_ids = set(latest_by_incident(memory))
    for message in messages[half:]:
        memory.write(message)
    assert orchestrator.run_once()["errors"] == []

    final = [i for i in latest_by_incident(memory).values() if i["status"] == "open"]
    # Same incidents as investigating everything at once.
    batch_memory, batch_orchestrator, _ = pipeline(tmp_path, InvestigationAgent(external_sources=EXTERNAL_SOURCES),
                                                   name="batch")
    for message in messages:
        batch_memory.write(message)
    batch_orchestrator.run_once()
    batch = [i for i in latest_by_incident(batch_memory).values() if i["status"] == "open"]
    assert sorted(sorted(i["alert_ids"]) for i in final) == sorted(sorted(i["alert_ids"]) for i in batch)
    assert sorted(current_assessment(memory, i)["severity"] for i in final) == \
        sorted(current_assessment(batch_memory, i)["severity"] for i in batch)
    # Earlier incidents either grew into a later version or were closed with a reason.
    for incident_id in first_ids:
        latest = latest_by_incident(memory)[incident_id]
        assert latest["status"] == "open" or "Closed by re-investigation" in latest["uncertainty_notes"]
    check_pipeline_consistency(memory, reports)


# ---------------------------------------------------------------- invalid input, missing data, errors
def test_invalid_and_missing_input_fail_loudly(tmp_path, detection_model):
    model_path, table = detection_model
    memory = SharedMemory(str(tmp_path / "errors.db"))
    agent = InvestigationAgent()

    with pytest.raises(ValueError, match="requires an Alert"):
        agent.run({"message_type": "IncidentUpdate"}, memory)
    _, _, messages = scenario_alerts(build_scenario_1)
    broken = dict(messages[0], first_seen="yesterday")
    with pytest.raises(ValueError, match="first_seen"):
        agent.run(broken, memory)
    with pytest.raises(ValueError):
        memory.write(broken)                                   # shared memory refuses it too

    runtime = table.drop(columns=["label", "label_raw"])
    with pytest.raises(ValueError, match="missing fields"):
        DetectionAgent(model_path, memory).run(runtime.drop(columns=["src_ip"]))
    with_nan = runtime.copy()
    with_nan.loc[0, "bytes"] = np.nan
    with pytest.raises(ValueError, match="non-finite"):
        DetectionAgent(model_path, memory).run(with_nan)
    assert memory.read() == []                                 # nothing half-written

    with pytest.raises(ValueError, match="requires an IncidentUpdate"):
        ResponseAgent().run(messages[0], memory)


def test_missing_agent_leaves_alerts_waiting_until_it_runs(tmp_path):
    _, _, messages = scenario_alerts(build_scenario_2)
    memory, _, reports = pipeline(tmp_path)
    for message in messages:
        memory.write(message)
    waiting = Orchestrator(memory, None, ResponseAgent(), ReportingAgent(reports))
    assert waiting.run_once()["alerts_processed"] == 0 and memory.read("IncidentUpdate") == []
    waiting.investigation_agent = InvestigationAgent()
    result = waiting.run_once()
    assert result["errors"] == [] and result["alerts_processed"] == len(messages)
    assert {a["severity"] for a in memory.read("Assessment")} == {"Low"}


def test_a_failing_report_does_not_stop_the_other_agents(tmp_path):
    _, _, messages = scenario_alerts(build_scenario_1)

    class BrokenReporting:
        def run(self, message, memory):
            raise RuntimeError("disk full")

    memory = SharedMemory(str(tmp_path / "broken.db"))
    for message in messages:
        memory.write(message)
    orchestrator = Orchestrator(memory, InvestigationAgent(external_sources=EXTERNAL_SOURCES),
                                ResponseAgent(), BrokenReporting())
    result = orchestrator.run_once()
    assert len(memory.read("Assessment")) == 2
    assert [e["message_type"] for e in result["errors"]] == ["ReportRequest", "ReportRequest"]
    assert all("disk full" in e["error"] for e in result["errors"])


# ---------------------------------------------------------------- real AIT data (Habiba's files)
REAL = [PROCESSED / f"features_{n}.csv.gz" for n in ("russellmitchell", "fox")]


@pytest.mark.skipif(not all(p.exists() for p in REAL),
                    reason="needs Habiba's real feature files: python scripts/build_features.py "
                           "--data-dir data/raw/ait/downloads --networks all")
def test_real_ait_flows_through_all_four_agents(tmp_path):
    # Train on a train network (H-6), detect on the first hour of the fox attack.
    train = load_feature_tables([REAL[0]])
    train = train.groupby("label", group_keys=False).sample(n=20_000, random_state=42)
    model = RandomForestClassifier(n_estimators=25, max_depth=16, class_weight="balanced",
                                   random_state=42, n_jobs=-1).fit(train[FEATURE_COLUMNS], train["label"])
    model_path = tmp_path / "real.joblib"
    save_model_bundle(model, {"threshold": 0.5}, model_path)

    fox = load_feature_tables([REAL[1]])
    start = pd.to_datetime(fox.loc[fox["label"] == 1, "start_time"]).min()
    times = pd.to_datetime(fox["start_time"])
    window = fox[(times >= start - pd.Timedelta(minutes=30)) & (times < start + pd.Timedelta(minutes=30))]
    flow_ids = set(window["flow_id"])
    memory, orchestrator, reports = pipeline(tmp_path, flow_ids=flow_ids, name="fox")
    alerts = DetectionAgent(model_path, memory).run(window.drop(columns=["label", "label_raw"]))
    assert alerts

    result = orchestrator.run_once()
    assert result["errors"] == []
    incidents = check_pipeline_consistency(memory, reports, flow_ids)
    assert incidents
    labels = window.set_index("flow_id")["label"]
    attack_alerts = {a["message_id"] for a in alerts if labels[a["evidence_refs"][0][5:]] == 1}
    assert attack_alerts <= {a for i in incidents for a in i["alert_ids"]}
    for incident in incidents:
        assert validate_message(incident) == []


# ---------------------------------------------------------------- severity transitions (Phase 5)
def _run_scenario(tmp_path, build, agent, name, **response):
    _, _, messages = scenario_alerts(build)
    memory = SharedMemory(str(tmp_path / f"{name}.db"))
    memory.write_many(messages)
    reports = tmp_path / f"{name}_reports"
    orchestrator = Orchestrator(memory, agent, ResponseAgent(**response), ReportingAgent(reports))
    assert orchestrator.run_once()["errors"] == []
    return memory, orchestrator, messages, reports


def test_scenario_2_low_is_evidence_driven_not_a_stuck_path(tmp_path):
    # The admin's sudo incident is Low because its only technique is weak. Reviewed
    # evidence that the sudo use was abuse makes the same incident Medium, so the
    # Low results of scenario 2 are not a classification path that cannot move.
    alerts, _ = build_scenario_2()
    agent = InvestigationAgent()
    memory, orchestrator, _, reports = _run_scenario(tmp_path, build_scenario_2, agent, "s2")
    before = {i["incident_id"]: i for i in latest_by_incident(memory).values()}
    sudo = alerts.loc[alerts["signature"] == "Wazuh: Successful sudo to ROOT executed.", "alert_id"].iloc[0]
    update_incident = next(i for i in before.values() if sudo in i["alert_ids"])
    assert current_assessment(memory, update_incident)["severity"] == "Low"

    from sentinelai.frameworks.mapper import EvidenceObservation
    agent.add_reviewed_observations([EvidenceObservation("sudo_abuse_verified", sudo, "raw_log:scenario2/review-auth-log")])
    written = agent.investigate_network("scenario2", memory)
    assert [(m["incident_id"], m["version"]) for m in written] == [(update_incident["incident_id"], 2)]
    assert orchestrator.run_once()["errors"] == []
    after = latest_by_incident(memory)[update_incident["incident_id"]]
    assessment = current_assessment(memory, after)
    assert (assessment["severity"], assessment["policy_rule_id"]) == ("Medium", "SEV-STRONG-EVIDENCE")
    # The other three incidents are untouched and still Low; history is kept.
    assert all(current_assessment(memory, i)["severity"] == "Low"
               for k, i in latest_by_incident(memory).items() if k != update_incident["incident_id"])
    assert current_assessment(memory, update_incident)["severity"] == "Low"
    check_pipeline_consistency(memory, reports)


def test_scenario_1_reaches_critical_only_with_confirmed_exploitation_of_a_critical_asset(tmp_path):
    from sentinelai.response.response_agent import ExploitationConfirmation
    alerts, _ = build_scenario_1()
    reviewed = reviewed_evidence_scenario_1(alerts)
    exploit_alert = reviewed[0].alert_id
    agent = InvestigationAgent(external_sources=EXTERNAL_SOURCES, reviewed_observations=reviewed)
    memory, _, _, _ = _run_scenario(tmp_path, build_scenario_1, agent, "s1crit")
    attack = max(latest_by_incident(memory).values(), key=lambda i: len(i["alert_ids"]))
    assert current_assessment(memory, attack)["severity"] == "High"      # reviewed, but no confirmation

    confirmation = ExploitationConfirmation(exploit_alert, "host:webserver", "raw_log:scenario1/review-webshell-exec")
    # Critical needs both the confirmation and an asset marked critical.
    for asset_importance, expected in (("high", "High"), ("critical", "Critical")):
        decision_memory = SharedMemory(str(tmp_path / f"crit-{asset_importance}.db"))
        decision_memory.write_many(memory.read("Alert") + [attack])
        agent_r = ResponseAgent(asset_inventory={"scenario1": {"host:webserver": asset_importance}},
                                exploitation_confirmations={(attack["incident_id"], attack["version"]): [confirmation]})
        assessment = agent_r.run(attack, decision_memory)
        assert assessment["severity"] == expected, asset_importance


def test_repeated_identical_alerts_do_not_inflate_severity(tmp_path):
    alerts, truth, messages = scenario_alerts(build_scenario_1)
    # Re-send every attack alert a second time (new IDs, same time, same content).
    attack_ids = set(truth.loc[truth["gt_incident"].isin(["GT-1", "GT-2"]), "alert_id"])
    copies = [dict(m, message_id=m["message_id"] + "-copy",
                   evidence_refs=[r + "-copy" if r.startswith("raw_log:") else r for r in m["evidence_refs"]])
              for m in messages if m["message_id"] in attack_ids]
    once, twice = [], []
    for label, batch, out in (("once", messages, once), ("twice", messages + copies, twice)):
        memory = SharedMemory(str(tmp_path / f"{label}.db"))
        memory.write_many(batch)
        assert Orchestrator(memory, InvestigationAgent(external_sources=EXTERNAL_SOURCES), ResponseAgent(),
                            None).run_once()["errors"] == []
        for incident in latest_by_incident(memory).values():
            a = current_assessment(memory, incident)
            out.append((len(incident["alert_ids"]) > 1, a["severity"], a["policy_rule_id"],
                        tuple(sorted((t["technique_id"], t["support"]) for t in incident["candidate_techniques"]))))
    assert sorted(once) == sorted(twice)
