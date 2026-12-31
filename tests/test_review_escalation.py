"""Low -> higher severity through analyst-reviewed evidence: validation, re-investigation in a
finished run, pick-up by a running dispatcher, containment escalation, and the API."""
import pytest

from sentinelai.contracts.messages import validate_bundle
from sentinelai.detection.stream import StreamingDetectionAgent
from sentinelai.investigation import InvestigationAgent
from sentinelai.platform.live import EventDispatcher
from sentinelai.platform.review_escalation import ReviewError, apply_reviewed_evidence, record_reviewed_evidence
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.response.containment import ContainmentEngine
from sentinelai.response.enforcement import SimulatedEnforcement
from sentinelai.response.response_agent import ResponseAgent
from sentinelai.streaming.pipeline import LivePipeline
from sentinelai.streaming.replay import FlowReplayer
from sentinelai.streaming.synthetic import synthetic_flows, train_synthetic_bundle

REF = "raw_log:test/dns-server/query.log#1"
STAGE_REF = "raw_log:test/egress-proxy.log#1"


@pytest.fixture(scope="module", autouse=True)
def only_the_incident_decides():
    """The synthetic run also holds a corroborated scan, which alone gives Medium. These tests are about what reviewed
    evidence adds to a Low incident, so the scan rule is out of reach here."""
    from sentinelai.response import response_agent
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(response_agent, "CORROBORATED_TARGETS", 10**9)
        yield


@pytest.fixture(scope="module")
def live_run(tmp_path_factory):
    """A finished synthetic live run: one Low incident with weak T1048 from the DNS rules."""
    root = tmp_path_factory.mktemp("review")
    model = train_synthetic_bundle(root / "m.joblib", trees=15)
    flows = synthetic_flows(hours=4.0, clients=15, seed=11)
    memory = SharedMemory(str(root / "live.db"))
    dispatcher = _dispatcher(memory, root)
    LivePipeline(FlowReplayer(flows, speed=None), StreamingDetectionAgent(model, memory), dispatcher,
                 network="synth").run()
    return root, memory, set(flows["flow_id"])


def _dispatcher(memory, root):
    enforcement = SimulatedEnforcement(memory.db_path)
    return EventDispatcher(memory, InvestigationAgent(), ResponseAgent(containment=ContainmentEngine(enforcement)),
                           ReportingAgent(root / "reports"), report_interval_s=0.0)


def _low_incident_with_t1048(memory):
    for update in memory.read("IncidentUpdate"):
        latest = memory.latest_incident(update["incident_id"])
        t = next((t for t in latest["candidate_techniques"] if t["technique_id"] == "T1048"), None)
        if t and t["support"] == "weak":
            return latest, next(r[6:] for r in t["evidence_refs"] if r.startswith("alert:"))
    raise AssertionError("no incident with weak T1048")


def _copy(memory, path):
    copy = SharedMemory(str(path))
    copy.write_many(memory.read())
    return copy


def test_validation(live_run, tmp_path):
    _, memory, _ = live_run
    memory = _copy(memory, tmp_path / "v.db")
    incident, alert = _low_incident_with_t1048(memory)
    cases = [
        (dict(incident_id="inc-synth-000000000000"), 404),
        (dict(alert_id="alert-0000000000000000"), 422),
        (dict(technique_id="T9999"), 422),
        (dict(evidence_ref=" "), 422),
        (dict(stage_evidence_ref=REF), 422),                       # the stage needs an independent log
        (dict(technique_id="T1548.003", stage_evidence_ref=STAGE_REF), 422),    # no Kill Chain stage
    ]
    base = dict(incident_id=incident["incident_id"], alert_id=alert, technique_id="T1048", evidence_ref=REF)
    for change, status in cases:
        with pytest.raises(ReviewError) as err:
            record_reviewed_evidence(memory, **{**base, **change})
        assert err.value.status == status, change
    assert memory.investigation_observations() == []
    stored = record_reviewed_evidence(memory, **{**base, "evidence_ref": "dns-server/query.log#1"}, analyst="Reem")
    assert stored[0]["evidence_ref"] == "raw_log:dns-server/query.log#1" and stored[0]["source_id"] == "analyst:Reem"
    assert stored[0]["origin"] == "analyst_observation" and stored[0]["verification_status"] == "verified"


def test_reviewed_evidence_raises_a_low_incident_and_containment_follows(live_run, tmp_path):
    root, memory, flow_ids = live_run
    memory = _copy(memory, tmp_path / "e.db")
    SimulatedEnforcement(memory.db_path).rebuild(memory)
    incident, alert = _low_incident_with_t1048(memory)
    before = [a for a in memory.read("Assessment") if a["incident_id"] == incident["incident_id"]][-1]
    assert before["severity"] == "Low"
    assert {(c["action"], c["catalogue_rule"]) for c in memory.read("ContainmentAction")} >= {
        ("log_only", "CONTAIN-LOW-LOG"), ("raise_monitoring", "CONTAIN-LOW-WATCH")}       # Low: log and watch

    record_reviewed_evidence(memory, incident["incident_id"], alert, "T1048", REF, STAGE_REF, analyst="Reem")
    result = apply_reviewed_evidence(memory, _dispatcher(memory, tmp_path), {"synth"})
    assert result["errors"] == []
    after = memory.latest_incident(incident["incident_id"])
    assert after["version"] == incident["version"] + 1
    t1048 = next(t for t in after["candidate_techniques"] if t["technique_id"] == "T1048")
    assert t1048["support"] == "strong" and REF in t1048["evidence_refs"]
    assert any(s["stage"] == "actions_on_objectives" and s["support"] == "strong" for s in after["stage_hypotheses"])
    assessment = next(a for a in result["assessments"] if a["incident_id"] == incident["incident_id"])
    assert (assessment["severity"], assessment["policy_rule_id"]) == ("Medium", "SEV-STRONG-EVIDENCE")
    assert any(c.startswith("rate_limit_dns apply") for c in result["containment"])
    assert validate_bundle(memory.read(), flow_ids) == []


def test_a_running_dispatcher_picks_up_reviewed_evidence(live_run, tmp_path):
    _, memory, _ = live_run
    memory = _copy(memory, tmp_path / "d.db")
    dispatcher = _dispatcher(memory, tmp_path)
    dispatcher.cursor = memory.read_since(0)[-1][0]
    dispatcher.drain()                               # first look: nothing reviewed yet
    incident, alert = _low_incident_with_t1048(memory)
    record_reviewed_evidence(memory, incident["incident_id"], alert, "T1048", REF)
    dispatcher.drain()                               # next wake-up
    assert dispatcher.counts["reviews_applied"] == 1
    assert memory.latest_incident(incident["incident_id"])["version"] == incident["version"] + 1
    latest = [a for a in memory.read("Assessment") if a["incident_id"] == incident["incident_id"]][-1]
    assert latest["severity"] == "Medium"
    dispatcher.drain()
    assert dispatcher.counts["reviews_applied"] == 1  # applied once


def test_api_review_options_and_evidence(live_run, tmp_path):
    from fastapi.testclient import TestClient

    from sentinelai.platform.api import create_app
    from sentinelai.platform.config import Settings
    from sentinelai.platform.metadata import set_meta
    root, memory, _ = live_run
    memory = _copy(memory, tmp_path / "api.db")
    set_meta(memory.db_path, "data_source", "agents")
    incident, alert = _low_incident_with_t1048(memory)
    settings = Settings.for_mode("live", db_path=tmp_path / "api.db", reports_dir=tmp_path / "reports", flows_csv=None)
    with TestClient(create_app(settings)) as api:
        options = api.get(f"/api/incidents/{incident['incident_id']}/review-options").json()
        assert options["severity"] == "Low" and options["live_agent_incident"] is True
        t1048 = next(t for t in options["techniques"] if t["technique_id"] == "T1048")
        assert t1048["support"] == "weak" and alert in t1048["alerts"] and t1048["stage"] == "actions_on_objectives"
        body = {"alert_id": alert, "technique_id": "T1048", "evidence_ref": REF, "analyst": "Reem"}
        r = api.post(f"/api/incidents/{incident['incident_id']}/evidence", json=body)
        assert r.status_code == 201, r.text
        assert r.json()["applied"]["assessments"][0]["severity"] == "Medium"
        assert api.post(f"/api/incidents/{incident['incident_id']}/evidence",
                        json={**body, "technique_id": "T9999"}).status_code == 422
        assert api.get("/api/incidents/inc-synth-000000000000/review-options").status_code == 404


def test_api_refuses_fixture_incidents(api):
    body = {"alert_id": "alert-0007", "technique_id": "T1048", "evidence_ref": REF}
    r = api.post("/api/incidents/inc-0001/evidence", json=body)
    assert r.status_code == 409 and "live Investigation Agent" in r.json()["detail"]


def test_a_scan_from_an_undeclared_source_stays_weak_and_says_why(live_run, tmp_path):
    from sentinelai.platform.review_escalation import explain
    _, memory, _ = live_run
    memory = _copy(memory, tmp_path / "s.db")
    incident = next(memory.latest_incident(u["incident_id"]) for u in memory.read("IncidentUpdate")
                    if any(t["technique_id"] == "T1595" for t in memory.latest_incident(u["incident_id"])[
                        "candidate_techniques"]))
    t1595 = next(t for t in incident["candidate_techniques"] if t["technique_id"] == "T1595")
    alert = next(r[6:] for r in t1595["evidence_refs"] if r.startswith("alert:"))
    record_reviewed_evidence(memory, incident["incident_id"], alert, "T1595", REF)
    apply_reviewed_evidence(memory, _dispatcher(memory, tmp_path), {"synth"})
    result = explain(memory, incident["incident_id"], "T1595")
    assert result["support_after"] == "weak" and "declared outside the network" in result["note"]
