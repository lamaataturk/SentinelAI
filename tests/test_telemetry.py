from __future__ import annotations

import copy
import json

import pytest

from sentinelai.contracts.evidence import EvidenceContractError, EvidenceEvent, EvidenceProvenance
from sentinelai.frameworks.mapper import EvidenceObservation, map_alerts
from sentinelai.telemetry.ingest import NetflowFeatureAdapter, NormalizedJsonlAdapter, TelemetryIngestor
from sentinelai.telemetry.store import EvidenceConflict, EvidenceStore, correlate_event


def event(**changes):
    value = EvidenceEvent(
        event_id="evt-1", source_type="dns_resolver", event_type="dns.query",
        observed_at="2026-11-30T10:00:00Z", network="fox",
        provenance=EvidenceProvenance(origin="raw_telemetry", source_id="resolver-1",
                                      record_id="evt-1", verification_status="verified"),
        host_id="host-1", src_ip="10.0.0.1", dst_ip="10.0.0.53",
        identifiers={"transaction_id": "tx-1"}, attributes={"query_name": "example.test"},
    )
    return EvidenceEvent(**{**value.__dict__, **changes})


@pytest.mark.parametrize("source,event_type,attributes", [
    ("netflow", "netflow.flow", {"bytes": 10, "packets": 2, "duration_s": 1.0}),
    ("dns_resolver", "dns.query", {"query_name": "host.test"}),
    ("web_waf", "waf.alert", {"rule_id": "waf-1", "action": "block"}),
    ("endpoint", "endpoint.process", {"process_name": "sh", "process_id": "p1"}),
    ("authentication", "auth.login", {"user": "alice", "result": "failure"}),
    ("firewall_proxy", "firewall.connection", {"action": "allow", "policy_id": "p1"}),
])
def test_normalized_contract_covers_sources_without_inventing_source_adapters(source, event_type, attributes):
    item = event(source_type=source, event_type=event_type, attributes=attributes)
    item.validate()


def test_contract_rejects_missing_identity_bad_time_and_dataset_labels():
    with pytest.raises(EvidenceContractError):
        event(event_id="").validate()
    with pytest.raises(EvidenceContractError):
        event(observed_at="not-a-time").validate()
    with pytest.raises(EvidenceContractError):
        event(attributes={"query_name": "x.test", "label_raw": "attack"}).validate()
    with pytest.raises(EvidenceContractError):
        event(source_type="dns_resolver", event_type="endpoint.process").validate()


def test_normalized_jsonl_reports_bad_record_line(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text(json.dumps({"event_id": "bad"}) + "\n", encoding="utf-8")
    with pytest.raises(EvidenceContractError, match="bad.jsonl:1"):
        list(NormalizedJsonlAdapter(path).events())


def test_available_netflow_adapter_reads_actual_fox_features_without_labels():
    from pathlib import Path

    path = Path(__file__).parents[1] / "data" / "processed" / "features_fox.csv.gz"
    if not path.is_file():
        pytest.skip("needs data/processed/features_fox.csv.gz (large, never committed)")
    first = next(NetflowFeatureAdapter(path, "fox").events())
    assert first.source_type == "netflow" and first.network == "fox"
    assert first.identifiers["flow_id"] == "f-fox-tcp_complete-0000000"
    assert not ({"label", "label_raw", "ground_truth"} & first.attributes.keys())
    assert first.provenance.origin == "raw_telemetry"


def test_store_is_idempotent_and_rejects_conflicting_duplicate(tmp_path):
    store = EvidenceStore(tmp_path / "evidence.db")
    item = event()
    assert store.append([item]) == {"inserted": 1, "duplicates": 0}
    assert store.append([item]) == {"inserted": 0, "duplicates": 1}
    with pytest.raises(EvidenceConflict):
        store.append([event(attributes={"query_name": "changed.test"})])
    assert len(store.read()) == 1


def test_unverified_and_synthetic_records_remain_context_only_or_are_rejected(tmp_path):
    store = EvidenceStore(tmp_path / "evidence.db")
    ingestor = TelemetryIngestor(store)
    synthetic = event(provenance=EvidenceProvenance(origin="synthetic_demo", source_id="demo",
                                                     record_id="evt-1", verification_status="unverified"))
    with pytest.raises(EvidenceContractError, match="disabled"):
        ingestor.ingest([synthetic])
    unverified = event(provenance=EvidenceProvenance(origin="raw_telemetry", source_id="resolver-1",
                                                      record_id="evt-1", verification_status="unverified"))
    from pathlib import Path
    alerts = json.loads((Path(__file__).parents[1] / "fixtures" / "alerts.json").read_text(encoding="utf-8"))
    alert = alerts[0]
    mapped = map_alerts([alert], observations=[EvidenceObservation(
        "public_app_exploit_verified", alert["message_id"], "raw_log:resolver-1/evt-1",
        origin="raw_telemetry", verification_status="unverified", source_id="resolver-1")])
    assert "T1190" not in {t["technique_id"] for t in mapped["candidate_techniques"]}
    assert "exploitation" not in {s["stage"] for s in mapped["stage_hypotheses"]}
    synthetic_mapping = map_alerts([alert], observations=[EvidenceObservation(
        "public_app_exploit_verified", alert["message_id"], "raw_log:demo/fake-log",
        origin="synthetic_demo", verification_status="unverified", source_id="offline_demo")])
    assert "T1190" not in {t["technique_id"] for t in synthetic_mapping["candidate_techniques"]}
    store.append([unverified])
    assert store.read()[0].provenance.verification_status == "unverified"


def test_existing_ids_alerts_are_cited_as_alerts_and_only_support_weak_hypotheses():
    from pathlib import Path
    alerts = json.loads((Path(__file__).parents[1] / "fixtures" / "alerts.json").read_text(encoding="utf-8"))[:2]
    first, second = alerts
    mapped = map_alerts(alerts, observations=[
        EvidenceObservation("public_app_exploit_suspected", first["message_id"], f"alert:{first['message_id']}",
                            origin="source_alert", source_id="ids"),
        EvidenceObservation("exploitation_stage", first["message_id"], f"alert:{second['message_id']}",
                            origin="source_alert", source_id="ids"),
    ])
    assert mapped["candidate_techniques"][0]["technique_id"] == "T1190"
    assert mapped["candidate_techniques"][0]["support"] == "weak"
    assert mapped["stage_hypotheses"][0]["stage"] == "exploitation"
    assert mapped["stage_hypotheses"][0]["support"] == "weak"
    refs = set(mapped["stage_hypotheses"][0]["evidence_refs"])
    assert f"alert:{second['message_id']}" in refs
    assert not any(ref.startswith("raw_log:") for ref in refs)


def test_correlates_delayed_entities_and_preserves_ambiguous_matches():
    item = event()
    incident = {"incident_id": "i1", "version": 2, "network": "fox", "alert_ids": ["a1"],
                "entities": {"hosts": ["host-1"], "ips": []},
                "start_time": "2026-11-30T10:02:00Z", "end_time": "2026-11-30T10:03:00Z"}
    assert correlate_event(item, [incident], [], window_seconds=300)[0]["status"] == "delayed_match"
    second = {**incident, "incident_id": "i2", "version": 1}
    assert correlate_event(item, [incident, second], [])[0]["status"] == "ambiguous"
    assert correlate_event(item, [incident], [], window_seconds=5) == []


def test_direct_alert_reference_correlates_exactly_and_cross_network_does_not():
    item = event(identifiers={"alert_id": "a1"})
    incident = {"incident_id": "i1", "version": 1, "network": "fox", "alert_ids": ["a1"],
                "entities": {"hosts": [], "ips": []}, "start_time": "2026-11-30T10:00:00Z",
                "end_time": "2026-11-30T10:01:00Z"}
    assert correlate_event(item, [incident], [{"message_id": "a1", "network": "fox"}])[0]["method"] == "alert_or_flow_id"
    duplicate_incident = {**incident, "incident_id": "i2", "version": 1}
    exact_ambiguous = correlate_event(item, [incident, duplicate_incident],
                                      [{"message_id": "a1", "network": "fox"}])
    assert len(exact_ambiguous) == 2 and {m["status"] for m in exact_ambiguous} == {"ambiguous"}
    assert correlate_event(event(network="other"), [incident], []) == []


def test_incident_evidence_api_exposes_provenance_support_and_synthetic_is_hidden(api):
    service = api.app.state.service
    latest, alert = next((u, a) for u in service.memory.read("IncidentUpdate")
                         for a in service.memory.read("Alert")
                         if u["network"] == a["network"] and a["message_id"] in u["alert_ids"])
    item = event(network=alert["network"], identifiers={"alert_id": alert["message_id"]})
    item2 = event(event_id="evt-2", network=alert["network"],
                  provenance=EvidenceProvenance(origin="raw_telemetry", source_id="resolver-1",
                                                record_id="evt-2", verification_status="verified"),
                  identifiers={"alert_id": alert["message_id"]})
    service.evidence.append([item, item2])
    for record in (item, item2):
        service.evidence.link(record, latest["incident_id"], latest["version"], method="alert_or_flow_id",
                              status="matched", matched_alert_id=alert["message_id"])
    synthetic = event(event_id="synthetic-1", provenance=EvidenceProvenance(
        origin="synthetic_demo", source_id="demo", record_id="synthetic-1", verification_status="unverified"))
    service.evidence.append([synthetic], allow_synthetic=True)
    url = f"/api/incidents/{latest['incident_id']}/evidence"
    response = api.get(url, params={"version": latest["version"], "limit": 1})
    assert response.status_code == 200
    result = response.json()
    assert result["total"] == 2 and len(result["items"]) == 1
    assert result["items"][0]["event"]["provenance"]["origin"] == "raw_telemetry"
    assert result["items"][0]["event"]["provenance"]["verification_status"] == "verified"
    assert result["items"][0]["inference_eligible"] is False
    assert result["items"][0]["support"] == "context_only"
    second_page = api.get(url, params={"version": latest["version"], "limit": 1, "offset": 1}).json()
    assert second_page["total"] == 2 and second_page["items"][0]["event"]["event_id"] != \
        result["items"][0]["event"]["event_id"]

