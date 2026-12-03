from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np

from sentinelai.contracts.evidence import EvidenceEvent, EvidenceProvenance
from sentinelai.investigation.anomaly import (
    FEATURE_COLUMNS, AnomalyInvestigationAgent, AnomalySignalStore, FlowAnomalyModel,
)
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.telemetry.store import EvidenceStore

ROOT = Path(__file__).resolve().parents[1]


def fit_small_model(tmp_path):
    rng = np.random.default_rng(19)
    train = rng.uniform(0.0, 20.0, size=(300, len(FEATURE_COLUMNS)))
    train[:, FEATURE_COLUMNS.index("protocol")] = rng.choice([6, 17], size=len(train))
    model = FlowAnomalyModel().fit(train, networks=("russellmitchell", "shaw"))
    extreme = np.full((1, len(FEATURE_COLUMNS)), 5000.0)
    extreme[:, FEATURE_COLUMNS.index("protocol")] = 17
    validation = np.vstack([train[:80], extreme])
    labels = np.r_[np.zeros(80, dtype=np.int8), 1]
    model.fit_validation_threshold(validation, labels)
    path = tmp_path / "iforest.joblib"
    joblib.dump(model.bundle(experiment_config={"task": "unit_test"}), path)
    return model, path


def test_unsupervised_model_fits_without_labels_and_loads_reproducibly(tmp_path):
    model, path = fit_small_model(tmp_path)
    loaded = FlowAnomalyModel.load(path)
    outlier = np.full((1, len(FEATURE_COLUMNS)), 5000.0)
    outlier[:, FEATURE_COLUMNS.index("protocol")] = 17
    original = model.score_with_explanation(outlier)[0]
    restored = loaded.score_with_explanation(outlier)[0]
    assert original == restored
    assert original["is_anomaly"] is True
    assert 0 <= original["anomaly_percentile"] <= 1
    assert original["feature_deviations"]
    assert len(original["feature_deviations"]) == 3


def _anomalous_netflow(alert):
    attributes = {
        "duration_s": 5000.0, "bytes": 5000.0, "packets": 5000.0,
        "bytes_per_packet": 5000.0, "protocol": 17,
        "win5_conn_count": 5000.0, "win5_distinct_dst_ports": 5000.0,
        "win5_distinct_dst_hosts": 5000.0, "win5_dns_count": 5000.0,
        "win5_dns_avg_bytes": 5000.0,
    }
    event = EvidenceEvent(
        event_id="flow-test-001", source_type="netflow", event_type="netflow.flow",
        observed_at=alert["first_seen"], network=alert["network"],
        provenance=EvidenceProvenance(origin="raw_telemetry", source_id="ait-test",
                                      record_id="flow-test-001", verification_status="unverified",
                                      artifact_sha256="a" * 64),
        host_id=alert.get("src_ip") or alert.get("host_ip"), hostname=alert.get("hostname"),
        src_ip=alert.get("src_ip"), dst_ip=alert.get("dst_ip"), src_port=1234, dst_port=5000,
        identifiers={"flow_id": "flow-test-001", "alert_id": alert["message_id"]},
        attributes=attributes,
    )
    event.validate()
    return event


def test_model_emits_append_only_evidence_linked_signal_without_mapping(tmp_path):
    alerts = json.loads((ROOT / "fixtures" / "alerts.json").read_text(encoding="utf-8"))
    updates = json.loads((ROOT / "fixtures" / "incident_updates.json").read_text(encoding="utf-8"))
    alert = alerts[0]
    incident = next(i for i in updates if alert["message_id"] in i["alert_ids"])
    db = tmp_path / "shared.db"
    memory = SharedMemory(db)
    memory.write(alert)
    memory.write(incident)
    event = _anomalous_netflow(alert)
    evidence = EvidenceStore(db)
    evidence.append([event])
    evidence.link(event, incident["incident_id"], incident["version"], method="alert_or_flow_id",
                  status="matched", matched_alert_id=alert["message_id"])
    _, model_path = fit_small_model(tmp_path)
    messages_before = memory.read()

    agent = AnomalyInvestigationAgent(model_path, db)
    first = agent.run(alert["network"], memory)
    assert first["events_scored"] == 1 and first["signals_inserted"] == 1
    stored = AnomalySignalStore(db).for_incident(incident["incident_id"], incident["version"])
    signal = stored["items"][0]
    assert signal["evidence_ref"] == "flow:flow-test-001"
    assert signal["signal_origin"] == "model_inference"
    assert signal["telemetry_origin"] == "raw_telemetry"
    assert signal["telemetry_verification"] == "unverified"
    assert signal["support"] == "anomaly_only"
    assert signal["inference_use"] == "no_attack_mapping"
    assert signal["feature_deviations"]
    assert memory.read() == messages_before  # messages, versions, and severity inputs remain immutable

    # Re-running with the same immutable model and evidence is idempotent.
    second = agent.run(alert["network"], memory)
    assert second["signals_inserted"] == 0 and second["duplicate_signals"] == 1
    assert len(AnomalySignalStore(db).for_incident(incident["incident_id"], incident["version"])["items"]) == 1


def test_unverified_bad_feature_event_is_skipped_without_signal(tmp_path):
    alerts = json.loads((ROOT / "fixtures" / "alerts.json").read_text(encoding="utf-8"))
    updates = json.loads((ROOT / "fixtures" / "incident_updates.json").read_text(encoding="utf-8"))
    alert = alerts[0]
    incident = next(i for i in updates if alert["message_id"] in i["alert_ids"])
    db = tmp_path / "shared.db"
    memory = SharedMemory(db)
    memory.write(alert)
    memory.write(incident)
    event = _anomalous_netflow(alert)
    event.attributes["bytes"] = "not-numeric"
    evidence = EvidenceStore(db)
    evidence.append([event])
    evidence.link(event, incident["incident_id"], incident["version"], method="alert_or_flow_id",
                  status="matched", matched_alert_id=alert["message_id"])
    _, model_path = fit_small_model(tmp_path)

    result = AnomalyInvestigationAgent(model_path, db).run(alert["network"], memory)
    assert result["events_scored"] == 0 and result["records_skipped_invalid"] == 1
    assert result["signals_inserted"] == 0
