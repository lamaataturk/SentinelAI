"""Host-window behaviour model, behavioural findings, and database isolation (3 Dec 2026)."""
from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from sentinelai.investigation.anomaly import AnomalySignalStore
from sentinelai.investigation.behaviour import (PROFILE_FEATURES, HostBehaviourModel, group_signals,
                                                host_window_profiles)
from sentinelai.platform.api import create_app
from sentinelai.platform.config import Settings
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.telemetry.store import EvidenceStore


def flows(network="train-a", hosts=8, per_host=30, seed=0):
    rng = np.random.default_rng(seed)
    rows = []
    t0 = pd.Timestamp("2022-01-01T00:00:00Z")
    for h in range(hosts):
        for i in range(per_host):
            rows.append({"flow_id": f"f-{network}-{h}-{i}", "network": network, "src_ip": f"10.0.0.{h}",
                         "dst_ip": f"10.0.1.{rng.integers(0, 5)}", "dst_port": int(rng.choice([53, 80, 443])),
                         "protocol": 17 if i % 3 == 0 else 6, "start_time": (t0 + pd.Timedelta(seconds=20 * i)).isoformat(),
                         "bytes": float(rng.integers(60, 2000)), "packets": float(rng.integers(1, 20)),
                         "duration_s": float(rng.random())})
    return pd.DataFrame(rows)


def scanner(network="test", ports=300):
    t0 = pd.Timestamp("2022-01-01T00:00:00Z")
    return pd.DataFrame([{"flow_id": f"f-{network}-scan-{i}", "network": network, "src_ip": "172.17.130.196",
                          "dst_ip": f"10.0.1.{i % 50}", "dst_port": i, "protocol": 6,
                          "start_time": (t0 + pd.Timedelta(seconds=i)).isoformat(), "bytes": 60.0,
                          "packets": 1.0, "duration_s": 0.0} for i in range(1, ports)])


# ------------------------------------------------------------------ profiles and the model
def test_profiles_refuse_labels_and_never_use_the_host_address_as_input():
    df = flows()
    with pytest.raises(ValueError, match="label"):
        host_window_profiles(df.assign(label=0))
    with pytest.raises(ValueError, match="label"):
        host_window_profiles(df.assign(label_raw="x"))
    profiles = host_window_profiles(df)
    assert not any("ip" in f or f in ("network", "window") for f in PROFILE_FEATURES)
    assert profiles.groupby(["network", "src_ip", "window"]).size().max() == 1          # one row per window
    assert profiles["flows"].sum() == len(df) and all(len(ids) == n for ids, n in zip(profiles["flow_ids"], profiles["flows"]))


def test_profiles_drop_invalid_flows_and_fail_on_missing_columns():
    df = flows()
    df.loc[0, "bytes"] = -5
    df.loc[1, "start_time"] = "not a time"
    assert host_window_profiles(df)["flows"].sum() == len(df) - 2
    with pytest.raises(ValueError, match="missing flow columns"):
        host_window_profiles(df.drop(columns=["dst_port"]))


def test_fit_is_label_free_and_refuses_other_networks():
    train = host_window_profiles(pd.concat([flows("train-a"), flows("train-b", seed=1)]))
    model = HostBehaviourModel()
    with pytest.raises(ValueError, match="outside the training networks"):
        model.fit(train, networks=["train-a"])
    with pytest.raises(TypeError):
        model.fit(train, ["train-a", "train-b"], np.zeros(len(train)))        # no labels argument exists
    model.fit(train, networks=["train-a", "train-b"])
    assert model.training_networks == ("train-a", "train-b")


def test_threshold_is_chosen_on_validation_and_a_scan_window_scores_high():
    model = HostBehaviourModel().fit(host_window_profiles(pd.concat([flows("a"), flows("b", seed=1)])),
                                     networks=["a", "b"])
    valid = host_window_profiles(pd.concat([flows("v", seed=2), scanner("v")]))
    y = (valid["src_ip"] == "172.17.130.196").astype(int).to_numpy()
    chosen = model.fit_validation_threshold(valid, y)
    scores = model.anomaly_scores(valid)
    assert model.threshold == chosen["threshold"] and scores[y == 1].min() >= model.threshold
    assert chosen["recall"] == 1.0
    top = model.explain(valid[y == 1].iloc[0])
    assert top[0]["feature"] in PROFILE_FEATURES and top[0]["direction"] in ("above", "below")
    with pytest.raises(ValueError):
        model.fit_validation_threshold(valid, y[:-1])


def test_model_refuses_invalid_profile_values(tmp_path):
    model = HostBehaviourModel().fit(host_window_profiles(flows("a")), networks=["a"])
    bad = host_window_profiles(flows("a")).copy()
    bad.loc[0, "mean_bytes"] = np.nan
    with pytest.raises(ValueError, match="finite"):
        model.anomaly_scores(bad)
    with pytest.raises(ValueError, match="threshold"):
        model.bundle(experiment_config={})


def test_bundle_round_trip_keeps_threshold_and_scores(tmp_path):
    import joblib
    train = host_window_profiles(pd.concat([flows("a"), flows("b", seed=1)]))
    model = HostBehaviourModel().fit(train, networks=["a", "b"])
    valid = host_window_profiles(pd.concat([flows("v", seed=2), scanner("v")]))
    model.fit_validation_threshold(valid, (valid["src_ip"] == "172.17.130.196").astype(int))
    path = tmp_path / "m.joblib"
    joblib.dump(model.bundle(experiment_config={"id": "t"}), path)
    loaded = HostBehaviourModel.load(path)
    assert loaded.threshold == model.threshold
    assert np.allclose(loaded.anomaly_scores(valid), model.anomaly_scores(valid))


# ------------------------------------------------------------------ behavioural findings
def signal(ref, t, src="172.17.130.196", port=80, score=0.62, incident="inc-1"):
    return {"incident_id": incident, "evidence_ref": ref, "observed_at": t, "anomaly_score": score,
            "src_ip": src, "dst_ip": "10.0.1.1", "dst_port": port,
            "feature_deviations": [{"feature": "win5_distinct_dst_ports", "robust_deviation": 3.0}]}


def test_findings_keep_every_reference_and_separate_sustained_from_isolated():
    signals = [signal(f"flow:f-{i}", f"2022-01-18T12:0{i % 9}:00Z") for i in range(9)]
    signals.append(signal("flow:f-x", "2022-01-18T12:01:00Z", src="10.9.9.9", port=443))
    findings = group_signals(signals)
    by_src = {f["src_ip"]: f for f in findings}
    assert by_src["172.17.130.196"]["pattern"] == "sustained" and by_src["172.17.130.196"]["signals"] == 9
    assert by_src["10.9.9.9"]["pattern"] == "isolated"
    refs = sorted(r for f in findings for r in f["evidence_refs"])
    assert refs == sorted(s["evidence_ref"] for s in signals)                  # provenance kept, nothing lost
    assert all(f["support"] == "anomaly_only" and f["inference_use"] == "no_attack_mapping" for f in findings)
    assert all("technique" not in json.dumps(f) and "severity" not in f for f in findings)


def test_duplicate_signals_are_one_observation():
    s = signal("flow:f-1", "2022-01-18T12:00:00Z")
    (finding,) = group_signals([s, dict(s), dict(s)])
    assert finding["signals"] == 1 and finding["evidence_refs"] == ["flow:f-1"]


def test_findings_expose_detection_overlap_provenance_and_cross_window_persistence():
    common = {"incident_version": 3, "model_id": "sha256:model", "source_id": "ait-netflow:fox",
              "telemetry_origin": "raw_telemetry", "telemetry_verification": "unverified",
              "correlation_status": "matched", "protocol": 17,
              "feature_deviations": [{"feature": "win5_distinct_dst_ports", "robust_deviation": 3.1}]}
    signals = [
        {**common, **signal("flow:one", "2022-01-18T12:01:00Z", port=53), "matched_alert_id": "alert-scan"},
        {**common, **signal("flow:two", "2022-01-18T12:16:00Z", port=53), "matched_alert_id": None},
    ]
    findings = group_signals(signals)
    assert len(findings) == 2
    assert findings[0]["incident_version"] == 3
    assert findings[0]["finding_id"] and findings[0]["episode_id"] == findings[1]["episode_id"]
    assert all(f["adjacent_windows"] == 2 and f["temporal_persistence"] == "multiple_adjacent_windows"
               for f in findings)
    overlapping = next(f for f in findings if f["alert_refs"])
    unlinked = next(f for f in findings if not f["alert_refs"])
    assert overlapping["detection_overlap"] == "direct_alert_match"
    assert overlapping["classification"] == "anomaly_overlaps_alert"
    assert unlinked["classification"] == "incident_correlated_without_direct_alert_match"
    assert unlinked["observation_class"] == "model_generated_statistical_deviation"
    assert unlinked["telemetry_origins"] == ["raw_telemetry"]
    assert unlinked["verification_statuses"] == ["unverified"]
    assert unlinked["protocols"] == ["17"] and unlinked["destination_ports"] == [53]
    assert "does not establish novel" in unlinked["uncertainty"]


# ------------------------------------------------------------------ database isolation
def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_opening_and_reading_a_run_database_changes_nothing(tmp_path, demo_settings):
    shutil.copy(demo_settings.db_path, tmp_path / "run.db")
    db = tmp_path / "run.db"
    before = _digest(db)
    memory = SharedMemory(str(db))
    assert memory.investigation_observations() == []
    EvidenceStore(db).records_for_incident("inc-0001")
    signals = AnomalySignalStore(db)
    assert signals.for_incident("inc-0001", 2)["total"] == 0
    assert signals.findings_for_incident("inc-0001", 2) == {"findings": [], "signals": 0}
    settings = Settings(mode="live", db_path=db, reports_dir=tmp_path / "reports", flows_csv=None)
    client = TestClient(create_app(settings))
    for path in ("/api/incidents/inc-0001", "/api/incidents/inc-0001/signals", "/api/incidents/inc-0001/findings",
                 "/api/incidents/inc-0001/evidence", "/api/incidents/inc-0001/frameworks"):
        assert client.get(path).status_code == 200, path
    tables = {r[0] for r in sqlite3.connect(db).execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert not tables & {"evidence_events", "evidence_links", "investigation_signals", "evidence_observations",
                         "investigation_observations"}
    assert _digest(db) == before


def test_findings_endpoint_groups_stored_signals_without_touching_agent_messages(tmp_path, demo_settings):
    db = tmp_path / "copy.db"
    shutil.copy(demo_settings.db_path, db)
    messages_before = sqlite3.connect(db).execute("SELECT COUNT(*), MAX(rowid) FROM messages").fetchone()
    rows = []
    for i in range(6):
        rows.append({"model_id": "m", "incident_id": "inc-0001", "incident_version": 2,
                     "evidence_ref": f"flow:f-0000{i}", "source_id": "netflow", "event_id": f"e{i}",
                     "observed_at": f"2026-01-10T08:0{i}:00Z", "anomaly_score": 0.7, "anomaly_percentile": 0.99,
                     "threshold": 0.6, "telemetry_origin": "raw_telemetry", "telemetry_verification": "verified",
                     "correlation_method": "flow_id", "correlation_status": "matched",
                     "feature_deviations": [{"feature": "bytes", "robust_deviation": 2.0, "direction": "above"}]})
    assert AnomalySignalStore(db).append(rows) == {"inserted": 6, "duplicates": 0}
    assert AnomalySignalStore(db).append(rows) == {"inserted": 0, "duplicates": 6}
    client = TestClient(create_app(Settings(mode="live", db_path=db, reports_dir=tmp_path / "r", flows_csv=None)))
    body = client.get("/api/incidents/inc-0001/findings").json()
    assert body["signals"] == 6 and body["total"] == 1 and body["findings"][0]["pattern"] == "sustained"
    assert body["findings"][0]["evidence_refs_total"] == 6 and "not attack evidence" in body["note"]
    assessments = client.get("/api/incidents/inc-0001/assessments").json()["items"]
    assert {a["severity"] for a in assessments if a["is_current"]} == {"High"}     # unchanged by signals
    assert sqlite3.connect(db).execute("SELECT COUNT(*), MAX(rowid) FROM messages").fetchone() == messages_before


def test_serving_a_messages_only_run_database_creates_no_table(tmp_path):
    """Real run databases hold agent messages only; the API must read them without adding tables."""
    from pathlib import Path
    fixtures = Path(__file__).resolve().parents[1] / "fixtures"
    db = tmp_path / "run.db"
    memory = SharedMemory(str(db))
    for name in ("alerts.json", "incident_updates.json", "assessments.json"):
        memory.write_many(json.loads((fixtures / name).read_text(encoding="utf-8")))
    tables_before = {r[0] for r in sqlite3.connect(db).execute("SELECT name FROM sqlite_master WHERE type='table'")}
    before = _digest(db)
    client = TestClient(create_app(Settings(mode="live", db_path=db, reports_dir=tmp_path / "r", flows_csv=None)))
    for path in ("/api/system", "/api/stats", "/api/incidents", "/api/incidents/inc-0001?compact=true",
                 "/api/incidents/inc-0001/findings", "/api/assessments?current_only=true", "/api/reviews",
                 "/api/reviews/pending", "/api/run"):
        assert client.get(path).status_code == 200, path
    assert {r[0] for r in sqlite3.connect(db).execute("SELECT name FROM sqlite_master WHERE type='table'")} \
        == tables_before == {"messages", "message_chain"}
    assert _digest(db) == before


def test_reading_missing_database_does_not_create_database_or_parent(tmp_path):
    db = tmp_path / "not-created" / "run.db"
    memory = SharedMemory(db)
    assert memory.read() == []
    assert memory.get("absent") is None
    assert memory.message_ids("Alert") == set()
    assert memory.investigation_observations() == []
    EvidenceStore(db).records_for_incident("inc-1")
    signals = AnomalySignalStore(db)
    assert signals.for_incident("inc-1", 1)["items"] == []
    assert signals.findings_for_incident("inc-1", 1) == {"findings": [], "signals": 0}

    settings = Settings(mode="live", db_path=db, reports_dir=tmp_path / "reports", flows_csv=None)
    client = TestClient(create_app(settings))
    assert client.get("/api/system").status_code == 200
    assert client.get("/api/stats").status_code == 200
    assert client.get("/api/incidents").json()["items"] == []
    assert not db.exists()
    assert not db.parent.exists()
