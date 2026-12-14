"""Contextual second-stage detection: features, model bundle and the Detection Agent policy."""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression

from sentinelai.contracts.messages import validate_message
from sentinelai.detection.agent import DetectionAgent
from sentinelai.detection.context import (
    CONTEXT_FEATURES, ContextModel, context_features, load_context_model,
)
from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP
from sentinelai.detection.training import save_model_bundle
from sentinelai.platform.shared_memory import SharedMemory

BASE = pd.Timestamp("2022-01-01T00:00:00Z")


def _flows(rows):
    return pd.DataFrame([dict(network="n", src_ip=host, start_time=(BASE + pd.Timedelta(seconds=sec)).isoformat(),
                              win5_dns_count=1, win5_dns_avg_bytes=dns, win5_distinct_dst_ports=1)
                         for sec, host, dns in rows])


def test_host_context_uses_strictly_earlier_flows_of_the_same_host():
    frame = _flows([(0, "10.0.0.1", 100), (60, "10.0.0.1", 100), (60, "10.0.0.1", 100),
                    (400, "10.0.0.1", 900), (1000, "10.0.0.1", 100), (30, "10.0.0.2", 100)])
    f = context_features(frame, np.array([0.9, 0.1, 0.9, 0.5, 0.2, 0.95]), rf_threshold=0.4)
    assert list(f.columns) == CONTEXT_FEATURES
    # same-timestamp flows are not each other's past
    assert f["host_prior_flows_15m"].tolist()[:3] == [0, 1, 1]
    # t=1000: 15-minute window [100, 1000) holds only the t=400 flow; the hour holds four
    assert f.loc[4, "host_prior_flows_15m"] == 1 and f.loc[4, "host_prior_flows_60m"] == 4
    assert f.loc[4, "host_prior_suspicious_60m"] == 3
    # suspicious flows sat in two separate 5-minute bins before t=1000
    assert f.loc[4, "host_suspicious_windows_60m"] == 2
    # another host's activity never counts
    assert f.loc[5, "host_prior_flows_60m"] == 0
    # the 900-byte flow is ~9x the host's own previous DNS size
    assert f.loc[3, "dns_size_vs_own_hour"] > 8


def test_context_features_are_unchanged_by_future_flows():
    early = _flows([(0, "h", 100), (100, "h", 100), (200, "h", 300)])
    later = _flows([(0, "h", 100), (100, "h", 100), (200, "h", 300), (250, "h", 5000), (260, "h", 5000)])
    a = context_features(early, np.array([0.9, 0.9, 0.1]), rf_threshold=0.4)
    b = context_features(later, np.array([0.9, 0.9, 0.1, 0.99, 0.99]), rf_threshold=0.4)
    pd.testing.assert_frame_equal(a, b.iloc[:3])


def test_context_features_refuse_labels_and_bad_scores():
    frame = _flows([(0, "h", 100)])
    with pytest.raises(ValueError, match="label"):
        context_features(frame.assign(label=0), np.array([0.5]), rf_threshold=0.4)
    with pytest.raises(ValueError):
        context_features(frame, np.array([np.nan]), rf_threshold=0.4)
    with pytest.raises(ValueError):
        context_features(frame, np.array([0.5, 0.5]), rf_threshold=0.4)


def _tiny_context_model(rf_threshold=0.4) -> ContextModel:
    rng = np.random.default_rng(0)
    X = pd.DataFrame(rng.random((400, len(CONTEXT_FEATURES))), columns=CONTEXT_FEATURES)
    y = (X["rf_score"] + 0.3 * (X["host_prior_suspicious_15m"] > 0.5) > 0.8).astype(int).to_numpy()
    model = HistGradientBoostingClassifier(max_iter=20, random_state=0).fit(X.to_numpy(), y)
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(model.predict_proba(X.to_numpy())[:, 1], y)
    return ContextModel(model=model, calibrator=iso, threshold=0.5, feature_columns=list(CONTEXT_FEATURES),
                        rf_threshold=rf_threshold, rule_thresholds={}, provenance={"test": True})


def test_context_model_round_trip_and_explanations(tmp_path):
    cm = _tiny_context_model()
    path = cm.save(tmp_path / "ctx.joblib")
    loaded = load_context_model(path)
    X = pd.DataFrame(np.random.default_rng(1).random((5, len(CONTEXT_FEATURES))), columns=CONTEXT_FEATURES)
    assert np.allclose(cm.probability(X), loaded.probability(X))
    assert loaded.fingerprint() == cm.fingerprint()
    batch = loaded.explain_batch(X)
    single = loaded.explain(X.iloc[0])
    assert batch[0] == single and len(batch) == 5
    assert all(set(f) == {"feature", "description", "value", "effect"} for f in batch[0])


def test_load_context_model_rejects_other_pickles(tmp_path):
    import joblib
    joblib.dump({"model": 1}, tmp_path / "x.joblib")
    with pytest.raises(ValueError, match="not a SentinelAI context model"):
        load_context_model(tmp_path / "x.joblib")


@pytest.fixture()
def rf_bundle(tmp_path):
    flows = pd.read_csv("fixtures/features_sample.csv")
    rf = RandomForestClassifier(n_estimators=10, random_state=0).fit(flows[FEATURE_COLUMNS_WITHOUT_IP], flows["label"])
    path = tmp_path / "rf.joblib"
    save_model_bundle(rf, {"threshold": 0.4}, path, columns=FEATURE_COLUMNS_WITHOUT_IP)
    return path, flows


def test_default_policy_is_unchanged_and_needs_no_context_model(rf_bundle, tmp_path):
    path, flows = rf_bundle
    alerts = DetectionAgent(path, SharedMemory(str(tmp_path / "a.db"))).run(flows.drop(columns=["label", "label_raw"]))
    assert alerts and all("context" not in a for a in alerts)
    assert {a["detector"] for a in alerts} <= {"rf", "rules", "hybrid"}


def test_contextual_policy_writes_valid_explained_alerts(rf_bundle, tmp_path):
    path, flows = rf_bundle
    ctx = _tiny_context_model().save(tmp_path / "ctx.joblib")
    memory = SharedMemory(str(tmp_path / "c.db"))
    agent = DetectionAgent(path, memory, decision_policy="contextual", context_model_path=ctx)
    alerts = agent.run(flows.drop(columns=["label", "label_raw"]))
    assert alerts
    for a in alerts:
        assert validate_message(a) == []
        assert a["context"]["score"] >= a["context"]["threshold"]
        assert a["context"]["model"].startswith("sentinelai-context-1.0:")
    # restarting writes nothing new (idempotent)
    assert agent.run(flows.drop(columns=["label", "label_raw"])) == []
    assert memory.verify_chain()["status"] == "intact"


def test_contextual_policy_configuration_errors(rf_bundle, tmp_path):
    path, _ = rf_bundle
    memory = SharedMemory(str(tmp_path / "e.db"))
    with pytest.raises(ValueError, match="context_model_path"):
        DetectionAgent(path, memory, decision_policy="contextual")
    ctx = _tiny_context_model().save(tmp_path / "ctx.joblib")
    with pytest.raises(ValueError, match="only used"):
        DetectionAgent(path, memory, context_model_path=ctx)
    mismatched = _tiny_context_model(rf_threshold=0.7).save(tmp_path / "ctx2.joblib")
    with pytest.raises(ValueError, match="RF threshold"):
        DetectionAgent(path, memory, decision_policy="contextual", context_model_path=mismatched)


def test_alert_contract_for_context_detector():
    alert = json.loads(open("fixtures/alerts.json").read())[0]
    ok = dict(alert, detector="context", rule_hits=[], context={"score": 0.7, "threshold": 0.35,
                                                                 "model": "sentinelai-context-1.0:abc", "factors": []})
    ok["evidence_refs"] = [r for r in ok["evidence_refs"] if r.startswith("flow:")]
    assert validate_message(ok) == []
    assert validate_message(dict(ok, context=None))                      # context alerts need the block
    assert validate_message(dict(ok, context={**ok["context"], "score": 1.5}))
    assert validate_message(dict(alert, context=None)) == []             # older alerts stay valid
