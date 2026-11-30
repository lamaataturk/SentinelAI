
from pathlib import Path

from sentinelai.detection.data import (
    load_feature_table,
    get_model_features,
    get_labels,
)

from sentinelai.detection.training import (
    split_by_network,
    _xy,
)

import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier

from sentinelai.detection.agent import DetectionAgent
from sentinelai.detection.data import H5_FEATURE_COLUMNS
from sentinelai.contracts.messages import validate_message

DATA_FILE = Path(__file__).resolve().parents[2] / "h5_fox" / "features_fox.parquet"


def test_h5_feature_file_loads_successfully():
    df = load_feature_table(DATA_FILE)

    assert len(df) == 351_908
    assert "y" in df.columns
    assert "label_original" in df.columns


def test_h5_labels_have_expected_distribution():
    df = load_feature_table(DATA_FILE)
    labels = get_labels(df)

    assert labels.value_counts().to_dict() == {
        0: 280_735,
        1: 71_173,
    }


def test_h5_model_features_exclude_metadata_and_labels():
    df = load_feature_table(DATA_FILE)
    features = get_model_features(df)

    assert len(features.columns) == 28
    assert "y" not in features.columns
    assert "label_original" not in features.columns
    assert "flow_id" not in features.columns
    assert "src_ip" not in features.columns
    assert "dst_ip" not in features.columns
    assert "network" not in features.columns


import pandas as pd

from sentinelai.detection.rules import (
    detect_rule_hits,
    apply_rules,
    rules_predict,
)


def test_h5_rules_detect_high_distinct_destination_ports():
    row = {
        "w5_distinct_dst_ports": 20,
        "w5_dns_count": 0,
        "w5_dns_mean_bytes": 0,
    }

    hits = detect_rule_hits(row)

    assert "R-MANY-PORTS-5MIN" in hits


def test_h5_rules_detect_high_dns_volume():
    row = {
        "w5_distinct_dst_ports": 0,
        "w5_dns_count": 50,
        "w5_dns_mean_bytes": 0,
    }

    hits = detect_rule_hits(row)

    assert "R-DNS-VOLUME-HIGH" in hits


def test_h5_rules_detect_large_dns_queries():
    row = {
        "w5_distinct_dst_ports": 0,
        "w5_dns_count": 0,
        "w5_dns_mean_bytes": 150,
    }

    hits = detect_rule_hits(row)

    assert "R-DNS-LARGE-QUERY" in hits


def test_h5_rules_do_not_flag_below_threshold_values():
    row = {
        "w5_distinct_dst_ports": 9,
        "w5_dns_count": 49,
        "w5_dns_mean_bytes": 149,
    }

    assert detect_rule_hits(row) == []


def test_h5_apply_rules_preserves_row_order():
    df = pd.DataFrame([
        {
            "w5_distinct_dst_ports": 20,
            "w5_dns_count": 0,
            "w5_dns_mean_bytes": 0,
        },
        {
            "w5_distinct_dst_ports": 0,
            "w5_dns_count": 0,
            "w5_dns_mean_bytes": 0,
        },
    ])

    results = apply_rules(df)

    assert len(results) == 2
    assert "R-MANY-PORTS-5MIN" in results[0]
    assert results[1] == []


def test_h5_rules_predict_returns_binary_predictions():
    df = pd.DataFrame([
        {
            "w5_distinct_dst_ports": 20,
            "w5_dns_count": 0,
            "w5_dns_mean_bytes": 0,
        },
        {
            "w5_distinct_dst_ports": 0,
            "w5_dns_count": 0,
            "w5_dns_mean_bytes": 0,
        },
    ])

    assert rules_predict(df) == [1, 0]


def test_h5_fox_uses_development_only_row_split():
    df = load_feature_table(DATA_FILE)

    split = split_by_network(df)

    assert split.mode == "DEVELOPMENT_ONLY_ROW_SPLIT_NOT_FINAL_H6"
    assert len(split.train) > 0
    assert len(split.validation) > 0
    assert len(split.test) > 0


def test_h5_split_preserves_both_classes():
    df = load_feature_table(DATA_FILE)

    split = split_by_network(df)

    for partition in (split.train, split.validation, split.test):
        assert set(partition["y"].unique()) == {0, 1}


def test_h5_split_has_no_overlapping_rows():
    df = load_feature_table(DATA_FILE)

    split = split_by_network(df)

    train_ids = set(split.train["flow_id"])
    validation_ids = set(split.validation["flow_id"])
    test_ids = set(split.test["flow_id"])

    assert train_ids.isdisjoint(validation_ids)
    assert train_ids.isdisjoint(test_ids)
    assert validation_ids.isdisjoint(test_ids)


def test_h5_xy_returns_28_numeric_features():
    df = load_feature_table(DATA_FILE)

    split = split_by_network(df)
    X, y = _xy(split.train)

    assert X.shape[1] == 28
    assert len(X) == len(y)
    assert all(pd.api.types.is_numeric_dtype(dtype) for dtype in X.dtypes)
    assert set(y.unique()) == {0, 1}


def test_h5_split_is_reproducible():
    df = load_feature_table(DATA_FILE)

    first = split_by_network(df, seed=42)
    second = split_by_network(df, seed=42)

    assert first.train["flow_id"].tolist() == second.train["flow_id"].tolist()
    assert first.validation["flow_id"].tolist() == second.validation["flow_id"].tolist()
    assert first.test["flow_id"].tolist() == second.test["flow_id"].tolist()



class FakeMemory:
    def __init__(self):
        self.messages = []

    def read(self, message_type=None):
        if message_type is None:
            return self.messages.copy()

        return [
            message for message in self.messages
            if message["message_type"] == message_type
        ]

    def write(self, message):
        self.messages.append(message)


def create_test_h5_model(tmp_path):
    X = pd.DataFrame(
        np.random.RandomState(42).rand(100, 28),
        columns=H5_FEATURE_COLUMNS,
    )
    y = np.array([0, 1] * 50)

    model = RandomForestClassifier(
        n_estimators=10,
        random_state=42,
    )
    model.fit(X, y)

    bundle = {
        "model": model,
        "threshold": 0.0,
        "feature_columns": list(H5_FEATURE_COLUMNS),
        "model_version": "sentinelai-h5-0.2-rf-1.0",
    }

    model_path = tmp_path / "test_h5_model.joblib"
    joblib.dump(bundle, model_path)

    return model_path


def create_test_h5_flow():
    row = {
        column: 0.0 for column in H5_FEATURE_COLUMNS
    }

    row.update({
        "flow_id": "test-flow-001",
        "network": "fox",
        "event_end_ms": 1642500000000,
        "src_ip": "192.168.1.10",
        "dst_ip": "8.8.8.8",
        "dst_port": 443,
        "is_tcp": 1,
        "w5_distinct_dst_ports": 20,
        "w5_dns_count": 0,
        "w5_dns_mean_bytes": 0,
    })

    return pd.DataFrame([row])


def test_h5_agent_generates_valid_alert(tmp_path):
    model_path = create_test_h5_model(tmp_path)
    memory = FakeMemory()

    agent = DetectionAgent(
        model_path=model_path,
        memory=memory,
    )

    alerts = agent.run(create_test_h5_flow())

    assert len(alerts) == 1
    assert alerts[0]["message_type"] == "Alert"
    assert alerts[0]["producer"] == "detection_agent"
    assert alerts[0]["protocol"] == 6
    assert alerts[0]["src_port"] is None
    assert alerts[0]["first_seen"].endswith("Z")
    assert alerts[0]["last_seen"].endswith("Z")
    assert validate_message(alerts[0]) == []


def test_h5_agent_does_not_duplicate_alerts(tmp_path):
    model_path = create_test_h5_model(tmp_path)
    memory = FakeMemory()

    agent = DetectionAgent(
        model_path=model_path,
        memory=memory,
    )

    frame = create_test_h5_flow()

    first_run = agent.run(frame)
    second_run = agent.run(frame)

    assert len(first_run) == 1
    assert len(second_run) == 0
    assert len(memory.messages) == 1


def test_h5_agent_rejects_missing_features(tmp_path):
    model_path = create_test_h5_model(tmp_path)
    agent = DetectionAgent(
        model_path=model_path,
        memory=FakeMemory(),
    )

    frame = create_test_h5_flow().drop(
        columns=["c_bytes"]
    )

    import pytest

    with pytest.raises(ValueError, match="missing fields"):
        agent.run(frame)


def test_h5_agent_rejects_non_finite_features(tmp_path):
    model_path = create_test_h5_model(tmp_path)
    agent = DetectionAgent(
        model_path=model_path,
        memory=FakeMemory(),
    )

    frame = create_test_h5_flow()
    frame.loc[0, "c_bytes"] = np.nan

    import pytest

    with pytest.raises(ValueError, match="non-finite"):
        agent.run(frame)



