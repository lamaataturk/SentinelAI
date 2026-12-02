"""M-1 to M-6: detection pipeline checks against the shared team contracts."""
import json
import tempfile
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from sentinelai.contracts.features import IP_MODEL_FEATURES
from sentinelai.contracts.messages import validate_bundle, validate_message
from sentinelai.detection.agent import DetectionAgent, load_model_bundle
from sentinelai.detection.data import (
    FEATURE_COLUMNS,
    FEATURE_COLUMNS_WITHOUT_IP,
    load_feature_tables,
)
from sentinelai.detection.evaluation import evaluate_predictions
from sentinelai.detection.rules import (RULE_DEFINITIONS, RULE_THRESHOLD_GRID, apply_rules, detect_rule_hits,
                                        rules_predict, tune_rule_thresholds)
from sentinelai.detection.training import save_model_bundle, split_by_network
from sentinelai.platform.shared_memory import SharedMemory

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ROOT / "fixtures" / "features_sample.csv"
O1_MAPPING = ROOT / "sentinelai" / "frameworks" / "technique_stage_mapping.json"


@pytest.fixture
def folder():
    with tempfile.TemporaryDirectory() as directory:
        yield Path(directory)


def per_network_files(folder, networks=("a", "b", "c")):
    """Write the fixture rows as Habiba-style features_<network>.csv.gz files."""
    base = pd.read_csv(FEATURES)
    for network in networks:
        part = base.copy()
        part["network"] = network
        part["flow_id"] = [f"f-{network}-{i:05d}" for i in range(len(part))]
        part.to_csv(folder / f"features_{network}.csv.gz", index=False)
    return folder


def tiny_model(folder, columns):
    df = load_feature_tables([FEATURES])
    model = RandomForestClassifier(n_estimators=10, random_state=0).fit(df[columns], df["label"])
    path = folder / "model.joblib"
    save_model_bundle(model, {"threshold": 0.5}, path, columns=columns)
    return path, df


def test_metrics_confusion_matrix():
    m = evaluate_predictions([0, 0, 1, 1], [0, 1, 1, 0])
    assert (m["tn"], m["fp"], m["fn"], m["tp"]) == (1, 1, 1, 1)
    assert m["f1"] == 0.5


@pytest.mark.parametrize("rule_id", sorted(RULE_DEFINITIONS))
def test_each_rule_fires_at_its_threshold(rule_id):
    rule = RULE_DEFINITIONS[rule_id]
    quiet = {definition["feature"]: 0 for definition in RULE_DEFINITIONS.values()}
    assert detect_rule_hits({**quiet, rule["feature"]: rule["threshold"]}) == [rule_id]
    assert detect_rule_hits({**quiet, rule["feature"]: rule["threshold"] - 1}) == []


def test_rule_ids_are_the_ones_o1_maps_to_techniques():
    rules = json.loads(O1_MAPPING.read_text(encoding="utf-8"))["rules"]
    mapped = {rule_id for rule in rules for rule_id in rule["detection_rule_ids"]}
    assert set(RULE_DEFINITIONS) == mapped


def test_loader_reads_habiba_per_network_files(folder):
    per_network_files(folder)
    combined = load_feature_tables([folder])
    assert sorted(combined["network"].unique()) == ["a", "b", "c"]
    assert set(FEATURE_COLUMNS) <= set(combined.columns)
    single = load_feature_tables([folder / "features_a.csv.gz"])
    assert len(single) * 3 == len(combined)


def test_network_split_follows_the_agreed_assignment(folder):
    df = load_feature_tables([per_network_files(folder)])
    split = split_by_network(df, networks={"train": ["a"], "validation": ["b"], "test": ["c"]})
    assert split.mode == "provided_network_split"
    parts = (split.train, split.validation, split.test)
    assert [sorted(set(part["network"])) for part in parts] == [["a"], ["b"], ["c"]]
    with pytest.raises(ValueError):
        split_by_network(df, networks={"train": ["a"], "validation": ["b"], "test": ["b"]})
    with pytest.raises(ValueError):
        split_by_network(df, networks={"train": ["a"], "validation": ["b"], "test": []})


def test_single_network_is_explicitly_development_only():
    df = load_feature_tables([FEATURES])
    assert split_by_network(df).mode.startswith("DEVELOPMENT_ONLY")


def test_agent_writes_contract_alerts_that_cite_their_flows(folder):
    model_path, df = tiny_model(folder, FEATURE_COLUMNS)
    memory = SharedMemory(folder / "messages.db")
    runtime = df.drop(columns=["label", "label_raw"])
    alerts = DetectionAgent(model_path, memory).run(runtime)
    assert alerts, "the fixture contains attack flows"
    flow_ids = set(df["flow_id"])
    for alert in alerts:
        assert validate_message(alert) == []
        assert alert["host_ip"] is None
        assert alert["detector"] in {"rf", "rules", "hybrid"}
        flows = [ref[len("flow:"):] for ref in alert["evidence_refs"] if ref.startswith("flow:")]
        assert flows and set(flows) <= flow_ids
    assert validate_bundle(memory.read("Alert"), flow_ids) == []
    assert DetectionAgent(model_path, memory).run(runtime) == []


def test_agent_rejects_non_finite_model_inputs(folder):
    model_path, df = tiny_model(folder, FEATURE_COLUMNS)
    runtime = df.drop(columns=["label", "label_raw"])
    runtime.loc[runtime.index[0], FEATURE_COLUMNS[0]] = float("nan")
    with pytest.raises(ValueError):
        DetectionAgent(model_path, SharedMemory(folder / "messages.db")).run(runtime)


def test_only_a_checked_model_bundle_is_loaded(folder):
    model_path, _ = tiny_model(folder, FEATURE_COLUMNS)
    assert load_model_bundle(model_path)["feature_columns"] == FEATURE_COLUMNS
    memory = SharedMemory(folder / "messages.db")
    with pytest.raises(ValueError):
        DetectionAgent(model_path, memory, threshold_override=1.5)

    wrong = folder / "wrong.joblib"
    joblib.dump({"threshold": 0.5}, wrong)
    with pytest.raises(ValueError):
        DetectionAgent(wrong, memory)
    bundle = joblib.load(model_path)
    joblib.dump({**bundle, "threshold": 2.0}, wrong)
    with pytest.raises(ValueError):
        DetectionAgent(wrong, memory)


def test_model_without_ip_inputs_is_recorded_as_such(folder):
    model_path, _ = tiny_model(folder, FEATURE_COLUMNS_WITHOUT_IP)
    bundle = joblib.load(model_path)
    assert bundle["feature_columns"] == FEATURE_COLUMNS_WITHOUT_IP
    assert bundle["use_ip_as_model_input"] is False
    assert not set(IP_MODEL_FEATURES) & set(bundle["feature_columns"])


def test_vectorised_rules_match_the_row_rule(folder):
    df = load_feature_tables([FEATURES])
    for thresholds in (None, {"R-MANY-PORTS-5MIN": 3, "R-DNS-VOLUME-HIGH": 2, "R-DNS-LARGE-QUERY": 75}):
        expected = [detect_rule_hits(row, thresholds) for _, row in df.iterrows()]
        assert apply_rules(df, thresholds) == expected
    with pytest.raises(ValueError, match="Unknown rule ID"):
        apply_rules(df, {"R-NOT-A-RULE": 1})


def test_rule_tuning_reads_only_the_data_it_is_given():
    df = load_feature_tables([FEATURES])
    best, table = tune_rule_thresholds(df)
    assert set(best) == set(RULE_DEFINITIONS)
    assert len(table) == np.prod([len(v) for v in RULE_THRESHOLD_GRID.values()])
    top = table.iloc[0]
    assert top["f1"] == table["f1"].max()
    # The chosen thresholds reproduce the reported validation score.
    predicted = rules_predict(df, best)
    assert evaluate_predictions(df["label"], predicted)["f1"] == pytest.approx(top["f1"])
    with pytest.raises(ValueError, match="label"):
        tune_rule_thresholds(df.drop(columns=["label"]))


def test_agent_uses_the_rule_thresholds_stored_with_the_model(folder):
    df = load_feature_tables([FEATURES])
    model = RandomForestClassifier(n_estimators=10, random_state=0).fit(df[FEATURE_COLUMNS], df["label"])
    runtime = df.drop(columns=["label", "label_raw"])
    never = {rule_id: 1e9 for rule_id in RULE_DEFINITIONS}
    path = folder / "tuned.joblib"
    save_model_bundle(model, {"threshold": 1.0}, path, rule_thresholds=never)
    assert load_model_bundle(path)["rule_thresholds"] == never
    alerts = DetectionAgent(path, SharedMemory(folder / "m.db")).run(runtime)
    assert all(a["rule_hits"] == [] for a in alerts)          # no rule can fire
    joblib.dump({**joblib.load(path), "rule_thresholds": {"R-UNKNOWN": 1}}, path)
    with pytest.raises(ValueError, match="Unknown rule ID"):
        load_model_bundle(path)
