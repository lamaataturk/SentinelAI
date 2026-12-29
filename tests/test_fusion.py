"""Weighted voting and stacking of the Random Forest with the rules (opt-in alert policy)."""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.dummy import DummyClassifier
from sklearn.metrics import f1_score, fbeta_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import evaluate_fusion  # noqa: E402
from sentinelai.contracts.features import model_input_columns  # noqa: E402
from sentinelai.detection.agent import DetectionAgent  # noqa: E402
from sentinelai.detection.evaluation import evaluate_predictions, weighted_scores  # noqa: E402
from sentinelai.detection.fusion import RULE_IDS, FusionModel, load_fusion_model  # noqa: E402
from sentinelai.detection.rules import rule_thresholds  # noqa: E402
from sentinelai.detection.training import save_model_bundle  # noqa: E402

PORTS, VOLUME, SIZE = RULE_IDS
RULES = np.array([[0, 0, 0], [1, 0, 0], [0, 0, 1], [1, 0, 1]])


def test_majority_needs_more_than_half_of_the_weight():
    m = FusionModel("majority", 0.5, {PORTS: 0.3, VOLUME: 0.0, SIZE: 0.2}, threshold=0.5, rf_threshold=0.4)
    p = np.array([0.9, 0.9, 0.1, 0.1])
    assert m.score(p, RULES) == pytest.approx([0.5, 0.8, 0.2, 0.5])
    assert m.predict(p, RULES).tolist() == [False, True, False, False]        # exactly half is not a majority


def test_soft_vote_weighs_the_score_against_any_rule():
    m = FusionModel("vote", 0.8, {"any": 0.2}, threshold=0.4)
    p = np.array([0.5, 0.25, 0.2, 0.0])
    assert m.score(p, RULES) == pytest.approx([0.4, 0.4, 0.36, 0.2])           # two rules count once
    assert m.predict(p, RULES).tolist() == [True, True, False, False]


def test_stacking_is_a_logistic_regression():
    m = FusionModel("stacking", 4.0, {PORTS: 2.0, VOLUME: 0.0, SIZE: -1.0}, threshold=0.5, intercept=-2.0)
    z = np.array([4 * 0.5 - 2, 4 * 0 - 2 + 2, 4 * 1 - 2 - 1, -2 + 2 - 1])
    assert m.score([0.5, 0.0, 1.0, 0.0], RULES) == pytest.approx(1 / (1 + np.exp(-z)))


@pytest.mark.parametrize("change", [
    {"method": "or"}, {"threshold": 1.2}, {"rf_weight": float("nan")}, {"rf_weight": -1.0},
    {"rule_weights": {"any": 1.0}}, {"rf_threshold": None}])
def test_invalid_models_are_refused(change):
    good = dict(method="majority", rf_weight=1.0, rule_weights=dict.fromkeys(RULE_IDS, 1.0), threshold=0.5, rf_threshold=0.4)
    FusionModel(**good)
    with pytest.raises(ValueError):
        FusionModel(**{**good, **change})


def test_weighted_scores_match_scikit_learn():
    rng = np.random.default_rng(0)
    y, pred = rng.integers(0, 2, 500), rng.integers(0, 2, 500)
    m = evaluate_predictions(y, pred)
    s = weighted_scores(m["tn"], m["fp"], m["fn"], m["tp"])
    assert s == pytest.approx({"f2": fbeta_score(y, pred, beta=2), "f0_5": fbeta_score(y, pred, beta=0.5),
                               "f1_weighted": f1_score(y, pred, average="weighted")})
    assert set(weighted_scores(0, 0, 0, 0).values()) == {0.0}


def test_f1_on_the_threshold_grid_matches_direct_scoring():
    rng = np.random.default_rng(1)
    y, s = rng.integers(0, 2, 400), np.round(rng.random(400), 2)               # many scores exactly on the grid
    direct = [evaluate_predictions(y, (s >= t).astype(int))["f1"] for t in evaluate_fusion.GRID]
    assert evaluate_fusion.f1_on_grid(y, s) == pytest.approx(direct)


def test_committed_models_load_and_name_the_networks_they_were_tuned_on():
    files = sorted((ROOT / "configs" / "fusion").glob("*.json"))
    assert [f.stem for f in files] == ["majority", "stacking", "vote"]
    for f in files:
        m = load_fusion_model(f)
        assert m.method == f.stem
        assert set(m.provenance["tuned_on"]) == {"russellmitchell", "shaw", "santos"}      # no test network
        assert m.provenance["rule_thresholds"] == rule_thresholds()


def _agent(tmp_path, fusion: FusionModel | None, **kwargs):
    columns = model_input_columns()
    model = DummyClassifier(strategy="prior").fit(np.zeros((10, len(columns))), [1] * 3 + [0] * 7)      # always 0.3
    bundle = tmp_path / "m.joblib"
    save_model_bundle(model, {"threshold": 0.4}, bundle, columns=columns, rule_thresholds=rule_thresholds())
    if fusion is not None:
        fusion.save(tmp_path / "fusion.json")
        kwargs["fusion_model_path"] = tmp_path / "fusion.json"
    return DetectionAgent(bundle, tmp_path / "a.db", **kwargs)


def _flows():
    features = pd.read_csv(ROOT / "fixtures" / "features_sample.csv").head(4).drop(columns=["label", "label_raw"], errors="ignore")
    features["win5_distinct_dst_ports"] = [1, 50, 1, 50]
    features["win5_dns_count"], features["win5_dns_avg_bytes"] = 0, 0.0
    return features


def test_agent_uses_the_fusion_and_keeps_the_rule_as_the_reason(tmp_path):
    needs_rule = FusionModel("vote", 0.5, {"any": 0.5}, threshold=0.5)          # 0.15 without a rule, 0.65 with one
    agent = _agent(tmp_path, needs_rule, decision_policy="fusion")
    alerts = agent.run(_flows())
    assert [a["rule_hits"] for a in alerts] == [[PORTS], [PORTS]] and {a["detector"] for a in alerts} == {"rules"}


def test_a_flow_flagged_by_the_score_alone_is_an_rf_alert(tmp_path):
    low = FusionModel("vote", 1.0, {"any": 0.0}, threshold=0.25)                # under the forest's own 0.4
    alerts = _agent(tmp_path, low, decision_policy="fusion").run(_flows())
    assert [a["detector"] for a in alerts] == ["rf", "rules", "rf", "rules"]
    assert all(a["rf_score"] == pytest.approx(0.3) for a in alerts)


def test_fusion_policy_is_explicit_and_checks_its_rule_thresholds(tmp_path):
    m = FusionModel("vote", 0.5, {"any": 0.5}, threshold=0.5)
    with pytest.raises(ValueError, match="needs fusion_model_path"):
        _agent(tmp_path, None, decision_policy="fusion")
    with pytest.raises(ValueError, match="only used with"):
        _agent(tmp_path, m)
    other = FusionModel("vote", 0.5, {"any": 0.5}, 0.5, provenance={"rule_thresholds": {**rule_thresholds(), PORTS: 99.0}})
    with pytest.raises(ValueError, match="other rule thresholds"):
        _agent(tmp_path, other, decision_policy="fusion")
    (tmp_path / "bad.json").write_text(json.dumps({"version": "x"}))
    with pytest.raises(ValueError):
        load_fusion_model(tmp_path / "bad.json")
