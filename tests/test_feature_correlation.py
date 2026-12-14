"""scripts/feature_correlation.py: matrices, label correlation, sampling and output files."""
import json

import pandas as pd

from sentinelai.contracts.features import FLOW_FEATURES, WINDOW_FEATURES


def test_correlation_outputs_on_synthetic_flows(tmp_path):
    import feature_correlation
    out = tmp_path / "corr"
    assert feature_correlation.main(["--synthetic", "--out", str(out), "--sample", "3000"]) == 0
    for name in ("pearson.csv", "spearman.csv", "label_correlation.csv", "strong_pairs.csv", "pearson.png",
                 "spearman.png", "sample_info.json", "results.md"):
        assert (out / name).is_file(), name
    features = FLOW_FEATURES + WINDOW_FEATURES
    for name in ("pearson.csv", "spearman.csv"):
        m = pd.read_csv(out / name, index_col=0)
        assert list(m.index) == list(m.columns) == features + ["label"]
        assert (abs(m.values - m.values.T) < 1e-9).all()
        assert ((m.values.diagonal() - 1).__abs__() < 1e-9).all()
        assert (m.abs().values <= 1 + 1e-9).all()
    label = pd.read_csv(out / "label_correlation.csv")
    assert sorted(label["feature"]) == sorted(features) and label["abs_spearman_rank"].min() == 1
    info = json.loads((out / "sample_info.json").read_text())
    assert info["sample_size"] == 3000 and info["sampled"] and info["rows_read"] > 3000 and info["seed"] == 42
    assert "SYNTHETIC" in (out / "results.md").read_text()


def test_strong_pairs_include_constructed_correlations(tmp_path):
    import feature_correlation
    out = tmp_path / "corr"
    feature_correlation.main(["--synthetic", "--out", str(out), "--sample", "0", "--strong", "0.5"])
    pairs = pd.read_csv(out / "strong_pairs.csv")
    found = {frozenset(p) for p in zip(pairs["feature_a"], pairs["feature_b"])}
    assert frozenset({"bytes", "packets"}) in found
