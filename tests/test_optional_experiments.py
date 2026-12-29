"""Multi-class grouping and past-only time-series features (offline experiments, not used by the agents)."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from evaluate_multiclass import CLASSES, attack_score, to_classes  # noqa: E402
from evaluate_time_series_features import LAST, NO_HISTORY, TIME_FEATURES, add_time_series  # noqa: E402


def _flows(n=400, seed=0):
    rng = np.random.default_rng(seed)
    return pd.DataFrame({"src_ip": rng.choice(["a", "b", "c"], n), "t": np.round(np.sort(rng.random(n) * 9000), 0),
                         "bytes": rng.integers(40, 5000, n)})          # whole seconds: many flows start together


def _slow(df, i):
    """The definition, one flow at a time."""
    row = df.iloc[i]
    past = df[(df["src_ip"] == row["src_ip"]) & (df["t"] < row["t"])]
    if past.empty:
        return [NO_HISTORY, NO_HISTORY, 0, 0, 0, 0, 0]
    last = past.tail(LAST)
    gaps = np.diff(last["t"])
    one, five, hour = (int((past["t"] >= row["t"] - w).sum()) for w in (60, 300, 3600))
    return [row["t"] - past["t"].iloc[-1], gaps.mean() if len(gaps) else NO_HISTORY, gaps.std() if len(gaps) else 0,
            one, hour, 12 * five / hour if hour else 0, last["bytes"].mean()]


def test_time_series_features_match_a_slow_count():
    df = _flows()
    fast = add_time_series(df)
    assert list(fast.columns) == TIME_FEATURES
    slow = np.array([_slow(df, i) for i in range(len(df))], dtype=float)
    # the order of flows that start in the same second is free, so bytes are compared where it cannot matter
    assert fast.to_numpy()[:, :6] == pytest.approx(slow[:, :6], abs=1e-3)
    unique = df.drop_duplicates(["src_ip", "t"]).reset_index(drop=True)
    assert add_time_series(unique).to_numpy() == pytest.approx(
        np.array([_slow(unique, i) for i in range(len(unique))], dtype=float), abs=1e-3)


def test_time_series_features_never_use_the_present_or_the_future():
    df = _flows()
    cut = df["t"].iloc[200]
    changed = df.copy()
    changed.loc[changed["t"] >= cut, "bytes"] = 10**9
    before = (df["t"] <= cut).to_numpy()
    pd.testing.assert_frame_equal(add_time_series(df)[before], add_time_series(changed)[before])
    pd.testing.assert_frame_equal(add_time_series(df)[before], add_time_series(df[before]))


def test_attack_labels_are_grouped_into_classes():
    raw = ["benign DNS", "service_scan", "dirb_scan", "online_cracking", "data exfiltration", "check_id"]
    assert [CLASSES[c] for c in to_classes(raw, [0, 1, 1, 1, 1, 1])] == CLASSES
    assert attack_score(np.array([[0.7, 0.2, 0.1]]), [0, 1, 4]) == pytest.approx([0.3])
