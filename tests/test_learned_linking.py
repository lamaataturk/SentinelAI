import numpy as np
import pandas as pd

from sentinelai.investigation.learned_linking import (LINK_FEATURES, LearnedLinker, candidate_pairs, load_linker,
                                                      pair_features)


class _Const:
    """Stand-in model: probability depends only on whether the pair shares a host."""
    def predict_proba(self, x):
        same_host = x[:, LINK_FEATURES.index("same_host")]
        p = np.where(same_host > 0, 0.95, 0.2)
        return np.c_[1 - p, p]


def _prof():
    rows = [  # group 0 and 1 share host 10.0.0.1; group 2 shares only a busy DNS server; group 3 is days later
        (0, 0, 60, "10.0.0.1", {"host:10.0.0.1", "ip:10.0.0.53"}),
        (1, 600, 700, "10.0.0.1", {"host:10.0.0.1"}),
        (2, 800, 900, "10.0.0.9", {"host:10.0.0.9", "ip:10.0.0.53"}),
        (3, 10 * 86400, 10 * 86400 + 5, "10.0.0.1", {"host:10.0.0.1"}),
    ]
    return pd.DataFrame([{
        "group_id": g, "first_ts": f, "last_ts": l, "host": h, "ents": e, "routine": False, "short": "DET-RF",
        "count": 3, "rf_mean": 0.5, "rf_max": 0.6, "ports_rule": 0.0, "dns_rule": 0.0, "rf_only": 1.0,
        "stage": np.nan, "baseline_persistent": False, "first_alert": f"a{g}"} for g, f, l, h, e in rows])


def test_candidates_need_a_shared_entity_inside_the_window():
    pairs = candidate_pairs(_prof(), window_s=3600)
    got = {(int(a), int(b)) for a, b in zip(pairs["a"], pairs["b"])}
    assert got == {(0, 1), (0, 2)}            # group 3 is outside the window; 1-2 share nothing
    assert list(pair_features(_prof(), pairs).columns) == LINK_FEATURES


def test_link_uses_threshold_and_keeps_why(tmp_path):
    linker = LearnedLinker(model=_Const(), threshold=0.5, window_s=3600)
    groups, links = linker.link(_prof())
    inc = dict(zip(groups["group_id"], groups["incident_id"]))
    assert inc[0] == inc[1] and inc[2] != inc[0] and inc[3] != inc[0]
    assert len(links) == 1 and links.iloc[0]["shared_entity"] == "host:10.0.0.1"
    assert links.iloc[0]["strength"] == "strong" and links.iloc[0]["probability"] == 0.95
    path = linker.save(tmp_path / "l.joblib")
    assert load_linker(path).threshold == 0.5
