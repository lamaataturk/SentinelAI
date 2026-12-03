"""Is the LOF result a lucky subsample? Refit the flow-level and window-level LOF with other
seeds and subsample sizes; score santos (validation) only. Test networks are not read.

    python scripts/research_lof_stability.py

Writes outputs/research/baselines/lof_stability.csv.
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import research_robust_baselines as R  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation import behavior as B  # noqa: E402


def main():
    data = ROOT / "data" / "processed"
    train, valid = R.load(data, NETWORK_SPLIT["train"]), R.load(data, NETWORK_SPLIT["validation"])
    Xtr, Xva = B.flow_matrix(train), B.flow_matrix(valid)
    gtr, gva = R.strata(train, "service"), R.strata(valid, "service")
    yva = valid["label"].to_numpy()
    wtr, _ = B.host_windows(train)
    wva, idx = B.host_windows(valid)
    ywva, _ = R.window_labels(valid, idx, len(wva))
    rows = []
    for seed in (42, 1, 2):
        B.SEED = seed
        for max_rows in (10000, 20000, 50000):
            m = B.LocalDensity(max_rows=max_rows).fit(Xtr, gtr)
            s = m.score(Xva, gva)
            t = R.best_threshold(yva, s)
            rows.append({"unit": "flow", "seed": seed, "max_rows": max_rows, **R.ranked(yva, s),
                         "f1": R.prf(yva, (s >= t).astype(int))["f1"]})
            print(rows[-1], flush=True)
        for k in (20, 35, 60):
            m = B.LocalDensity(min_rows=50, n_neighbors=k).fit(B.window_matrix(wtr))
            s = m.score(B.window_matrix(wva))
            t = R.best_threshold(ywva, s)
            rows.append({"unit": "window", "seed": seed, "n_neighbors": k, **R.ranked(ywva, s),
                         "f1": R.prf(ywva, (s >= t).astype(int))["f1"]})
            print(rows[-1], flush=True)
    B.SEED = 42
    pd.DataFrame(rows).to_csv(ROOT / "outputs" / "research" / "baselines" / "lof_stability.csv", index=False)


if __name__ == "__main__":
    main()
