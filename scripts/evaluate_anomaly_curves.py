"""ROC and precision-recall points of the Investigation Agent's label-free host-window model.

    python scripts/evaluate_anomaly_curves.py --data data/processed --out outputs/fusion

Refits the Phase 2 window scorers (scripts/research_robust_baselines.py: 12 features, 15-minute
windows that do not overlap) on the two training networks without labels: Local Outlier Factor, the one in
use, and Isolation Forest, the alternative. Nothing is tuned or chosen here. A window counts as an
attack window when at least one of its flows is labelled as an attack. The marked operating point uses
the threshold chosen on santos, as in the project. Labels are read only to evaluate.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score, roc_curve

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT, ROOT / "scripts"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from research_robust_baselines import best_threshold, load, prf, window_labels  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation import behavior as B  # noqa: E402

MODELS = {"Local Outlier Factor": B.LocalDensity, "Isolation Forest": B.IForest}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "fusion")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)

    def windows(networks):
        frame = load(args.data, networks)
        w, index = B.host_windows(frame)
        return w, window_labels(frame, index, len(w))[0]

    train, _ = windows(NETWORK_SPLIT["train"])
    santos, y_santos = windows(NETWORK_SPLIT["validation"])
    tests = {n: windows([n]) for n in NETWORK_SPLIT["test"]}
    roc, pr, auc = [], [], []
    for name, make in MODELS.items():
        model = make(min_rows=50).fit(B.window_matrix(train))
        threshold = best_threshold(y_santos, model.score(B.window_matrix(santos)))
        scores = {n: (y, model.score(B.window_matrix(w))) for n, (w, y) in tests.items()}
        scores = {"ALL TEST": tuple(np.concatenate(v) for v in zip(*scores.values())), **scores}
        for scope, (y, s) in scores.items():
            fpr, tpr, _ = roc_curve(y, s)
            precision, recall, _ = precision_recall_curve(y, s)
            roc.append(pd.DataFrame({"model": name, "scope": scope, "fpr": fpr, "tpr": tpr}))
            pr.append(pd.DataFrame({"model": name, "scope": scope, "recall": recall, "precision": precision}))
            auc.append({"model": name, "scope": scope, "windows": len(y), "attack_windows": int(y.sum()),
                        "roc_auc": roc_auc_score(y, s), "pr_auc": average_precision_score(y, s),
                        "santos_threshold": threshold, **prf(y, (s >= threshold).astype(int))})
    pd.concat(roc).to_csv(args.out / "anomaly_roc_points.csv", index=False)
    pd.concat(pr).to_csv(args.out / "anomaly_pr_points.csv", index=False)
    table = pd.DataFrame(auc)
    table.to_csv(args.out / "anomaly_auc.csv", index=False)
    print(table.round(3).to_string(index=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
