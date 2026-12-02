"""M-3 check: leave-one-network-out (LONO) model selection on the non-test networks only.

    python scripts/lono_model_selection.py --data data/processed

The H-6 tuning uses one validation network (santos), and repeated seeds showed that
this is an unstable basis for choosing a model. This script repeats the choice over
three folds: each of russellmitchell, shaw and santos is held out once while the
model is trained on the other two. The five H-6 test networks are never read.

Candidates change one setting of the deployed configuration at a time (plus the IP
inputs), so every difference has a reason that can be named. For each candidate the
decision threshold is chosen on the pooled held-out predictions of all folds
(0.02-0.08 step 0.02, then 0.10-0.90 step 0.05; best mean F1 over the folds), and the per-fold metrics at that
threshold are reported. Decision rule, fixed before running: a candidate replaces the
deployed configuration only if its mean F1 exceeds the baseline's by more than the
baseline's fold standard deviation AND it is not worse than the baseline on any fold.

Writes outputs/lono/lono_results.csv and lono_decision.json.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.contracts.features import IP_MODEL_FEATURES  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP, load_feature_tables  # noqa: E402
from sentinelai.detection.evaluation import evaluate_predictions  # noqa: E402
from sentinelai.detection.training import N_ESTIMATORS, SEED  # noqa: E402

# 0.02-0.90: a first run with 0.10-0.90 chose 0.10 for every candidate (grid edge).
THRESHOLDS = np.round(np.concatenate([np.arange(0.02, 0.10, 0.02), np.arange(0.10, 0.91, 0.05)]), 2)
NO_IP = list(FEATURE_COLUMNS_WITHOUT_IP)
WITH_IP = NO_IP + list(IP_MODEL_FEATURES)
# The deployed configuration (H-6 tuning on santos, docs/specs/2_detection_agent.md).
BASE = {"columns": "no_ip", "max_depth": None, "min_samples_leaf": 3, "class_weight": "balanced",
        "max_features": "sqrt"}
CANDIDATES = {
    "deployed (no IP, leaf 3, balanced)": {},
    "IP inputs on": {"columns": "with_ip"},
    "min_samples_leaf 1": {"min_samples_leaf": 1},
    "min_samples_leaf 10": {"min_samples_leaf": 10},
    "max_depth 16": {"max_depth": 16},
    "class_weight balanced_subsample": {"class_weight": "balanced_subsample"},
    "class_weight none": {"class_weight": None},
    "max_features 0.5": {"max_features": 0.5},
}


def non_test_networks() -> list[str]:
    return sorted(NETWORK_SPLIT["train"] + NETWORK_SPLIT["validation"])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "lono")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)

    networks = non_test_networks()
    frame = load_feature_tables([args.data / f"features_{n}.csv.gz" for n in networks])
    assert set(frame["network"]) == set(networks), "a test network was loaded"
    y_all = frame["label"].to_numpy()
    net_all = frame["network"].astype(str).to_numpy()

    rows = []
    for name, change in CANDIDATES.items():
        cfg = {**BASE, **change}
        columns = WITH_IP if cfg["columns"] == "with_ip" else NO_IP
        X_all = frame[columns].to_numpy(dtype=float)
        pooled_p, pooled_y, fold_of = [], [], []
        started = time.perf_counter()
        for held_out in networks:
            train, test = net_all != held_out, net_all == held_out
            model = RandomForestClassifier(
                n_estimators=N_ESTIMATORS, class_weight=cfg["class_weight"], max_depth=cfg["max_depth"],
                min_samples_leaf=cfg["min_samples_leaf"], max_features=cfg["max_features"],
                random_state=SEED, n_jobs=-1).fit(X_all[train], y_all[train])
            p = model.predict_proba(X_all[test])[:, list(model.classes_).index(1)]
            pooled_p.append(p)
            pooled_y.append(y_all[test])
            fold_of += [held_out] * int(test.sum())
        p, y, fold_of = np.concatenate(pooled_p), np.concatenate(pooled_y), np.array(fold_of)

        best = None
        for t in THRESHOLDS:
            f1s = [evaluate_predictions(y[fold_of == n], (p[fold_of == n] >= t).astype(int))["f1"] for n in networks]
            if best is None or np.mean(f1s) > np.mean(best[1]):
                best = (float(t), f1s)
        t, f1s = best
        per_fold = {n: evaluate_predictions(y[fold_of == n], (p[fold_of == n] >= t).astype(int)) for n in networks}
        rows.append({"candidate": name, "config": json.dumps(cfg), "threshold": t,
                     "mean_f1": float(np.mean(f1s)), "std_f1": float(np.std(f1s)),
                     **{f"f1_{n}": per_fold[n]["f1"] for n in networks},
                     **{f"precision_{n}": per_fold[n]["precision"] for n in networks},
                     **{f"recall_{n}": per_fold[n]["recall"] for n in networks},
                     **{f"fpr_{n}": per_fold[n]["false_positive_rate"] for n in networks},
                     "seconds": round(time.perf_counter() - started, 1)})
        print(f"{name:36s} t={t:.2f} mean F1={np.mean(f1s):.3f} ± {np.std(f1s):.3f} "
              + " ".join(f"{n}={f:.3f}" for n, f in zip(networks, f1s)), flush=True)

    table = pd.DataFrame(rows)
    table.to_csv(args.out / "lono_results.csv", index=False)

    base = table.iloc[0]
    margin = base["std_f1"]
    winners = []
    for _, r in table.iloc[1:].iterrows():
        better = r["mean_f1"] > base["mean_f1"] + margin
        never_worse = all(r[f"f1_{n}"] >= base[f"f1_{n}"] for n in networks)
        if better and never_worse:
            winners.append((r["mean_f1"], r["candidate"]))
    decision = {
        "networks": networks, "test_networks_read": False, "rule": "mean F1 > baseline mean + baseline std, "
        "and no fold worse than baseline", "baseline": base["candidate"], "baseline_mean_f1": base["mean_f1"],
        "baseline_std_f1": base["std_f1"], "replacement": max(winners)[1] if winners else None,
    }
    (args.out / "lono_decision.json").write_text(json.dumps(decision, indent=2) + "\n")
    print(json.dumps(decision, indent=2))


if __name__ == "__main__":
    main()
