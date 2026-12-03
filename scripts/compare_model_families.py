"""Model family comparison for the Detection Agent (M-3 follow-up, 3 Dec 2026).

    python scripts/compare_model_families.py --data data/processed

Selection uses the non-test networks only, by leave-one-network-out (LONO): each of
russellmitchell, shaw and santos is held out once while the model is fitted on the other
two. Candidates use the deployed 11 features (no IP inputs) and the same seed:

* Random Forest, deployed configuration (baseline)
* Extra Trees (more random splits; often generalises differently)
* Histogram gradient boosting (scikit-learn's boosted trees; xgboost/lightgbm are not
  installed and are not added)
* Random Forest with isotonic calibration (same ranking, scores meant as frequencies)
* Logistic regression on standardised features (a simple linear floor)
* Isolation Forest fitted on benign training flows (anomaly score, uses no attack labels)

Per fold: PR-AUC, ROC-AUC, and at one threshold chosen on the pooled held-out predictions
(best mean F1, same grid as lono_model_selection.py): F1, precision, recall, FPR. Also fit
time, scoring time per 100k flows and the pickled model size.

Decision rule, fixed before running (same as lono_model_selection.py): a candidate replaces
the baseline only if its mean F1 exceeds the baseline's by more than the baseline's fold
standard deviation AND it is not worse on any fold. The decision is written to disk BEFORE
the test networks are read. Then every candidate is fitted once on the H-6 training
networks, its threshold chosen on santos, and scored once on the five test networks; those
test numbers are reported for information and do not change the decision.

Writes outputs/model_families/{lono_results.csv, decision.json, test_results.csv,
test_per_network.csv, test_per_attack.csv}.
"""
from __future__ import annotations

import argparse
import json
import pickle
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import (ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest,
                              RandomForestClassifier)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP, load_feature_tables  # noqa: E402
from sentinelai.detection.evaluation import evaluate_predictions  # noqa: E402
from sentinelai.detection.training import N_ESTIMATORS, SEED  # noqa: E402

THRESHOLDS = np.round(np.concatenate([np.arange(0.02, 0.10, 0.02), np.arange(0.10, 0.91, 0.05)]), 2)
COLUMNS = list(FEATURE_COLUMNS_WITHOUT_IP)


class AnomalyModel:
    """Isolation Forest fitted on benign flows; score = anomaly rank in [0, 1] (higher = odder)."""

    def __init__(self):
        self.model = IsolationForest(n_estimators=100, random_state=SEED, n_jobs=-1)

    def fit(self, X, y, sample_weight=None):
        self.model.fit(X[y == 0])
        train = -self.model.score_samples(X[y == 0])
        self.low, self.high = np.percentile(train, 1), np.percentile(train, 99.9)
        return self

    def predict_proba(self, X):
        s = np.clip((-self.model.score_samples(X) - self.low) / (self.high - self.low), 0, 1)
        return np.column_stack([1 - s, s])


def candidates():
    rf = dict(n_estimators=N_ESTIMATORS, class_weight="balanced", max_depth=None, min_samples_leaf=3,
              max_features="sqrt", random_state=SEED, n_jobs=-1)
    return {
        "Random Forest (deployed)": (lambda: RandomForestClassifier(**rf), False),
        "Extra Trees": (lambda: ExtraTreesClassifier(**rf), False),
        "Histogram gradient boosting": (lambda: HistGradientBoostingClassifier(
            max_iter=200, learning_rate=0.1, random_state=SEED), True),
        "Random Forest + isotonic calibration": (lambda: CalibratedClassifierCV(
            RandomForestClassifier(**rf), method="isotonic", cv=3), False),
        "Logistic regression": (lambda: make_pipeline(StandardScaler(), LogisticRegression(
            class_weight="balanced", max_iter=1000)), False),
        "Isolation Forest (anomaly, no attack labels)": (AnomalyModel, False),
    }


def fit(make, weighted, X, y):
    model = make()
    if weighted:   # boosting has no class_weight here: weight the classes like 'balanced'
        model.fit(X, y, sample_weight=compute_sample_weight("balanced", y))
    else:
        model.fit(X, y)
    return model


def scores(model, X):
    return model.predict_proba(X)[:, 1]


def metrics(y, p, t):
    m = evaluate_predictions(y, (p >= t).astype(int))
    both = len(np.unique(y)) == 2
    return {**m, "pr_auc": float(average_precision_score(y, p)) if both else float("nan"),
            "roc_auc": float(roc_auc_score(y, p)) if both else float("nan")}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "model_families")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)

    non_test = sorted(NETWORK_SPLIT["train"] + NETWORK_SPLIT["validation"])
    frame = load_feature_tables([args.data / f"features_{n}.csv.gz" for n in non_test])
    assert set(frame["network"]) == set(non_test), "a test network was loaded"
    X_all, y_all = frame[COLUMNS].to_numpy(dtype=float), frame["label"].to_numpy()
    net_all = frame["network"].astype(str).to_numpy()

    # ---------------------------------------------------------------- LONO selection
    rows = []
    for name, (make, weighted) in candidates().items():
        pooled, fit_s, score_s = [], 0.0, 0.0
        for held in non_test:
            tr, te = net_all != held, net_all == held
            t0 = time.perf_counter(); model = fit(make, weighted, X_all[tr], y_all[tr]); fit_s += time.perf_counter() - t0
            t0 = time.perf_counter(); p = scores(model, X_all[te]); score_s += time.perf_counter() - t0
            pooled.append((held, y_all[te], p))
        best = max(THRESHOLDS, key=lambda t: np.mean([metrics(y, p, t)["f1"] for _, y, p in pooled]))
        per = {held: metrics(y, p, best) for held, y, p in pooled}
        f1s = [per[n]["f1"] for n in non_test]
        rows.append({"candidate": name, "threshold": float(best), "mean_f1": float(np.mean(f1s)),
                     "std_f1": float(np.std(f1s)),
                     "mean_pr_auc": float(np.mean([per[n]["pr_auc"] for n in non_test])),
                     "mean_roc_auc": float(np.mean([per[n]["roc_auc"] for n in non_test])),
                     **{f"{k}_{n}": per[n][k] for n in non_test
                        for k in ("f1", "precision", "recall", "false_positive_rate", "pr_auc")},
                     "fit_seconds_3_folds": round(fit_s, 1),
                     "score_seconds_per_100k": round(score_s / len(y_all) * 1e5, 3)})
        print(f"LONO {name:44s} t={best:.2f} F1={np.mean(f1s):.3f}±{np.std(f1s):.3f} "
              f"PR-AUC={rows[-1]['mean_pr_auc']:.3f} " + " ".join(f"{n}={f:.3f}" for n, f in zip(non_test, f1s)),
              flush=True)
    lono = pd.DataFrame(rows)
    lono.to_csv(args.out / "lono_results.csv", index=False)

    base = lono.iloc[0]
    winners = [(r["mean_f1"], r["candidate"]) for _, r in lono.iloc[1:].iterrows()
               if r["mean_f1"] > base["mean_f1"] + base["std_f1"]
               and all(r[f"f1_{n}"] >= base[f"f1_{n}"] for n in non_test)]
    decision = {"rule": "mean F1 > baseline mean + baseline std, and no fold worse than baseline",
                "selection_networks": non_test, "test_networks_read_before_decision": False,
                "baseline": base["candidate"], "baseline_mean_f1": float(base["mean_f1"]),
                "baseline_std_f1": float(base["std_f1"]),
                "replacement": max(winners)[1] if winners else None,
                "decided_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    (args.out / "decision.json").write_text(json.dumps(decision, indent=2) + "\n")
    print(json.dumps(decision, indent=2), flush=True)

    # ------------------------------------------- H-6 fit, santos threshold, test once
    train = load_feature_tables([args.data / f"features_{n}.csv.gz" for n in NETWORK_SPLIT["train"]])
    valid = load_feature_tables([args.data / f"features_{n}.csv.gz" for n in NETWORK_SPLIT["validation"]])
    test = load_feature_tables([args.data / f"features_{n}.csv.gz" for n in NETWORK_SPLIT["test"]])
    Xtr, ytr = train[COLUMNS].to_numpy(dtype=float), train["label"].to_numpy()
    Xva, yva = valid[COLUMNS].to_numpy(dtype=float), valid["label"].to_numpy()
    Xte, yte = test[COLUMNS].to_numpy(dtype=float), test["label"].to_numpy()
    nets, raw = test["network"].astype(str).to_numpy(), test["label_raw"].astype(str).to_numpy()

    test_rows, net_rows, attack_rows = [], [], []
    for name, (make, weighted) in candidates().items():
        t0 = time.perf_counter(); model = fit(make, weighted, Xtr, ytr); fit_s = time.perf_counter() - t0
        t = max(THRESHOLDS, key=lambda th: metrics(yva, scores(model, Xva), th)["f1"])
        t0 = time.perf_counter(); p = scores(model, Xte); score_s = time.perf_counter() - t0
        m = metrics(yte, p, t)
        size = len(pickle.dumps(model))
        test_rows.append({"candidate": name, "threshold_on_santos": float(t), **m,
                          "fit_seconds": round(fit_s, 1), "score_seconds_per_100k": round(score_s / len(yte) * 1e5, 3),
                          "model_mb": round(size / 1e6, 1),
                          "share_of_scores_at_1": float(np.mean(p >= 0.999)), "selected": name == (decision["replacement"] or base["candidate"])})
        for n in sorted(set(nets)):
            k = nets == n
            net_rows.append({"candidate": name, "network": n, **metrics(yte[k], p[k], t)})
        pred = p >= t
        for lab in sorted(set(raw[yte == 1])):
            k = (raw == lab) & (yte == 1)
            attack_rows.append({"candidate": name, "attack_label": lab, "flows": int(k.sum()),
                                "recall": float(pred[k].mean())})
        print(f"TEST {name:44s} t={t:.2f} P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
              f"FPR={m['false_positive_rate']:.3f} PR-AUC={m['pr_auc']:.3f} ROC-AUC={m['roc_auc']:.3f} "
              f"size={size / 1e6:.1f}MB", flush=True)
    pd.DataFrame(test_rows).to_csv(args.out / "test_results.csv", index=False)
    pd.DataFrame(net_rows).to_csv(args.out / "test_per_network.csv", index=False)
    pd.DataFrame(attack_rows).pivot(index="attack_label", columns="candidate", values="recall").to_csv(
        args.out / "test_per_attack.csv")
    print(f"written: {args.out}")


if __name__ == "__main__":
    main()
