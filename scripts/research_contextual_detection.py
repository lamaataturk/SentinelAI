"""Experiment: contextual second-stage detection vs the deployed alert policies.

    python scripts/research_contextual_detection.py --data data/processed --out outputs/research_context

Protocol (fixed before the validation network was scored; docs/research/agent_intelligence_upgrade.md):
1. Stage one = the deployed Random Forest recipe (50 trees, balanced, min_samples_leaf 3,
   threshold 0.40, no IP inputs) and the tuned rules (rules.RULE_THRESHOLDS).
2. Cross-fitted stage-one scores on the training networks: an RF trained on
   russellmitchell scores shaw and vice versa. Validation (santos) is scored by an RF
   trained on both training networks; test by an RF trained on train + santos, exactly
   as the deployed bundle is built.
3. The second stage (HistGradientBoosting, monotone in the RF score) is fitted on the
   cross-fitted training rows for each feature set in context.FEATURE_SETS.
4. On santos only: isotonic calibration and the threshold (max F1, then precision, then
   threshold; the same rule the RF threshold was chosen with). The decision file
   (primary feature set "full", its threshold, the adoption criterion) is written next.
5. The test networks are read once, after the decision file exists.

Labels are read only to fit and to score; context_features refuses them.
Writes only into --out, which must be new or empty.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.isotonic import IsotonicRegression  # noqa: E402
from sklearn.metrics import average_precision_score, brier_score_loss  # noqa: E402

from sentinelai.detection.context import (  # noqa: E402
    FEATURE_SETS, ContextModel, context_features,
)
from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP, load_feature_tables  # noqa: E402
from sentinelai.detection.evaluation import choose_threshold, evaluate_predictions  # noqa: E402
from sentinelai.detection.rules import RULE_THRESHOLDS, rule_thresholds, rules_predict  # noqa: E402

TRAIN = ["russellmitchell", "shaw"]
VALIDATION = ["santos"]
TEST = ["fox", "harrison", "wardbeck", "wheeler", "wilson"]
RF_PARAMS = dict(n_estimators=50, class_weight="balanced", max_depth=None, min_samples_leaf=3,
                 random_state=42, n_jobs=-1)
RF_THRESHOLD = 0.40
SEED = 42
CANDIDATES = np.round(np.arange(0.05, 0.96, 0.05), 2)
PRIMARY = "full"
ADOPTION_RULE = ("adopt as an opt-in alert policy if, on the test networks, F1 is above Hybrid OR's and "
                 "recall is at least RF-only recall minus 0.01; the default policy is never changed here")


def rf_scores(train: pd.DataFrame, score: pd.DataFrame) -> np.ndarray:
    model = RandomForestClassifier(**RF_PARAMS)
    model.fit(train[FEATURE_COLUMNS_WITHOUT_IP].to_numpy(float), train["label"].astype(int).to_numpy())
    return model.predict_proba(score[FEATURE_COLUMNS_WITHOUT_IP].to_numpy(float))[:, 1]


def stage_two(features: pd.DataFrame, y: np.ndarray, columns: list[str], seed=SEED):
    model = HistGradientBoostingClassifier(
        max_iter=200, learning_rate=0.1, max_leaf_nodes=31, min_samples_leaf=200,
        l2_regularization=1.0, early_stopping=False, random_state=seed,
        monotonic_cst=[1 if c == "rf_score" else 0 for c in columns])
    model.fit(features[columns].to_numpy(float), y)
    return model


def metrics(y, pred, prob=None) -> dict:
    m = evaluate_predictions(y, pred.astype(int))
    if prob is not None:
        m["pr_auc"] = float(average_precision_score(y, prob))
        m["brier"] = float(brier_score_loss(y, np.clip(prob, 0, 1)))
    return m


def ece(y, prob, bins=10) -> float:
    edges = np.linspace(0, 1, bins + 1)
    idx = np.clip(np.digitize(prob, edges) - 1, 0, bins - 1)
    total = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            total += m.mean() * abs(prob[m].mean() - y[m].mean())
    return float(total)


def runtime_view(df: pd.DataFrame) -> pd.DataFrame:
    return df.drop(columns=[c for c in ("label", "label_raw") if c in df.columns])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--cache", type=Path, default=None, help="optional pickle of the loaded feature tables")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "research_context")
    args = ap.parse_args(argv)
    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"{args.out} is not empty; choose a new folder (published results are never overwritten)")
    args.out.mkdir(parents=True, exist_ok=True)
    log = {"started": time.strftime("%Y-%m-%dT%H:%M:%S"), "rule_thresholds": RULE_THRESHOLDS,
           "rf_params": {k: v for k, v in RF_PARAMS.items() if k != "n_jobs"}, "rf_threshold": RF_THRESHOLD}
    t0 = time.perf_counter()

    if args.cache and args.cache.exists():
        df = pd.read_pickle(args.cache)
    else:
        df = load_feature_tables(sorted(args.data.glob("features_*.csv.gz")))
    net = df["network"].astype(str)
    parts = {n: df[net == n].reset_index(drop=True) for n in TRAIN + VALIDATION + TEST}
    rules = rule_thresholds()

    # ---- stage one, cross-fitted
    rm, sh = parts["russellmitchell"], parts["shaw"]
    train_rows = pd.concat([rm, sh], ignore_index=True)
    s_rm = rf_scores(sh, rm)
    s_sh = rf_scores(rm, sh)
    train_scores = np.concatenate([s_rm, s_sh])
    val = parts["santos"]
    s_val = rf_scores(train_rows, val)
    log["stage_one_s"] = round(time.perf_counter() - t0, 1)

    f_train = context_features(runtime_view(train_rows), train_scores, rf_threshold=RF_THRESHOLD, rule_thresholds=rules)
    f_val = context_features(runtime_view(val), s_val, rf_threshold=RF_THRESHOLD, rule_thresholds=rules)
    y_train = train_rows["label"].astype(int).to_numpy()
    y_val = val["label"].astype(int).to_numpy()

    # ---- stage two per feature set; calibration + threshold on santos only
    fitted, validation_rows = {}, []
    for name, cols in FEATURE_SETS.items():
        model = stage_two(f_train, y_train, cols)
        raw = model.predict_proba(f_val[cols].to_numpy(float))[:, 1]
        iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(raw, y_val)
        cal = iso.predict(raw)
        thr, table = choose_threshold(y_val, cal, CANDIDATES)
        fitted[name] = (model, iso, float(thr))
        validation_rows.append({"approach": f"context[{name}]", "threshold": float(thr),
                                **metrics(y_val, cal >= thr, cal)})
    val_rf = s_val >= RF_THRESHOLD
    val_rules = np.array(rules_predict(val, rules), bool)
    for label, pred, prob in [("RF-only", val_rf, s_val), ("Rules-only", val_rules, None),
                              ("Hybrid OR", val_rf | val_rules, None), ("Hybrid AND", val_rf & val_rules, None)]:
        validation_rows.append({"approach": label, **metrics(y_val, pred, prob)})
    # seed stability of the primary configuration on santos
    seeds = []
    for seed in (1, 2, 3):
        m2 = stage_two(f_train, y_train, FEATURE_SETS[PRIMARY], seed=seed)
        raw = m2.predict_proba(f_val[FEATURE_SETS[PRIMARY]].to_numpy(float))[:, 1]
        cal = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(raw, y_val).predict(raw)
        thr, _ = choose_threshold(y_val, cal, CANDIDATES)
        seeds.append({"seed": seed, "threshold": float(thr), **metrics(y_val, cal >= thr)})
    pd.DataFrame(validation_rows).to_csv(args.out / "validation_santos.csv", index=False)
    pd.DataFrame(seeds).to_csv(args.out / "validation_seed_stability.csv", index=False)

    model, iso, thr = fitted[PRIMARY]
    bundle = ContextModel(model=model, calibrator=iso, threshold=thr, feature_columns=FEATURE_SETS[PRIMARY],
                          rf_threshold=RF_THRESHOLD, rule_thresholds=rules,
                          provenance={"stage_two_trained_on": TRAIN, "stage_one_scores": "cross-fitted between training networks",
                                      "calibrated_and_thresholded_on": VALIDATION, "test_networks_unseen": TEST,
                                      "selection_rule": "max F1, then precision, then threshold (santos)"})
    bundle.save(args.out / "context_model.joblib")
    decision = {"written_before_test": True, "primary_feature_set": PRIMARY, "threshold": thr,
                "fingerprint": bundle.fingerprint(), "adoption_rule": ADOPTION_RULE,
                "validation": next(r for r in validation_rows if r["approach"] == f"context[{PRIMARY}]")}
    (args.out / "decision.json").write_text(json.dumps(decision, indent=2) + "\n")
    print("decision written:", json.dumps(decision["validation"], indent=None)[:300])

    # ---- test, read once
    test = pd.concat([parts[n] for n in TEST], ignore_index=True)
    s_test = rf_scores(pd.concat([train_rows, val], ignore_index=True), test)
    f_test = context_features(runtime_view(test), s_test, rf_threshold=RF_THRESHOLD, rule_thresholds=rules)
    y = test["label"].astype(int).to_numpy()
    rf_pred = s_test >= RF_THRESHOLD
    rule_pred = np.array(rules_predict(test, rules), bool)
    preds = {"RF-only": (rf_pred, s_test), "Rules-only": (rule_pred, None),
             "Hybrid OR (deployed alert policy)": (rf_pred | rule_pred, None),
             "Hybrid AND": (rf_pred & rule_pred, None)}
    probs = {}
    for name, (m2, iso2, thr2) in fitted.items():
        p = iso2.predict(m2.predict_proba(f_test[FEATURE_SETS[name]].to_numpy(float))[:, 1])
        probs[name] = p
        preds[f"context[{name}]"] = (p >= thr2, p)
    rows, per_net, per_type = [], [], []
    networks = test["network"].astype(str).to_numpy()
    raw_label = test["label_raw"].astype(str).to_numpy()
    for name, (pred, prob) in preds.items():
        row = {"approach": name, **metrics(y, pred, prob)}
        if prob is not None and name.startswith("context"):
            row["ece"] = ece(y, prob)
        rows.append(row)
        for n in TEST:
            m = networks == n
            per_net.append({"approach": name, "network": n, **metrics(y[m], pred[m])})
        for step in sorted(set(raw_label[y == 1])):
            m = (raw_label == step) & (y == 1)
            per_type.append({"approach": name, "attack_step": step, "flows": int(m.sum()),
                             "recall": float(pred[m].mean())})
    pd.DataFrame(rows).to_csv(args.out / "test_results.csv", index=False)
    pd.DataFrame(per_net).to_csv(args.out / "test_per_network.csv", index=False)
    pd.DataFrame(per_type).to_csv(args.out / "test_recall_per_attack_step.csv", index=False)

    # where the false positives went: by rule pattern, before and after
    fp_rows = []
    hyb = rf_pred | rule_pred
    ctx = preds[f"context[{PRIMARY}]"][0]
    for label, mask in [("rule-only alert (no RF)", rule_pred & ~rf_pred), ("RF-only alert", rf_pred & ~rule_pred),
                        ("RF and rule", rf_pred & rule_pred)]:
        fp_rows.append({"hybrid_or_group": label, "hybrid_fp": int((mask & hyb & (y == 0)).sum()),
                        "context_fp": int((mask & ctx & (y == 0)).sum()),
                        "hybrid_tp": int((mask & hyb & (y == 1)).sum()), "context_tp": int((mask & ctx & (y == 1)).sum())})
    fp_rows.append({"hybrid_or_group": "not alerted by Hybrid OR", "hybrid_fp": 0,
                    "context_fp": int((~hyb & ctx & (y == 0)).sum()), "hybrid_tp": 0,
                    "context_tp": int((~hyb & ctx & (y == 1)).sum())})
    pd.DataFrame(fp_rows).to_csv(args.out / "test_alert_groups.csv", index=False)

    # held-out scores for the downstream (incident-level) comparison: flow_id, network, rf, context
    pd.DataFrame({"flow_id": test["flow_id"].astype(str), "network": networks, "rf_score": s_test,
                  "context_score": probs[PRIMARY]}).to_pickle(args.out / "test_scores.pkl")

    adopted_row = next(r for r in rows if r["approach"] == f"context[{PRIMARY}]")
    hybrid_row = next(r for r in rows if r["approach"].startswith("Hybrid OR"))
    rf_row = next(r for r in rows if r["approach"] == "RF-only")
    verdict = bool(adopted_row["f1"] > hybrid_row["f1"] and adopted_row["recall"] >= rf_row["recall"] - 0.01)
    log.update({"seconds": round(time.perf_counter() - t0, 1), "verdict_meets_adoption_rule": verdict,
                "primary": adopted_row, "hybrid_or": hybrid_row, "rf_only": rf_row})
    (args.out / "summary.json").write_text(json.dumps(log, indent=2, default=float) + "\n")
    print(pd.DataFrame(rows)[["approach", "precision", "recall", "f1", "false_positive_rate", "fp", "tp"]].to_string(index=False))
    print("meets adoption rule:", verdict)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
