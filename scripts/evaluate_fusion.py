"""How should the Random Forest and the rules be combined? OR, AND, weighted voting or stacking.

    python scripts/evaluate_fusion.py --data data/processed --out outputs/fusion

Protocol (fixed before any network was scored):
1. Selection uses the three non-test networks only, leaving one network out. For each held-out
   network, everything (RF, rule thresholds, weights, thresholds) is fitted on the other two. The
   fusion is tuned on scores from an RF that did not see the network it scores, never on in-sample
   scores. (Corrected after the first run: that run used the deployed rule thresholds, which were
   tuned on all three networks and so favoured the rules in every fold.)
2. Every method gets the same tuning: the parameters with the best mean F1 over the tuning networks.
3. Rule: choose the method with the highest mean F1 over the held-out networks, among those that beat
   OR on the mean and are not more than 0.01 below OR on any held-out network. Within 0.005 the
   simpler method wins (majority, then vote, then stacking). decision.json is written before the
   test networks are read.
4. The five test networks are then scored with the deployed forest. They were already read in earlier
   experiments of this project, so they are held out from this choice but not "never seen".

Also written: training and validation confusion matrices next to the test ones, F2 / F0.5 /
weighted F1, and the ROC and precision-recall points used by scripts/plot_evaluation_figures.py.
Labels are read here only; no agent reads them.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score, roc_curve

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP, load_feature_table  # noqa: E402
from sentinelai.detection.evaluation import evaluate_predictions, weighted_scores  # noqa: E402
from sentinelai.detection.fusion import RULE_IDS, FusionModel  # noqa: E402
from sentinelai.detection.rules import _rule_matrix, rule_thresholds, tune_rule_thresholds  # noqa: E402
from sentinelai.detection.training import N_ESTIMATORS, SEED, save_model_bundle  # noqa: E402

NON_TEST = ("russellmitchell", "shaw", "santos")
DEPLOYED = {"max_depth": None, "min_samples_leaf": 3, "threshold": 0.40}     # docs/specs/2_detection_agent.md
PUBLISHED_TEST = {"tp": 337422, "fp": 86639, "fn": 28388, "tn": 1893101}      # RF-only, same document
GRID = np.round(np.arange(0.01, 1.0, 0.01), 2)
VOTE_WEIGHTS = np.round(np.arange(0.05, 1.0, 0.05), 2)
SIMPLER_FIRST = ("AND", "Weighted majority vote", "Weighted soft vote", "Stacking")


def load(data: Path, network: str) -> dict:
    df = load_feature_table(data / f"features_{network}.csv.gz")
    return {"X": df[FEATURE_COLUMNS_WITHOUT_IP].astype(float), "y": df["label"].astype(int).to_numpy(),
            "R": _rule_matrix(df), "network": network, "raw": df["label_raw"].astype(str).to_numpy()}


def forest(parts: list[dict]) -> RandomForestClassifier:
    model = RandomForestClassifier(n_estimators=N_ESTIMATORS, class_weight="balanced", n_jobs=-1, random_state=SEED,
                                   max_depth=DEPLOYED["max_depth"], min_samples_leaf=DEPLOYED["min_samples_leaf"])
    return model.fit(pd.concat([d["X"] for d in parts], ignore_index=True), np.concatenate([d["y"] for d in parts]))


def proba(model, X) -> np.ndarray:
    return model.predict_proba(X)[:, list(model.classes_).index(1)]


def fold_rules(parts: list[dict]) -> dict:
    """Rule thresholds tuned on these networks only, with the project's own tuning function."""
    frame = pd.concat([d["X"].assign(label=d["y"], network=d["network"]) for d in parts], ignore_index=True)
    return tune_rule_thresholds(frame, by_network=True)[0]


def f1_on_grid(y, s) -> np.ndarray:
    """F1 of "s >= t" for every t in GRID."""
    k = np.searchsorted(GRID, s, side="right")                      # how many thresholds this score reaches
    tp = np.bincount(k[y == 1], minlength=len(GRID) + 1)[::-1].cumsum()[::-1][1:]
    fp = np.bincount(k[y == 0], minlength=len(GRID) + 1)[::-1].cumsum()[::-1][1:]
    return 2 * tp / np.maximum(tp + fp + (y == 1).sum(), 1)


def f1(y, pred) -> float:
    return evaluate_predictions(y, np.asarray(pred).astype(int))["f1"]


def best(tuning, score) -> tuple[float, float]:
    """(threshold, mean F1) of a scoring function over the tuning networks; ties take the higher threshold."""
    mean = np.mean([f1_on_grid(d["y"], score(d)) for d in tuning], axis=0)
    i = len(mean) - 1 - int(np.argmax(mean[::-1]))
    return float(GRID[i]), float(mean[i])


def tune(tuning: list[dict]) -> dict:
    """Every method tuned on networks whose scores d["p"] are out of sample. name -> (predict, settings)."""
    any_rule = {id(d): d["R"].any(axis=1) for d in tuning}
    t_rf, f_rf = best(tuning, lambda d: d["p"])
    t_or, _ = best(tuning, lambda d: np.where(any_rule[id(d)], 1.0, d["p"]))
    t_and, _ = best(tuning, lambda d: np.where(any_rule[id(d)], d["p"], 0.0))

    # weight of a voter = its own mean F1 on the tuning networks
    rule_w = {r: float(np.mean([f1(d["y"], d["R"][:, i]) for d in tuning])) for i, r in enumerate(RULE_IDS)}
    majority = FusionModel("majority", f_rf, rule_w, threshold=0.5, rf_threshold=t_rf)

    options = []
    for w in VOTE_WEIGHTS:
        # scored by the same function that is applied later, so ties at the threshold agree
        candidate = FusionModel("vote", float(w), {"any": round(1 - float(w), 2)}, threshold=0.5)
        t, f = best(tuning, lambda d: candidate.score(d["p"], d["R"]))
        options.append((round(f, 6), float(w), t))
    _, w, t = max(options)
    vote = FusionModel("vote", w, {"any": round(1 - w, 2)}, threshold=t)

    Z = np.vstack([np.column_stack([d["p"], d["R"].astype(float)]) for d in tuning])
    y = np.concatenate([d["y"] for d in tuning])
    # every network and class counts the same, however many flows it has
    sw = np.concatenate([np.where(d["y"] == 1, 0.5 / d["y"].sum(), 0.5 / (d["y"] == 0).sum()) for d in tuning])
    lr = LogisticRegression(max_iter=1000).fit(Z, y, sample_weight=sw * len(y) / sw.sum())
    coef = dict(zip(RULE_IDS, map(float, lr.coef_[0][1:])))
    raw = FusionModel("stacking", float(lr.coef_[0][0]), coef, threshold=0.5, intercept=float(lr.intercept_[0]))
    t, _ = best(tuning, lambda d: raw.score(d["p"], d["R"]))
    stacking = FusionModel("stacking", raw.rf_weight, coef, threshold=t, intercept=raw.intercept)

    out = {"RF only": (lambda d: d["p"] >= t_rf, {"rf_threshold": t_rf}),
           "OR": (lambda d: (d["p"] >= t_or) | d["R"].any(axis=1), {"rf_threshold": t_or}),
           "AND": (lambda d: (d["p"] >= t_and) & d["R"].any(axis=1), {"rf_threshold": t_and})}
    for name, m in (("Weighted majority vote", majority), ("Weighted soft vote", vote), ("Stacking", stacking)):
        out[name] = (lambda d, m=m: m.predict(d["p"], d["R"]), m)
    return out


def fixed() -> dict:
    t = DEPLOYED["threshold"]
    return {"RF only (deployed, 0.40)": lambda d: d["p"] >= t,
            "Rules only": lambda d: d["R"].any(axis=1),
            "OR (deployed, 0.40)": lambda d: (d["p"] >= t) | d["R"].any(axis=1),
            "AND (0.40)": lambda d: (d["p"] >= t) & d["R"].any(axis=1)}


def row(y, pred, **labels) -> dict:
    m = evaluate_predictions(y, np.asarray(pred).astype(int))
    return {**labels, **m, **weighted_scores(m["tn"], m["fp"], m["fn"], m["tp"])}


def settings(value) -> dict:
    return value if isinstance(value, dict) else {k: getattr(value, k) for k in
                                                  ("rf_weight", "rule_weights", "intercept", "threshold", "rf_threshold")}


def curves(y, s, name, scope) -> tuple[list[dict], list[dict], dict]:
    fpr, tpr, _ = roc_curve(y, s)
    prec, rec, _ = precision_recall_curve(y, s)

    def thin(n):
        return np.unique(np.linspace(0, n - 1, min(n, 400)).astype(int))
    # even steps along each axis keep the shape of the steep part
    i = np.unique(np.concatenate([thin(len(fpr)), np.searchsorted(fpr, np.linspace(0, 1, 200)).clip(max=len(fpr) - 1)]))
    j = np.unique(np.concatenate([thin(len(rec)), len(rec) - 1 - np.searchsorted(rec[::-1], np.linspace(0, 1, 200))
                                  .clip(max=len(rec) - 1)]))
    base = {"model": name, "scope": scope}
    return ([{**base, "fpr": fpr[k], "tpr": tpr[k]} for k in i],
            [{**base, "recall": rec[k], "precision": prec[k]} for k in j],
            {**base, "roc_auc": roc_auc_score(y, s), "pr_auc": average_precision_score(y, s),
             "flows": len(y), "attack_share": float(np.mean(y))})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "fusion")
    ap.add_argument("--save-bundle", type=Path, default=None, help="also save the refitted deployed forest here")
    ap.add_argument("--save-fusion", type=Path, default=None,
                    help="write the tuned fusion models here (one JSON per method, for --decision-policy fusion)")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    nets = {n: load(args.data, n) for n in NON_TEST}
    print("loaded " + ", ".join(f"{n} {len(d['y']):,}" for n, d in nets.items()), flush=True)

    # ------------------------------------------------ 1. selection, leave one network out
    single = {n: forest([nets[n]]) for n in NON_TEST}
    cross = {(fit, n): proba(single[fit], nets[n]["X"]) for fit in NON_TEST for n in NON_TEST if n != fit}
    del single
    pair_scores, folds, fold_settings, train_rows = {}, [], [], []
    curve_rows, pr_rows, auc_rows = [], [], []
    for held in NON_TEST:
        a, b = [n for n in NON_TEST if n != held]
        limits = fold_rules([nets[a], nets[b]])
        rules = {n: _rule_matrix(nets[n]["X"], limits) for n in NON_TEST}
        fold_settings.append({"held_out": held, "method": "rules", "settings": limits})
        tuning = [{**nets[a], "p": cross[(b, a)], "R": rules[a]}, {**nets[b], "p": cross[(a, b)], "R": rules[b]}]
        methods = tune(tuning)
        model = forest([nets[a], nets[b]])
        pair_scores[held] = proba(model, nets[held]["X"])
        d = {**nets[held], "p": pair_scores[held], "R": rules[held]}
        for name, (predict, how) in methods.items():
            folds.append(row(d["y"], predict(d), method=name, held_out=held))
            fold_settings.append({"held_out": held, "method": name, "settings": settings(how)})
        for name, predict in fixed().items():
            folds.append(row(d["y"], predict(d), method=name, held_out=held))
        if held == "santos":                            # the published split: train on two, validate on santos
            for n in (a, b):
                train_rows.append(row(nets[n]["y"], proba(model, nets[n]["X"]) >= DEPLOYED["threshold"],
                                      model="fitted on train", split="training (seen)", network=n))
            train_rows.append(row(d["y"], d["p"] >= DEPLOYED["threshold"], model="fitted on train",
                                  split="validation (unseen)", network=held))
        print(f"held out {held}: " + "  ".join(f"{r['method']} {r['f1']:.3f}" for r in folds if r["held_out"] == held),
              flush=True)
    folds = pd.DataFrame(folds)
    folds.to_csv(args.out / "selection_folds.csv", index=False)
    table = folds.pivot(index="method", columns="held_out", values="f1")[list(NON_TEST)]
    summary = table.assign(mean_f1=table.mean(axis=1), std_f1=table.std(axis=1))
    summary["mean_precision"] = folds.groupby("method")["precision"].mean()
    summary["mean_recall"] = folds.groupby("method")["recall"].mean()
    summary["mean_f2"] = folds.groupby("method")["f2"].mean()
    summary.sort_values("mean_f1", ascending=False).to_csv(args.out / "selection.csv")

    eligible = [m for m in SIMPLER_FIRST if summary.loc[m, "mean_f1"] > summary.loc["OR", "mean_f1"]
                and (table.loc[m] >= table.loc["OR"] - 0.01).all()]
    chosen = None
    if eligible:
        top = max(summary.loc[m, "mean_f1"] for m in eligible)
        chosen = next(m for m in eligible if summary.loc[m, "mean_f1"] >= top - 0.005)

    # final parameters: tuned on the out-of-sample scores of all three non-test networks
    final = tune([{**nets[n], "p": pair_scores[n]} for n in NON_TEST])
    decision = {"rule": "highest mean F1 on held-out non-test networks, among methods above OR on the mean and "
                        "not more than 0.01 below OR on any network; within 0.005 the simpler one",
                "eligible": eligible, "chosen": chosen,
                "beats_rf_only_on_mean_f1": bool(chosen and summary.loc[chosen, "mean_f1"] > summary.loc["RF only", "mean_f1"]),
                "final_settings": {k: settings(v[1]) for k, v in final.items()}, "fold_settings": fold_settings,
                "rule_thresholds": rule_thresholds(), "test_networks_read_before_decision": False}
    (args.out / "decision.json").write_text(json.dumps(decision, indent=2) + "\n", encoding="utf-8")
    print(summary.sort_values("mean_f1", ascending=False).round(3).to_string())
    print(f"chosen: {chosen} (eligible: {eligible})", flush=True)
    if args.save_fusion:
        for _, m in final.values():
            if isinstance(m, FusionModel):
                replace(m, provenance={"script": "scripts/evaluate_fusion.py", "tuned_on": list(NON_TEST),
                                       "rule_thresholds": rule_thresholds()}).save(args.save_fusion / f"{m.method}.json")

    # ------------------------------------------------ 2. deployed forest: training results, then test
    model = forest([nets[n] for n in NON_TEST])
    if args.save_bundle:
        save_model_bundle(model, DEPLOYED, args.save_bundle, columns=FEATURE_COLUMNS_WITHOUT_IP,
                          rule_thresholds=rule_thresholds())
    seen = {n: proba(model, nets[n]["X"]) for n in NON_TEST}
    for n in NON_TEST:
        train_rows.append(row(nets[n]["y"], seen[n] >= DEPLOYED["threshold"], model="deployed",
                              split="training (seen)", network=n))
    y_seen, p_seen = np.concatenate([nets[n]["y"] for n in NON_TEST]), np.concatenate([seen[n] for n in NON_TEST])
    r, p, a = curves(y_seen, p_seen, "Random Forest", "training (seen)")
    curve_rows += r; pr_rows += p; auc_rows.append(a)

    test = {}
    for n in NETWORK_SPLIT["test"]:
        d = load(args.data, n)
        d["p"] = proba(model, d["X"])
        del d["X"]
        test[n] = d
    pooled = {k: np.concatenate([test[n][k] for n in test]) for k in ("y", "p", "raw")}
    pooled["R"] = np.vstack([test[n]["R"] for n in test])
    predictors = {**fixed(), **{f"{k} (tuned)" if k in ("RF only", "OR", "AND") else k: v[0] for k, v in final.items()}}
    test_rows, step_rows = [], []
    for scope, d in (("ALL TEST", pooled), *test.items()):
        for name, predict in predictors.items():
            test_rows.append(row(d["y"], predict(d), method=name, network=scope))
        for name, s in (("Random Forest", d["p"]), ("Weighted soft vote", final["Weighted soft vote"][1].score(d["p"], d["R"])),
                        ("Stacking", final["Stacking"][1].score(d["p"], d["R"]))):
            r, p, a = curves(d["y"], s, name, scope)
            curve_rows += r; pr_rows += p; auc_rows.append(a)
        train_rows.append(row(d["y"], d["p"] >= DEPLOYED["threshold"], model="deployed", split="test (unseen)", network=scope))
    for step in np.unique(pooled["raw"][pooled["y"] == 1]):
        k = (pooled["raw"] == step) & (pooled["y"] == 1)
        d = {"p": pooled["p"][k], "R": pooled["R"][k]}
        step_rows.append({"attack_step": step, "flows": int(k.sum()),
                          **{name: float(np.mean(predict(d))) for name, predict in predictors.items()}})
    test_table = pd.DataFrame(test_rows)
    test_table.to_csv(args.out / "test_results.csv", index=False)
    pd.DataFrame(step_rows).sort_values("flows", ascending=False).to_csv(args.out / "recall_per_attack_step.csv", index=False)
    pd.DataFrame(train_rows).to_csv(args.out / "train_validation_test.csv", index=False)
    pd.DataFrame(curve_rows).to_csv(args.out / "roc_points.csv", index=False)
    pd.DataFrame(pr_rows).to_csv(args.out / "pr_points.csv", index=False)
    pd.DataFrame(auc_rows).to_csv(args.out / "auc.csv", index=False)

    everything = test_table[test_table["network"] == "ALL TEST"].set_index("method")
    rf = everything.loc["RF only (deployed, 0.40)"]
    same = all(int(rf[k]) == v for k, v in PUBLISHED_TEST.items())
    print(everything[["precision", "recall", "f1", "f2", "f0_5", "f1_weighted", "false_positive_rate", "tp", "fp", "fn", "tn"]]
          .round(3).to_string())
    print(f"Random Forest test counts equal the published ones: {same}")
    (args.out / "run_info.json").write_text(json.dumps({"matches_published_rf_counts": same, "seconds":
                                                        round(time.perf_counter() - started, 1)}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
