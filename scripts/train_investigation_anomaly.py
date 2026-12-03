"""Fit and evaluate the label-free NetFlow investigation anomaly experiment.

    python scripts/train_investigation_anomaly.py

Only the H-6 train networks are opened for model fitting, and training reads only
the 11 contract features. Labels are loaded for validation threshold selection
and final offline test evaluation. Artifacts are written under outputs/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, average_precision_score, f1_score,
                             precision_score, recall_score, roc_auc_score,
                            confusion_matrix)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT
from sentinelai.investigation.anomaly import FEATURE_COLUMNS, FlowAnomalyModel


def load_table(data_dir: Path, network: str, *, evaluation: bool) -> pd.DataFrame:
    path = data_dir / f"features_{network}.csv.gz"
    columns = list(FEATURE_COLUMNS)
    if evaluation:
        columns += ["label", "label_raw", "flow_id"]
    frame = pd.read_csv(path, usecols=columns)
    if evaluation and (frame["label"].isna().any() or not set(frame["label"].unique()).issubset({0, 1})):
        raise ValueError(f"Invalid offline evaluation labels in {path.name}")
    return frame


def metrics(y_true, scores, threshold):
    y = np.asarray(y_true, dtype=np.int8)
    scores = np.asarray(scores, dtype=np.float64)
    predicted = scores >= threshold
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    both = len(np.unique(y)) == 2
    return {"precision": float(precision_score(y, predicted, zero_division=0)),
            "recall": float(recall_score(y, predicted, zero_division=0)),
            "f1": float(f1_score(y, predicted, zero_division=0)),
            "false_positive_rate": float(fp / (fp + tn)) if tn + fp else 0.0,
            "pr_auc": float(average_precision_score(y, scores)) if both else None,
            "roc_auc": float(roc_auc_score(y, scores)) if both else None,
            "accuracy": float(accuracy_score(y, predicted)),
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    parser.add_argument("--config", type=Path, default=ROOT / "configs" / "investigation_iforest.json")
    parser.add_argument("--out", type=Path, default=ROOT / "outputs" / "investigation_iforest")
    args = parser.parse_args(argv)
    config = json.loads(args.config.read_text(encoding="utf-8"))
    split = config["network_split"]
    if split != {name: list(NETWORK_SPLIT[name]) for name in ("train", "validation", "test")}:
        raise ValueError("Experiment config must match the agreed H-6 network boundary")
    if tuple(config["features"]) != FEATURE_COLUMNS:
        raise ValueError("Experiment config feature order does not match the feature contract")
    args.out.mkdir(parents=True, exist_ok=True)

    # Train read path deliberately selects only feature columns; label columns are never loaded.
    train_frames = [load_table(args.data, network, evaluation=False) for network in split["train"]]
    train_x = pd.concat(train_frames, ignore_index=True)[list(FEATURE_COLUMNS)].to_numpy(dtype=np.float64)
    if train_x.shape != (830303, len(FEATURE_COLUMNS)):
        raise ValueError(f"Unexpected H-6 training feature shape: {train_x.shape}")

    model = FlowAnomalyModel()
    started = time.perf_counter()
    model.fit(train_x, networks=split["train"])
    fit_seconds = time.perf_counter() - started
    del train_frames, train_x

    validation = load_table(args.data, split["validation"][0], evaluation=True)
    started = time.perf_counter()
    selection = model.fit_validation_threshold(
        validation[list(FEATURE_COLUMNS)].to_numpy(dtype=np.float64),
        validation["label"].to_numpy(dtype=np.int8),
    )
    selection["network"] = split["validation"][0]
    selection["scores_seconds"] = round(time.perf_counter() - started, 3)
    (args.out / "threshold_selection.json").write_text(json.dumps(selection, indent=2) + "\n", encoding="utf-8")

    per_network, all_y, all_scores, fp_fn, error_labels = [], [], [], [], []
    for network in split["test"]:
        frame = load_table(args.data, network, evaluation=True)
        x = frame[list(FEATURE_COLUMNS)].to_numpy(dtype=np.float64)
        started = time.perf_counter()
        scores = model.anomaly_scores(x)
        score_seconds = time.perf_counter() - started
        y = frame["label"].to_numpy(dtype=np.int8)
        result = metrics(y, scores, model.threshold)
        per_network.append({"network": network, "flows": len(frame), **result,
                            "scoring_seconds": round(score_seconds, 3)})
        all_y.append(y)
        all_scores.append(scores)
        predicted = scores >= model.threshold
        for error_type, mask in (
            ("false_positive", (y == 0) & predicted),
            ("false_negative", (y == 1) & ~predicted),
        ):
            counts = frame.loc[mask, "label_raw"].value_counts()
            error_labels.extend({"network": network, "error_type": error_type,
                                 "label_raw": label, "count": int(count)}
                                for label, count in counts.items())
        # Label and label_raw remain in this offline-only inspection export.
        for error_type, mask, order in (
            ("false_positive", (y == 0) & predicted, "high"),
            ("false_negative", (y == 1) & ~predicted, "near_threshold"),
        ):
            indices = np.flatnonzero(mask)
            if not len(indices):
                continue
            if order == "high":
                indices = indices[np.argsort(scores[indices])[::-1][:20]]
            else:
                indices = indices[np.argsort(scores[indices])[::-1][:20]]
            explanation = model.score_with_explanation(x[indices])
            for index, why in zip(indices, explanation):
                fp_fn.append({"network": network, "error_type": error_type,
                              "flow_id": frame.iloc[index]["flow_id"],
                              "label": int(y[index]), "label_raw": frame.iloc[index]["label_raw"],
                              "score": float(scores[index]), "threshold": model.threshold,
                              "largest_train_relative_deviations": json.dumps(why["feature_deviations"]),
                              "notes": "offline labels; not available to runtime Investigation Agent"})
        del x, frame

    per_table = pd.DataFrame(per_network)
    per_table.to_csv(args.out / "test_per_network.csv", index=False)
    y_test, score_test = np.concatenate(all_y), np.concatenate(all_scores)
    pooled = metrics(y_test, score_test, model.threshold)
    (args.out / "test_metrics.json").write_text(json.dumps({
        "experiment_id": config["experiment_id"], "model": "unsupervised IsolationForest",
        "fit_networks": list(split["train"]), "threshold_network": split["validation"][0],
        "test_networks": list(split["test"]), "train_labels_read": False,
        "features": list(FEATURE_COLUMNS), "threshold": model.threshold,
        "fit_seconds": round(fit_seconds, 3), "pooled_test": pooled,
        "per_network": per_network,
        "baseline_reference": {
            "rf_no_ip": {"precision": 0.786, "recall": 0.960, "f1": 0.864,
                         "false_positive_rate": 0.048, "pr_auc": 0.743,
                         "source": "outputs/model_families/test_results.csv; RF fit on H-6 train only and threshold set on santos"},
            "rules_only_tuned": {"precision": 0.545, "recall": 0.789, "f1": 0.645,
                                 "false_positive_rate": 0.122, "pr_auc": None,
                                 "source": "outputs/m6_three_way_comparison.csv; same H-6 test networks"}
        },
        "interpretation": "Anomaly scores are triage signals, not probabilities or attack evidence."
    }, indent=2) + "\n", encoding="utf-8")
    pd.DataFrame(fp_fn).to_csv(args.out / "false_case_samples.csv", index=False)
    pd.DataFrame(error_labels).to_csv(args.out / "error_label_summary.csv", index=False)

    summary_hashes = {}
    for network in (*split["train"], *split["validation"], *split["test"]):
        summary_path = args.data / f"features_{network}.summary.json"
        if summary_path.exists():
            summary_hashes[network] = json.loads(summary_path.read_text(encoding="utf-8")).get("sha256")
    bundle_config = {**config, "feature_table_sha256": summary_hashes,
                     "threshold_selection_result": {k: v for k, v in selection.items()
                                                      if k != "scores_seconds"},
                     "train_labels_read": False,
        "baseline_sources": ["outputs/model_families/test_results.csv",
                             "outputs/m6_three_way_comparison.csv",
                             "outputs/m6_per_network.csv"]}
    artifact = args.out / "investigation_iforest.joblib"
    joblib.dump(model.bundle(experiment_config=bundle_config), artifact)
    artifact_sha256 = hashlib.sha256(artifact.read_bytes()).hexdigest()
    (args.out / "artifact_manifest.json").write_text(json.dumps({
        "artifact": artifact.name, "sha256": artifact_sha256,
        "model_id": artifact_sha256, "schema_version": "1.0",
        "config": str(args.config.relative_to(ROOT)) if args.config.is_relative_to(ROOT) else str(args.config),
        "feature_table_sha256": summary_hashes,
    }, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"fit_seconds": round(fit_seconds, 3), "threshold": selection,
                      "pooled_test": pooled, "per_network": per_network,
                      "artifact": str(artifact), "artifact_sha256": artifact_sha256}, indent=2))


if __name__ == "__main__":
    main()
