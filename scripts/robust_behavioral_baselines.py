"""Offline, label-free-fit comparison of robust numeric baselines on AIT NetFlow.

Train on russellmitchell + shaw only. Santos labels select thresholds offline. Test labels
are read only after model and threshold selection. Nothing from this script is runtime code.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (average_precision_score, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.preprocessing import RobustScaler

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402

DATA = ROOT / "data" / "processed"
OUT = ROOT / "outputs" / "robust_baselines"
CONFIG_PATH = ROOT / "configs" / "robust_behavioral_baselines.json"
FEATURES = ["duration_s", "bytes", "packets", "bytes_per_packet", "win5_conn_count",
            "win5_distinct_dst_ports", "win5_distinct_dst_hosts", "win5_dns_count", "win5_dns_avg_bytes"]
PARAMETERS = {"n_estimators": 100, "max_samples": 256, "contamination": "auto", "random_state": 42, "n_jobs": -1}


def read_features(networks, *, labels=False):
    cols = FEATURES + (["protocol", "label", "label_raw"] if labels else [])
    frames = [pd.read_csv(DATA / f"features_{n}.csv.gz", usecols=cols).assign(network=n) for n in networks]
    return pd.concat(frames, ignore_index=True)


def choose_threshold(scores, labels):
    y = np.asarray(labels, dtype=np.int8)
    best = None
    for threshold in np.unique(np.quantile(scores, np.linspace(0.50, 0.9995, 500))):
        predicted = scores >= threshold
        key = (float(f1_score(y, predicted, zero_division=0)),
               float(precision_score(y, predicted, zero_division=0)), float(threshold))
        if best is None or key > best[0]:
            best = (key, {"threshold": float(threshold), "f1": key[0], "precision": key[1],
                          "recall": float(recall_score(y, predicted, zero_division=0))})
    return best[1]


def metrics(y, scores, threshold):
    y = np.asarray(y, dtype=np.int8)
    pred = scores >= threshold
    tp, fp = int((pred & (y == 1)).sum()), int((pred & (y == 0)).sum())
    fn, tn = int((~pred & (y == 1)).sum()), int((~pred & (y == 0)).sum())
    return {"precision": float(precision_score(y, pred, zero_division=0)),
            "recall": float(recall_score(y, pred, zero_division=0)),
            "f1": float(f1_score(y, pred, zero_division=0)),
            "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
            "pr_auc": float(average_precision_score(y, scores)),
            "roc_auc": float(roc_auc_score(y, scores)), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    started = time.perf_counter()
    train = read_features(NETWORK_SPLIT["train"], labels=False)
    if set(train.network) != set(NETWORK_SPLIT["train"]):
        raise ValueError("Training network mismatch")
    x_train = np.log1p(train[FEATURES].to_numpy(dtype=np.float64))
    del train

    scaler = RobustScaler(quantile_range=(25, 75)).fit(x_train)
    isolation = IsolationForest(**PARAMETERS).fit(scaler.transform(x_train))
    medians = np.median(x_train, axis=0)
    mad = np.median(np.abs(x_train - medians), axis=0) * 1.4826
    valid_dims = mad > 1e-12
    if not valid_dims.any():
        raise ValueError("All robust scales degenerate")

    validation = read_features(NETWORK_SPLIT["validation"], labels=True)
    x_val = np.log1p(validation[FEATURES].to_numpy(dtype=np.float64))
    val_scores = {
        "isolation_forest_numeric": -isolation.score_samples(scaler.transform(x_val)),
        "median_mad_max_residual": np.max(np.abs((x_val[:, valid_dims] - medians[valid_dims]) / mad[valid_dims]), axis=1),
    }
    thresholds = {name: choose_threshold(score, validation.label.to_numpy()) for name, score in val_scores.items()}
    del validation, x_val, val_scores

    bundles = {
        "isolation_forest_numeric": {"type": "isolation_forest", "features": FEATURES,
                                     "parameters": PARAMETERS, "scaler": scaler, "model": isolation},
        "median_mad_max_residual": {"type": "median_mad_max_residual", "features": FEATURES,
                                    "medians": medians, "mad_scales": mad, "valid_dimensions": valid_dims},
    }
    for name, bundle in bundles.items():
        bundle.update({"threshold": thresholds[name]["threshold"], "training_networks": list(NETWORK_SPLIT["train"]),
                       "config": config})
        path = OUT / f"{name}.joblib"
        joblib.dump(bundle, path)
        bundle["artifact_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()

    per_network, pooled_y, pooled_scores = [], [], {name: [] for name in bundles}
    fp_labels, attack_steps = {}, {}
    protocol_fp = {}
    for network in NETWORK_SPLIT["test"]:
        frame = read_features([network], labels=True)
        x = np.log1p(frame[FEATURES].to_numpy(dtype=np.float64))
        scores = {
            "isolation_forest_numeric": -isolation.score_samples(scaler.transform(x)),
            "median_mad_max_residual": np.max(np.abs((x[:, valid_dims] - medians[valid_dims]) / mad[valid_dims]), axis=1),
        }
        y = frame.label.to_numpy(dtype=np.int8)
        for model_name, score in scores.items():
            row = {"network": network, "model": model_name, **metrics(y, score, thresholds[model_name]["threshold"])}
            per_network.append(row)
            pooled_scores[model_name].append(score)
        pooled_y.append(y)
        predicted = scores["isolation_forest_numeric"] >= thresholds["isolation_forest_numeric"]["threshold"]
        benign = (y == 0)
        labels_raw = frame.label_raw.astype(str).to_numpy()
        fp = benign & predicted
        fp_labels[network] = {"false_positives": int(fp.sum()),
                              "mdns_fp": int((fp & np.isin(labels_raw, ["mDNS", "mDNSv6"])).sum()),
                              "mdns_share_of_fp": float((fp & np.isin(labels_raw, ["mDNS", "mDNSv6"])).sum() / max(fp.sum(), 1))}
        for step in ("data exfiltration", "host_discover_local", "dirb_scan", "service_scan"):
            selected = labels_raw == step
            if selected.any():
                attack_steps.setdefault(network, {})[step] = {
                    "flows": int(selected.sum()),
                    "recall": float(predicted[selected].mean()),
                }
        for protocol in (6, 17):
            group = (frame.protocol.to_numpy() == protocol) & benign
            protocol_fp.setdefault(network, {})[str(protocol)] = {
                "benign_flows": int(group.sum()),
                "isolation_forest_false_positive_rate": float(predicted[group].mean()) if group.any() else None,
            }
        # Keep bounded, label-tagged examples for offline inspection only.
        if fp.any():
            frame.loc[fp, ["network", "label_raw", *FEATURES]].head(20).assign(
                score=scores["isolation_forest_numeric"][fp][:20]).to_csv(OUT / f"{network}_false_positive_sample.csv", index=False)

    pooled = {}
    all_y = np.concatenate(pooled_y)
    for model_name in bundles:
        pooled[model_name] = metrics(all_y, np.concatenate(pooled_scores[model_name]), thresholds[model_name]["threshold"])
    results = {"experiment_id": config["experiment_id"], "training_flows": len(x_train),
               "validation_network": NETWORK_SPLIT["validation"][0], "test_flows": len(all_y),
               "fit_seconds": round(time.perf_counter() - started, 2),
               "thresholds": thresholds, "pooled_test": pooled,
               "per_network": per_network, "isolation_forest_false_positive_by_label": fp_labels,
               "isolation_forest_attack_step_recall": attack_steps,
               "isolation_forest_false_positive_rate_by_protocol": protocol_fp,
               "interpretation": "Offline anomaly ranking only; labels used for threshold selection and final evaluation, not fitting. Not deployed."}
    (OUT / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    pd.DataFrame(per_network).to_csv(OUT / "per_network.csv", index=False)
    (OUT / "manifest.json").write_text(json.dumps({"config": config, "artifact_sha256": {
        name: bundle["artifact_sha256"] for name, bundle in bundles.items()}, "thresholds": thresholds}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
