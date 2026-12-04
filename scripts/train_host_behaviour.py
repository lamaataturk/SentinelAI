"""Host-window behavioural anomaly experiment: train, select threshold, test once.

    python scripts/train_host_behaviour.py

Fits HostBehaviourModel (sentinelai/investigation/behaviour.py) on the training networks
without labels, chooses one threshold on santos (labels offline), then scores the five test
networks once. Labels are joined to the profiles only after scoring, for evaluation.

Writes outputs/investigation_hostwin/: host_behaviour.joblib, manifest.json (config, SHA-256,
threshold), test_metrics.json, test_per_network.csv, attack_step_coverage.csv,
false_positive_windows.csv, missed_windows.csv, comparison.csv.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation.behaviour import (REQUIRED, HostBehaviourModel, bundle_sha256,  # noqa: E402
                                                host_window_profiles)

DATA = ROOT / "data" / "processed"
OUT = ROOT / "outputs" / "investigation_hostwin"
CONFIG = ROOT / "configs" / "investigation_host_behaviour.json"
KEYS = ["network", "src_ip", "window"]


def load(networks):
    """Flows for profiling (no labels) and, separately, the labels for evaluation."""
    frames = [pd.read_csv(DATA / f"features_{n}.csv.gz", usecols=REQUIRED + ["flow_id", "label", "label_raw"])
              .assign(network=n) for n in networks]
    df = pd.concat(frames, ignore_index=True)
    labels = df[["flow_id", "label", "label_raw"]].set_index("flow_id")
    return df.drop(columns=["label", "label_raw"]), labels


def window_truth(profiles: pd.DataFrame, labels: pd.DataFrame) -> pd.DataFrame:
    exploded = (profiles[KEYS + ["flow_ids"]].explode("flow_ids").rename(columns={"flow_ids": "flow_id"})
                .reset_index(drop=True).join(labels, on="flow_id"))
    g = exploded.groupby(KEYS, sort=False)
    attacks = exploded[exploded["label"] == 1].groupby(KEYS, sort=False)["label_raw"]
    benign = exploded[exploded["label"] == 0].groupby(KEYS, sort=False)["label_raw"]
    truth = pd.DataFrame({"attack": g["label"].max(), "attack_flows": g["label"].sum()})
    truth["attack_steps"] = attacks.agg(lambda s: ";".join(sorted(set(s)))).reindex(truth.index).fillna("")
    truth["benign_labels"] = benign.agg(lambda s: s.value_counts().head(2).index.tolist()).reindex(truth.index)
    truth["benign_labels"] = truth["benign_labels"].map(lambda v: v if isinstance(v, list) else [])
    return profiles.join(truth, on=KEYS)


def metrics(y, flagged, scores) -> dict:
    y, f = np.asarray(y, int), np.asarray(flagged, bool)
    tp, fp, fn, tn = int((f & (y == 1)).sum()), int((f & (y == 0)).sum()), int((~f & (y == 1)).sum()), int((~f & (y == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
            "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
            "pr_auc": float(average_precision_score(y, scores)) if len(set(y)) == 2 else None,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    config = json.loads(CONFIG.read_text())
    started = time.perf_counter()

    train_flows, _ = load(NETWORK_SPLIT["train"])                 # training labels are never read
    train = host_window_profiles(train_flows)
    model = HostBehaviourModel(parameters=config["model"]).fit(train, networks=NETWORK_SPLIT["train"])
    fit_seconds = time.perf_counter() - started

    valid_flows, valid_labels = load(NETWORK_SPLIT["validation"])
    valid = window_truth(host_window_profiles(valid_flows), valid_labels)
    chosen = model.fit_validation_threshold(valid, valid["attack"].to_numpy())
    path = OUT / "host_behaviour.joblib"
    joblib.dump(model.bundle(experiment_config=config), path)
    manifest = {"experiment_id": config["experiment_id"], "bundle": path.name, "sha256": bundle_sha256(path),
                "threshold": model.threshold, "validation": chosen,
                "training_networks": list(model.training_networks), "training_windows": len(train),
                "train_labels_read": False, "fit_seconds": round(fit_seconds, 1), "config": config}
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("threshold chosen on santos:", json.dumps(chosen), flush=True)

    # ------------------------------------------------------------ test once
    test_flows, test_labels = load(NETWORK_SPLIT["test"])
    t0 = time.perf_counter()
    test = host_window_profiles(test_flows)
    test["score"] = model.anomaly_scores(test)
    score_seconds = time.perf_counter() - t0
    test = window_truth(test, test_labels)
    test["flagged"] = test["score"] >= model.threshold

    window = metrics(test["attack"], test["flagged"], test["score"])
    per_net = [{"network": n, "windows": len(p), "attack_windows": int(p["attack"].sum()),
                "flagged_windows": int(p["flagged"].sum()), **metrics(p["attack"], p["flagged"], p["score"])}
               for n, p in test.groupby("network")]

    # flow-level projection: every flow of a flagged window counts as flagged (for comparison)
    flows = test[["flow_ids", "score", "flagged"]].explode("flow_ids").rename(columns={"flow_ids": "flow_id"})
    flows = flows.join(test_labels, on="flow_id")
    flow = metrics(flows["label"], flows["flagged"].astype(bool), flows["score"].astype(float))
    coverage = (flows[flows["label"] == 1].groupby("label_raw")["flagged"]
                .agg(flows="size", recall="mean").sort_values("flows", ascending=False).reset_index())
    coverage.to_csv(OUT / "attack_step_coverage.csv", index=False)

    explain_cols = ["network", "src_ip", "window", "flows", "distinct_dst_hosts", "distinct_dst_ports",
                    "dns_share", "dns_mean_bytes", "score"]
    fp = test[test["flagged"] & (test["attack"] == 0)].sort_values("score", ascending=False)
    fp.assign(benign_labels=fp["benign_labels"].map(";".join))[explain_cols + ["benign_labels"]].head(200).to_csv(
        OUT / "false_positive_windows.csv", index=False)
    fn = test[~test["flagged"] & (test["attack"] == 1)].sort_values("attack_flows", ascending=False)
    fn[explain_cols + ["attack_flows", "attack_steps"]].head(200).to_csv(OUT / "missed_windows.csv", index=False)

    normal_vs_attack = {"attack_window_score_median": float(test.loc[test["attack"] == 1, "score"].median()),
                        "normal_window_score_median": float(test.loc[test["attack"] == 0, "score"].median()),
                        "attack_windows_flagged": float(test.loc[test["attack"] == 1, "flagged"].mean()),
                        "normal_windows_flagged": float(test.loc[test["attack"] == 0, "flagged"].mean())}
    fp_labels = pd.Series([l for ls in fp["benign_labels"] for l in ls]).value_counts().head(8).to_dict()
    fn_steps = pd.Series([s for ss in fn["attack_steps"] for s in ss.split(";") if s]).value_counts().head(8).to_dict()
    results = {"threshold": model.threshold, "validation": chosen, "window_level": window, "flow_projection": flow,
               "normal_vs_attack": normal_vs_attack, "false_positive_window_top_labels": fp_labels,
               "missed_window_top_steps": fn_steps, "review_items": {
                   "flagged_host_windows": int(test["flagged"].sum()),
                   "per_network": {r["network"]: r["flagged_windows"] for r in per_net}},
               "score_seconds_all_test_flows": round(score_seconds, 1), "test_windows": len(test),
               "test_flows": int(len(flows))}
    (OUT / "test_metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    pd.DataFrame(per_net).to_csv(OUT / "test_per_network.csv", index=False)

    # comparison with the existing detectors on the same five test networks (flow level)
    rows = [{"model": "Host-window Isolation Forest (this experiment, projected to flows)", **{k: flow[k] for k in
             ("precision", "recall", "f1", "false_positive_rate", "pr_auc")}}]
    iforest = ROOT / "outputs" / "investigation_iforest" / "test_metrics.json"
    if iforest.is_file():
        m = json.loads(iforest.read_text())
        pooled = m.get("pooled_test", m)
        rows.append({"model": "Flow Isolation Forest (existing investigation experiment)",
                     **{k: pooled.get(k) for k in ("precision", "recall", "f1", "false_positive_rate", "pr_auc")}})
    fam = ROOT / "outputs" / "model_families" / "test_results.csv"
    if fam.is_file():
        rf = pd.read_csv(fam).set_index("candidate").loc["Random Forest (deployed)"]
        rows.append({"model": "Random Forest (train networks only, same split)", "precision": rf["precision"],
                     "recall": rf["recall"], "f1": rf["f1"], "false_positive_rate": rf["false_positive_rate"],
                     "pr_auc": rf["pr_auc"]})
    m6 = ROOT / "outputs" / "m6_three_way_comparison.csv"
    if m6.is_file():
        r = pd.read_csv(m6).set_index("approach").loc["Rules-only (tuned on the non-test networks)"]
        rows.append({"model": "Rules (tuned on non-test networks)", "precision": r["precision"], "recall": r["recall"],
                     "f1": r["f1"], "false_positive_rate": r["false_positive_rate"], "pr_auc": None})
    pd.DataFrame(rows).to_csv(OUT / "comparison.csv", index=False)
    print(json.dumps(results, indent=2))
    print(pd.DataFrame(rows).round(3).to_string(index=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
