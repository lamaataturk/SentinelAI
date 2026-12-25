"""Multi-class Random Forest next to the binary one.

    python scripts/evaluate_multiclass.py --data data/processed --out outputs/multiclass

The AIT text labels are grouped into five attack classes and Normal (GROUPS below). The multi-class forest has the
same 11 features, trees and class weights as the deployed binary forest, so only the target changes. To compare the two,
the multi-class forest is also read as a detector: alert when 1 - P(Normal) >= 0.40, the threshold in use.
Both are compared with one non-test network held out at a time, then fitted on all three and scored on the test
networks. Nothing is tuned here. The binary forest stays in the agent whatever the result; this is a comparison.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT, ROOT / "scripts"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from evaluate_fusion import DEPLOYED, N_ESTIMATORS, NON_TEST, SEED, load  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.evaluation import evaluate_predictions  # noqa: E402

CLASSES = ["Normal", "Network scan", "Web scan", "Password cracking", "Data exfiltration", "Host access"]
GROUPS = {"host_discover_local": "Network scan", "host_discover_dmz": "Network scan", "service_scan": "Network scan",
          "dns_brute_force_start": "Network scan", "dirb_scan": "Web scan", "wpscan": "Web scan",
          "online_cracking": "Password cracking", "data exfiltration": "Data exfiltration"}


def to_classes(raw, y) -> np.ndarray:
    """Class number of every flow. Attack labels outside GROUPS (web shell, VPN, commands) are Host access."""
    names = np.array([GROUPS.get(r, "Host access") if a else "Normal" for r, a in zip(raw, y)])
    return np.array([CLASSES.index(n) for n in names])


def fit(parts, multiclass: bool):
    y = np.concatenate([d["c"] if multiclass else d["y"] for d in parts])
    return RandomForestClassifier(n_estimators=N_ESTIMATORS, class_weight="balanced", n_jobs=-1, random_state=SEED,
                                  min_samples_leaf=DEPLOYED["min_samples_leaf"]
                                  ).fit(pd.concat([d["X"] for d in parts], ignore_index=True), y)


def attack_score(proba, classes) -> np.ndarray:
    return 1.0 - proba[:, list(classes).index(0)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "multiclass")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    t = DEPLOYED["threshold"]

    nets = {}
    for n in NON_TEST:
        nets[n] = load(args.data, n)
        nets[n]["c"] = to_classes(nets[n]["raw"], nets[n]["y"])
    rows = []
    for held in NON_TEST:
        for name, multi in (("binary", False), ("multi-class, read as alert or not", True)):
            m = fit([nets[n] for n in NON_TEST if n != held], multi)
            pred = attack_score(m.predict_proba(nets[held]["X"]), m.classes_) >= t
            rows.append({"scope": f"held out {held}", "model": name,
                         **evaluate_predictions(nets[held]["y"], pred.astype(int))})
    binary, multi = fit(list(nets.values()), False), fit(list(nets.values()), True)
    ys, cs, pb, pm, predicted = [], [], [], [], []
    for n in NETWORK_SPLIT["test"]:
        d = load(args.data, n)
        proba = multi.predict_proba(d["X"])
        ys.append(d["y"]); cs.append(to_classes(d["raw"], d["y"]))
        pb.append(attack_score(binary.predict_proba(d["X"]), binary.classes_)); pm.append(attack_score(proba, multi.classes_))
        predicted.append(multi.classes_[proba.argmax(axis=1)])
    y, c, pb, pm, predicted = map(np.concatenate, (ys, cs, pb, pm, predicted))
    for name, p in (("binary", pb), ("multi-class, read as alert or not", pm)):
        rows.append({"scope": "ALL TEST", "model": name, **evaluate_predictions(y, (p >= t).astype(int))})
    pd.DataFrame(rows).to_csv(args.out / "binary_comparison.csv", index=False)

    labels = range(len(CLASSES))
    p, r, f, s = precision_recall_fscore_support(c, predicted, labels=labels, average=None, zero_division=0)
    table = pd.DataFrame({"class": CLASSES, "test_flows": s, "precision": p, "recall": r, "f1": f,
                          "training_flows": [sum(int((d["c"] == k).sum()) for d in nets.values()) for k in labels]})
    table.to_csv(args.out / "per_class.csv", index=False)
    pd.DataFrame(confusion_matrix(c, predicted, labels=labels), index=CLASSES, columns=CLASSES
                 ).to_csv(args.out / "confusion_test.csv")
    print(pd.DataFrame(rows)[["scope", "model", "precision", "recall", "f1", "false_positive_rate"]].round(3).to_string(index=False))
    print(table.round(3).to_string(index=False))
    print(f"macro F1 {f.mean():.3f}, accuracy {(c == predicted).mean():.3f}")
    print(pd.read_csv(args.out / "confusion_test.csv", index_col=0).to_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
