"""M-6 detail: confusion matrices per test network and recall per attack category.

    python scripts/evaluate_detection.py --data data/processed --models outputs

Scores the five H-6 test networks once with the model bundles saved by
run_malak_pipeline.py (no refitting, no tuning), applies the rule thresholds stored in
each bundle, and writes to <models>/evaluation/:

    confusion_per_network.csv   TN/FP/FN/TP and metrics per network and approach
    recall_per_attack_type.csv  detected share of each AIT attack label (label_raw)
    false_positives_by_type.csv benign AIT labels behind the false positives
    leakage_audit.json          what the model reads, checked against forbidden inputs

The totals must equal outputs/m6_three_way_comparison.csv; the script checks that.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.contracts.features import ID_COLUMNS, IP_MODEL_FEATURES, LABEL_COLUMNS  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.agent import load_model_bundle  # noqa: E402
from sentinelai.detection.data import load_feature_tables  # noqa: E402
from sentinelai.detection.evaluation import evaluate_predictions  # noqa: E402
from sentinelai.detection.rules import rules_predict  # noqa: E402

BEFORE = "(DNS rules on every flow, until 31 Dec 2026)"
FORBIDDEN = set(LABEL_COLUMNS) | set(ID_COLUMNS) | {"split"}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--models", type=Path, default=ROOT / "outputs")
    args = ap.parse_args(argv)
    out = args.models / "evaluation"
    out.mkdir(parents=True, exist_ok=True)

    bundles = {"RF no IP (deployed)": args.models / "malak_random_forest.joblib",
               "RF with IP": args.models / "malak_random_forest_with_ip.joblib"}
    missing = [name for name, path in bundles.items() if not path.is_file()]
    if "RF no IP (deployed)" in missing:
        raise SystemExit(f"the deployed model bundle is missing: {bundles['RF no IP (deployed)']}")
    for name in missing:            # an optional comparison bundle that was not kept: say so, do not invent it
        print(f"not evaluated: {name} (no bundle at {bundles.pop(name)})")
    test = load_feature_tables([args.data / f"features_{n}.csv.gz" for n in NETWORK_SPLIT["test"]])
    y = test["label"].to_numpy()
    nets = test["network"].astype(str).to_numpy()

    predictions, audit = {}, {}
    for name, path in bundles.items():
        bundle = load_model_bundle(path)
        columns = bundle["feature_columns"]
        model = bundle["model"]
        p = model.predict_proba(test[columns])[:, list(model.classes_).index(1)]
        rf = (p >= bundle["threshold"]).astype(int)
        rules = np.asarray(rules_predict(test, bundle.get("rule_thresholds")), dtype=int)
        earlier = np.asarray(rules_predict(test, bundle.get("rule_thresholds"), dns_flows_only=False), dtype=int)
        predictions[name] = rf
        predictions["Rules-only (tuned)"] = rules
        predictions[f"Hybrid OR ({name})"] = (rf | rules)
        predictions[f"Hybrid AND ({name})"] = (rf & rules)
        if name == "RF no IP (deployed)":            # the rules as they were before the audit, for comparison
            predictions[f"Rules-only {BEFORE}"], predictions[f"Hybrid OR {BEFORE}"] = earlier, rf | earlier
        audit[name] = {"feature_columns": columns, "threshold": bundle["threshold"],
                       "rule_thresholds": bundle.get("rule_thresholds"),
                       "forbidden_inputs_used": sorted(FORBIDDEN & set(columns)),
                       "ip_inputs_used": sorted(set(IP_MODEL_FEATURES) & set(columns)),
                       "test_networks_scored": sorted(set(nets))}

    rows = []
    for approach, pred in predictions.items():
        rows.append({"network": "ALL TEST", "approach": approach, **evaluate_predictions(y, pred)})
        for n in sorted(set(nets)):
            m = nets == n
            rows.append({"network": n, "approach": approach, **evaluate_predictions(y[m], pred[m])})
    confusion = pd.DataFrame(rows)
    confusion.to_csv(out / "confusion_per_network.csv", index=False)

    attack = test["label"] == 1
    per_type = []
    for label_raw, part in test[attack].groupby("label_raw"):
        idx = part.index.to_numpy()
        per_type.append({"attack_label": label_raw, "flows": len(part),
                         "networks": ",".join(sorted(part["network"].astype(str).unique())),
                         **{f"recall {k}": float(predictions[k][idx].mean()) for k in predictions}})
    pd.DataFrame(per_type).sort_values("flows", ascending=False).to_csv(out / "recall_per_attack_type.csv", index=False)

    benign = ~attack
    fp = []
    for label_raw, part in test[benign].groupby("label_raw"):
        idx = part.index.to_numpy()
        fp.append({"benign_label": label_raw, "flows": len(part),
                   **{f"false positives {k}": int(predictions[k][idx].sum()) for k in predictions}})
    pd.DataFrame(fp).sort_values("flows", ascending=False).to_csv(out / "false_positives_by_type.csv", index=False)
    (out / "leakage_audit.json").write_text(json.dumps(audit, indent=2) + "\n")

    model_path = args.models / "malak_random_forest.joblib"
    (out / "manifest.json").write_text(json.dumps({
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "script": "scripts/evaluate_detection.py", "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "deployed_policy": "Hybrid OR (RF no IP (deployed))", "threshold": audit["RF no IP (deployed)"]["threshold"],
        "split": NETWORK_SPLIT, "test_flows": int(len(test)), "test_attacks": int(y.sum()),
        "dataset": "AIT Netflow Data Set (recorded, simulated company networks), doi 10.5281/zenodo.13168643",
        "note": "The test networks were never used for training or for choosing a threshold or rule."}, indent=2) + "\n",
        encoding="utf-8")

    # Cross-check with the pipeline's comparison table (same models, same rows), when it was kept.
    totals = confusion[confusion["network"] == "ALL TEST"].set_index("approach")
    m6_path = args.models / "m6_three_way_comparison.csv"
    if m6_path.is_file():
        m6 = pd.read_csv(m6_path).set_index("approach")
        checks = {"RF no IP (deployed)": "RF-only (no IP inputs)", "RF with IP": "RF-only (with IP inputs)",
                  f"Rules-only {BEFORE}": "Rules-only (tuned on the non-test networks)"}
        for ours, theirs in checks.items():
            if ours not in totals.index:
                continue
            same = all(int(totals.loc[ours, k]) == int(m6.loc[theirs, k]) for k in ("tn", "fp", "fn", "tp"))
            print(f"{ours:22s} matches M-6 '{theirs}': {same}")
    else:
        print(f"no {m6_path.name}: the M-6 cross-check was skipped")
    with pd.option_context("display.width", 200, "display.max_columns", 20):
        print(totals[["precision", "recall", "f1", "false_positive_rate", "tn", "fp", "fn", "tp"]].round(4))
    print(f"written: {out}")


if __name__ == "__main__":
    main()
