
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.detection.data import (
    FEATURE_COLUMNS,
    FEATURE_COLUMNS_WITHOUT_IP,
    feature_files,
    load_feature_tables,
)
from sentinelai.detection.training import (
    split_by_network,
    tune_random_forest,
    fit_final_model,
    evaluate_test_once,
    repeated_validation_runs,
    save_model_bundle,
    evaluate_rules_baseline,
)
from sentinelai.detection.rules import apply_rules
from sentinelai.detection.agent import DetectionAgent
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.detection.evaluation import evaluate_predictions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--data",
        required=True,
        nargs="+",
        help=(
            "Team-contract feature files or folders, e.g. data/processed "
            "with Habiba's features_<network>.csv.gz files"
        ),
    )
    for name in ("train", "validation", "test"):
        parser.add_argument(
            f"--{name}-networks",
            default=None,
            help=f"Comma-separated {name} networks from the agreed H-6 split",
        )
    parser.add_argument(
        "--db",
        default=None,
        help="Shared-memory SQLite file for the alerts "
        "(default: <output>/sentinelai_shared_memory.db)",
    )
    parser.add_argument(
        "--output",
        default=str(ROOT / "outputs"),
    )
    parser.add_argument(
        "--policy",
        choices=["or", "and"],
        default="or",
    )

    args = parser.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    # M1: Load and validate the shared feature contract.
    df = load_feature_tables(args.data)

    chosen = {
        name: getattr(args, f"{name}_networks")
        for name in ("train", "validation", "test")
    }

    if any(chosen.values()) and not all(chosen.values()):
        parser.error(
            "give all three of --train-networks, --validation-networks "
            "and --test-networks, or none"
        )

    networks = (
        {name: [n.strip() for n in value.split(",") if n.strip()]
         for name, value in chosen.items()}
        if all(chosen.values())
        else None
    )

    split = split_by_network(df, networks=networks)

    print(
        f"Split: {split.mode}; "
        f"train={len(split.train)}, "
        f"validation={len(split.validation)}, "
        f"test={len(split.test)}"
    )

    if split.mode.startswith("DEVELOPMENT_ONLY"):
        print(
            "WARNING: one-network row split is for pipeline "
            "debugging only, not final evaluation."
        )

    # M2: Apply explainable detection rules.
    hits = apply_rules(df)

    rule_table = df[["flow_id", "network"]].copy()
    rule_table["rule_hits"] = [";".join(x) for x in hits]

    rule_table.to_csv(
        output_dir / "m2_rule_hits.csv",
        index=False,
    )

    # M3: Tune the Random Forest using validation data.
    params, tuning = tune_random_forest(split)

    tuning.to_csv(
        output_dir / "m3_validation_tuning.csv",
        index=False,
    )

    (output_dir / "m3_selected_parameters.json").write_text(
        json.dumps(params, indent=2)
    )

    # M4: Repeated validation, final training, and test evaluation.
    repeated_validation_runs(
        split, params
    ).to_csv(
        output_dir / "m4_repeated_validation_runs.csv",
        index=False,
    )

    model, cols = fit_final_model(split, params)

    model_path = output_dir / "malak_random_forest.joblib"

    save_model_bundle(model, params, model_path)

    rf_metrics, rf_prob, rf_pred = evaluate_test_once(
        model,
        split,
        params["threshold"],
    )

    pd.DataFrame({
        "feature": cols,
        "importance": model.feature_importances_,
    }).sort_values(
        "importance",
        ascending=False,
    ).to_csv(
        output_dir / "m4_feature_importance.csv",
        index=False,
    )

    # M6: Compare rules, RF, and hybrid on the same test rows.
    rules_metrics, test_hits, rules_pred = (
        evaluate_rules_baseline(split)
    )

    hybrid_pred = np.logical_or(
        rules_pred,
        rf_pred,
    ).astype(int)

    hybrid_metrics = evaluate_predictions(
        split.test["label"],
        hybrid_pred,
    )

    rows = [
        {"approach": "Rules-only", **rules_metrics},
        {"approach": "RF-only", **rf_metrics},
        {"approach": "Hybrid (RF OR rules)", **hybrid_metrics},
    ]

    # The spec asks for RF-only without IP inputs whenever the model uses them.
    # It is tuned on validation and tested once, exactly like the main model.
    rf_without_ip_metrics = None

    if FEATURE_COLUMNS != FEATURE_COLUMNS_WITHOUT_IP:
        no_ip_params, _ = tune_random_forest(
            split, columns=FEATURE_COLUMNS_WITHOUT_IP
        )
        no_ip_model, _ = fit_final_model(
            split, no_ip_params, columns=FEATURE_COLUMNS_WITHOUT_IP
        )
        rf_without_ip_metrics, _, _ = evaluate_test_once(
            no_ip_model,
            split,
            no_ip_params["threshold"],
            columns=FEATURE_COLUMNS_WITHOUT_IP,
        )
        rows.append(
            {"approach": "RF-only without IP inputs", **rf_without_ip_metrics}
        )

    comparison = pd.DataFrame(rows)

    comparison.to_csv(
        output_dir / "m6_three_way_comparison.csv",
        index=False,
    )

    # M5: Runtime agent receives test rows without ground-truth labels.
    # Use a separate demo database, not the team's production database.
    memory = SharedMemory(
        str(args.db or output_dir / "sentinelai_shared_memory.db")
    )

    agent = DetectionAgent(
        model_path,
        memory,
        decision_policy=args.policy,
    )

    runtime = split.test.drop(
        columns=["label", "label_raw"],
        errors="ignore",
    ).copy()

    alerts = agent.run(runtime)

    (output_dir / "m5_alerts.json").write_text(
        json.dumps(
            alerts,
            indent=2,
            ensure_ascii=False,
        )
    )

    # Save the complete run summary.
    summary = {
        "input_files": [str(path) for path in feature_files(args.data)],
        "model_inputs": list(FEATURE_COLUMNS),
        "split_mode": split.mode,
        "split_networks": {
            key: sorted(
                frame.network.astype(str).unique().tolist()
            )
            for key, frame in [
                ("train", split.train),
                ("validation", split.validation),
                ("test", split.test),
            ]
        },
        "split_rows": {
            "train": len(split.train),
            "validation": len(split.validation),
            "test": len(split.test),
        },
        "selected_validation_parameters": params,
        "test_metrics": {
            "rules_only": rules_metrics,
            "rf_only": rf_metrics,
            "hybrid_or": hybrid_metrics,
            "rf_only_without_ip": rf_without_ip_metrics,
        },
        "alerts_written": len(alerts),
        "model_file": str(model_path),
        "important_warning": (
            "DEVELOPMENT ONLY: a row split within one network "
            "is not a final unseen-network evaluation."
            if split.mode.startswith("DEVELOPMENT_ONLY")
            else
            "Confirm H-6 provenance and split assignments "
            "before presenting."
        ),
    }

    (output_dir / "m1_m6_summary.json").write_text(
        json.dumps(summary, indent=2)
    )

    print("\nM-6 comparison on the same held-out test rows:")

    print(
        comparison[
            [
                "approach",
                "precision",
                "recall",
                "f1",
                "false_positive_rate",
                "tn",
                "fp",
                "fn",
                "tp",
            ]
        ].to_string(index=False)
    )

    print(f"\nAlerts generated: {len(alerts)}")
    print(f"Model saved: {model_path.resolve()}")
    print(f"Outputs: {output_dir.resolve()}")


if __name__ == "__main__":
    main()
