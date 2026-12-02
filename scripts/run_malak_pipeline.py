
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

from sentinelai.contracts.features import IP_MODEL_FEATURES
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
from sentinelai.detection.rules import (
    PROVISIONAL_RULE_THRESHOLDS,
    SANTOS_ONLY_RULE_THRESHOLDS,
    apply_rules,
    tune_rule_thresholds,
)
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

    def timed(function, *args, **kwargs):
        started = time.perf_counter()
        result = function(*args, **kwargs)
        return result, time.perf_counter() - started

    # M2/M3: Tune the rule thresholds on the non-test networks (train and
    # validation), scoring each network separately and ranking by the mean F1.
    # Rules learn nothing from data, so the training networks are fair to use; the
    # test networks are never read. (Tuned on santos alone, the DNS size threshold
    # landed above the exfiltration size of the other networks.)
    non_test = pd.concat([split.train, split.validation], ignore_index=True)
    (rule_thresholds, rule_tuning), rule_tuning_seconds = timed(
        tune_rule_thresholds, non_test, by_network=True
    )

    rule_tuning.to_csv(
        output_dir / "m3_rule_threshold_tuning.csv",
        index=False,
    )

    (output_dir / "m3_rule_thresholds.json").write_text(
        json.dumps(
            {
                "tuned_on": "train and validation networks, mean F1 per network",
                "tuning_networks": sorted(
                    non_test["network"].astype(str).unique()
                ),
                "santos_only": SANTOS_ONLY_RULE_THRESHOLDS,
                "provisional": PROVISIONAL_RULE_THRESHOLDS,
                "tuned": rule_thresholds,
                "validation_metrics_tuned": {
                    k: (v.item() if hasattr(v, "item") else v)
                    for k, v in rule_tuning.iloc[0].to_dict().items()
                },
            },
            indent=2,
        )
    )

    print(f"Rule thresholds tuned on the non-test networks: {rule_thresholds}")

    # M2: Apply the explainable detection rules (tuned thresholds).
    hits = apply_rules(df, rule_thresholds)

    rule_table = df[["flow_id", "network"]].copy()
    rule_table["rule_hits"] = [";".join(x) for x in hits]

    rule_table.to_csv(
        output_dir / "m2_rule_hits.csv",
        index=False,
    )

    # M3: Tune the Random Forest using validation data.
    (params, tuning), rf_tuning_seconds = timed(tune_random_forest, split)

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

    (model, cols), rf_fit_seconds = timed(fit_final_model, split, params)

    model_path = output_dir / "malak_random_forest.joblib"

    save_model_bundle(
        model, params, model_path, rule_thresholds=rule_thresholds
    )

    (rf_metrics, rf_prob, rf_pred), rf_test_seconds = timed(
        evaluate_test_once,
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

    # M6: Compare every approach on the same held-out test rows.
    (provisional_metrics, _, _), provisional_seconds = timed(
        evaluate_rules_baseline, split, PROVISIONAL_RULE_THRESHOLDS
    )
    (santos_only_metrics, _, _), santos_only_seconds = timed(
        evaluate_rules_baseline, split, SANTOS_ONLY_RULE_THRESHOLDS
    )
    (rules_metrics, test_hits, rules_pred), rules_seconds = timed(
        evaluate_rules_baseline, split, rule_thresholds
    )

    def hybrid(rf_predictions, policy):
        combine = np.logical_or if policy == "or" else np.logical_and
        return evaluate_predictions(
            split.test["label"],
            combine(rules_pred, rf_predictions).astype(int),
        )

    hybrid_metrics = hybrid(rf_pred, "or")
    hybrid_and_metrics = hybrid(rf_pred, "and")

    with_ip = FEATURE_COLUMNS != FEATURE_COLUMNS_WITHOUT_IP
    rf_label = "RF-only (with IP inputs)" if with_ip else "RF-only (no IP inputs)"
    hybrid_label = "with IP" if with_ip else "no IP"

    rows = [
        {"approach": "Rules-only (provisional thresholds)",
         "settings": json.dumps(PROVISIONAL_RULE_THRESHOLDS),
         "test_seconds": provisional_seconds, **provisional_metrics},
        {"approach": "Rules-only (tuned on santos only, superseded)",
         "settings": json.dumps(SANTOS_ONLY_RULE_THRESHOLDS),
         "test_seconds": santos_only_seconds, **santos_only_metrics},
        {"approach": "Rules-only (tuned on the non-test networks)",
         "settings": json.dumps(rule_thresholds),
         "tuning_seconds": rule_tuning_seconds,
         "test_seconds": rules_seconds, **rules_metrics},
        {"approach": rf_label,
         "settings": json.dumps(params),
         "tuning_seconds": rf_tuning_seconds, "fit_seconds": rf_fit_seconds,
         "test_seconds": rf_test_seconds, **rf_metrics},
        {"approach": f"Hybrid OR (RF {hybrid_label} + tuned rules)", **hybrid_metrics},
        {"approach": f"Hybrid AND (RF {hybrid_label} + tuned rules)", **hybrid_and_metrics},
    ]

    # M-6 always reports the other IP setting too (team decision on IP inputs):
    # with IP inputs off, RF-only WITH the encoded IP columns; with them on, RF-only
    # without. It is tuned on validation and tested once, exactly like the main model.
    alt_columns = (
        FEATURE_COLUMNS_WITHOUT_IP if with_ip
        else FEATURE_COLUMNS_WITHOUT_IP + list(IP_MODEL_FEATURES)
    )
    alt_tag = "no_ip" if with_ip else "with_ip"
    alt_label = "no IP" if with_ip else "with IP"

    (alt_params, _), alt_tuning_seconds = timed(
        tune_random_forest, split, columns=alt_columns
    )
    repeated_validation_runs(
        split, alt_params, columns=alt_columns
    ).to_csv(
        output_dir / f"m4_repeated_validation_runs_{alt_tag}.csv",
        index=False,
    )
    (alt_model, _), alt_fit_seconds = timed(
        fit_final_model, split, alt_params, columns=alt_columns,
    )
    (alt_metrics, _, alt_pred), alt_test_seconds = timed(
        evaluate_test_once, alt_model, split, alt_params["threshold"],
        columns=alt_columns,
    )
    rows.append(
        {"approach": f"RF-only ({alt_label} inputs)",
         "settings": json.dumps(alt_params),
         "tuning_seconds": alt_tuning_seconds,
         "fit_seconds": alt_fit_seconds,
         "test_seconds": alt_test_seconds,
         **alt_metrics}
    )
    rows.append({"approach": f"Hybrid OR (RF {alt_label} + tuned rules)", **hybrid(alt_pred, "or")})
    rows.append({"approach": f"Hybrid AND (RF {alt_label} + tuned rules)", **hybrid(alt_pred, "and")})
    pd.DataFrame({
        "feature": alt_columns,
        "importance": alt_model.feature_importances_,
    }).sort_values("importance", ascending=False).to_csv(
        output_dir / f"m4_feature_importance_{alt_tag}.csv", index=False
    )
    save_model_bundle(
        alt_model, alt_params,
        output_dir / f"malak_random_forest_{alt_tag}.joblib",
        columns=alt_columns,
        rule_thresholds=rule_thresholds,
    )
    rf_without_ip_metrics = rf_metrics if not with_ip else alt_metrics
    rf_with_ip_metrics = rf_metrics if with_ip else alt_metrics

    comparison = pd.DataFrame(rows)

    comparison.to_csv(
        output_dir / "m6_three_way_comparison.csv",
        index=False,
    )

    # Per test network, so one network cannot hide behind the total.
    per_network = []
    labels = split.test["label"].to_numpy()
    networks = split.test["network"].astype(str).to_numpy()
    for network in sorted(set(networks)):
        mask = networks == network
        for name, predicted in (
            ("Rules-only (tuned)", rules_pred),
            (rf_label, rf_pred),
            (f"Hybrid OR (RF {hybrid_label})",
             np.logical_or(rules_pred, rf_pred).astype(int)),
        ):
            per_network.append({
                "network": network,
                "approach": name,
                **evaluate_predictions(labels[mask], np.asarray(predicted)[mask]),
            })
    pd.DataFrame(per_network).to_csv(
        output_dir / "m6_per_network.csv", index=False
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
            "rf_only_deployed": rf_metrics,
            "hybrid_or": hybrid_metrics,
            "rf_only_without_ip": rf_without_ip_metrics,
            "rf_only_with_ip": rf_with_ip_metrics,
            "rules_only_provisional": provisional_metrics,
            "hybrid_and": hybrid_and_metrics,
        },
        "rule_thresholds": {
            "provisional": PROVISIONAL_RULE_THRESHOLDS,
            "tuned_on_validation": rule_thresholds,
        },
        "use_ip_as_model_input": with_ip,
        f"selected_validation_parameters_{alt_tag}": alt_params,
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
                "accuracy",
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
