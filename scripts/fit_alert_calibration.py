"""Fit the stage-one alert calibration used by the incident triage (non-test networks only).

    python scripts/fit_alert_calibration.py --data data/processed --out configs/incident_triage.json

Every score is out of sample, like a score on a new network: santos is scored by an RF
(deployed recipe) trained on both training networks; russellmitchell by an RF trained on
shaw and shaw by one trained on russellmitchell. Two isotonic curves P(attack | RF score)
are fitted on the pooled alerts: alerts with a rule hit and alerts without. Only flows
the deployed OR policy would alert on are used, because the triage only sees alerts.

Why pooled and not santos alone (decided before any test incident was scored): santos
has only 2,100 RF-only alerts with 28 attacks, too few for the "without rule" curve.
Test networks are not read. The curves are written as JSON knots (no pickle).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sklearn.ensemble import RandomForestClassifier  # noqa: E402

from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP, load_feature_tables  # noqa: E402
from sentinelai.detection.rules import rule_thresholds, rules_predict  # noqa: E402
from sentinelai.investigation.triage import TRIAGE_VERSION, fit_curve  # noqa: E402

TRAIN = ["russellmitchell", "shaw"]
VALIDATION = "santos"
RF_PARAMS = dict(n_estimators=50, class_weight="balanced", max_depth=None, min_samples_leaf=3,
                 random_state=42, n_jobs=-1)
RF_THRESHOLD = 0.40


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "configs" / "incident_triage.json")
    args = ap.parse_args(argv)
    tables = {n: load_feature_tables([args.data / f"features_{n}.csv.gz"]) for n in TRAIN + [VALIDATION]}

    def scored(train_nets, target):
        train = pd.concat([tables[n] for n in train_nets], ignore_index=True)
        rf = RandomForestClassifier(**RF_PARAMS).fit(train[FEATURE_COLUMNS_WITHOUT_IP].to_numpy(float),
                                                     train["label"].astype(int).to_numpy())
        t = tables[target]
        return (rf.predict_proba(t[FEATURE_COLUMNS_WITHOUT_IP].to_numpy(float))[:, 1],
                np.array(rules_predict(t, rule_thresholds()), bool), t["label"].astype(int).to_numpy())

    parts = [scored(TRAIN, VALIDATION), scored(["shaw"], "russellmitchell"), scored(["russellmitchell"], "shaw")]
    score = np.concatenate([p[0] for p in parts])
    rule = np.concatenate([p[1] for p in parts])
    y = np.concatenate([p[2] for p in parts])
    alerted = (score >= RF_THRESHOLD) | rule
    curves = {
        "with_rule": fit_curve(score[alerted & rule], y[alerted & rule]),
        "without_rule": fit_curve(score[alerted & ~rule], y[alerted & ~rule]),
    }
    files = {n: hashlib.sha256((args.data / f"features_{n}.csv.gz").read_bytes()).hexdigest()[:16]
             for n in TRAIN + [VALIDATION]}
    cfg = {"version": TRIAGE_VERSION, "calibrated_on": sorted(TRAIN + [VALIDATION]),
           "stage_one_scores": "out of sample: santos <- RF(train); russellmitchell <- RF(shaw); shaw <- RF(russellmitchell)",
           "rf_params": {k: v for k, v in RF_PARAMS.items() if k != "n_jobs"}, "rf_threshold": RF_THRESHOLD,
           "rule_thresholds": rule_thresholds(), "input_sha256_16": files,
           "note": "P(attack | RF score) for alerts with / without a rule hit; non-test networks, out-of-sample RF scores.",
           "curves": curves}
    args.out.write_text(json.dumps(cfg, indent=1) + "\n")
    print({k: (v["n"], v["positives"], len(v["x"])) for k, v in curves.items()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
