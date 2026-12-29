"""Do time-series features help the Random Forest? And is the duration column usable?

    python scripts/evaluate_time_series_features.py --data data/processed --out outputs/time_series

The deployed forest does not get the start time as an input. Here the start times of the source host's earlier flows
become seven features (add_time_series). They only use flows that started strictly before the scored flow.

Rule, fixed before running: adopt them only if, at the threshold in use (0.40), the mean F1 over the held-out non-test
networks is higher than with the 11 features and no network gets worse by more than 0.01. The test networks are scored
afterwards, for information. The decision uses seed 42, like the project; seeds 43 and 44 only show how much the
result depends on chance.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT, ROOT / "scripts"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from evaluate_fusion import DEPLOYED, N_ESTIMATORS, NON_TEST, proba  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP  # noqa: E402
from sentinelai.detection.evaluation import evaluate_predictions  # noqa: E402

SEEDS = (42, 43, 44)
LAST = 10                       # flows in the "recent gaps" features
NO_HISTORY = 86_400.0           # seconds; used when the host has no earlier flow
TIME_FEATURES = ["ts_gap_prev_s", "ts_gap_mean_s", "ts_gap_std_s", "ts_conn_1min", "ts_conn_60min",
                 "ts_burst_ratio", "ts_bytes_mean_last10"]


def add_time_series(df: pd.DataFrame) -> pd.DataFrame:
    """Seven past-only features per flow from the source host's own flow times (seconds in column "t")."""
    out = np.zeros((len(df), len(TIME_FEATURES)))
    t_all, size = df["t"].to_numpy(float), df["bytes"].to_numpy(float)
    for rows in df.groupby("src_ip", sort=False).indices.values():
        rows = rows[np.argsort(t_all[rows], kind="stable")]
        t = t_all[rows]
        past = np.searchsorted(t, t, side="left")                    # flows strictly before this one
        first = np.maximum(past - LAST, 0)
        n = past - first
        gaps = np.diff(t, prepend=t[0])
        sums = [np.concatenate([[0.0], np.cumsum(v)]) for v in (gaps, gaps ** 2, size[rows])]
        k = np.maximum(n - 1, 0)                                     # gaps between the last n flows
        lo = np.minimum(first + 1, past)
        mean = np.where(k > 0, (sums[0][past] - sums[0][lo]) / np.maximum(k, 1), NO_HISTORY)
        var = np.where(k > 0, (sums[1][past] - sums[1][lo]) / np.maximum(k, 1) - mean ** 2, 0.0)
        one, five, hour = (past - np.searchsorted(t, t - w, side="left") for w in (60, 300, 3600))
        out[rows] = np.column_stack([
            np.where(past > 0, t - t[np.maximum(past - 1, 0)], NO_HISTORY), mean, np.sqrt(np.maximum(var, 0)), one, hour,
            np.where(hour > 0, 12.0 * five / np.maximum(hour, 1), 0.0),      # 1 = the last 5 minutes are as busy as the hour
            np.where(n > 0, (sums[2][past] - sums[2][first]) / np.maximum(n, 1), 0.0)])
    return pd.DataFrame(out, columns=TIME_FEATURES, index=df.index)


def forest(parts: list[dict], seed: int) -> RandomForestClassifier:
    """The deployed settings; only the inputs and the seed change."""
    return RandomForestClassifier(n_estimators=N_ESTIMATORS, class_weight="balanced", n_jobs=-1, random_state=seed,
                                  max_depth=DEPLOYED["max_depth"], min_samples_leaf=DEPLOYED["min_samples_leaf"]
                                  ).fit(pd.concat([d["X"] for d in parts], ignore_index=True),
                                        np.concatenate([d["y"] for d in parts]))


def load(folder: Path, network: str) -> dict:
    df = pd.read_csv(folder / f"features_{network}.csv.gz",
                     usecols=["start_time", "src_ip", "label", "label_raw", *FEATURE_COLUMNS_WITHOUT_IP])
    start = pd.to_datetime(df["start_time"], utc=True, format="ISO8601")
    df["t"] = (start - start.min()).dt.total_seconds()
    base = df[FEATURE_COLUMNS_WITHOUT_IP].astype(float)
    return {"base": base, "both": pd.concat([base, add_time_series(df)], axis=1), "y": df["label"].to_numpy(int),
            "raw": df["label_raw"].astype(str).to_numpy()}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "time_series")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    t = DEPLOYED["threshold"]
    names = {"base": "11 features", "both": "11 + 7 time-series features"}

    nets = {n: load(args.data, n) for n in NON_TEST}
    view = lambda d, k: {"X": d[k], "y": d["y"]}                      # noqa: E731
    rows = []
    for seed in SEEDS:
        for held in NON_TEST:
            for k, name in names.items():
                p = proba(forest([view(nets[n], k) for n in NON_TEST if n != held], seed), nets[held][k])
                rows.append({"seed": seed, "scope": held, "features": name, "roc_auc": roc_auc_score(nets[held]["y"], p),
                             **evaluate_predictions(nets[held]["y"], (p >= t).astype(int))})
    f1 = pd.DataFrame(rows).query("seed == @SEEDS[0]").pivot(index="scope", columns="features", values="f1")
    change = f1[names["both"]] - f1[names["base"]]
    decision = {"rule": "higher mean F1 on held-out non-test networks and no network worse by more than 0.01",
                "mean_f1": f1.mean().to_dict(), "change_per_network": change.to_dict(),
                "adopt": bool(change.mean() > 0 and (change >= -0.01).all())}
    (args.out / "decision.json").write_text(json.dumps(decision, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(decision, indent=2), flush=True)

    models = {(seed, k): forest([view(d, k) for d in nets.values()], seed) for seed in SEEDS for k in names}
    pd.Series(models[SEEDS[0], "both"].feature_importances_, index=nets["santos"]["both"].columns, name="importance"
              ).sort_values(ascending=False).to_csv(args.out / "importance.csv")
    ys, raws, ps = [], [], {key: [] for key in models}
    seconds = [(d["base"]["duration_s"].to_numpy(), d["y"]) for d in nets.values()]
    for n in NETWORK_SPLIT["test"]:
        d = load(args.data, n)
        ys.append(d["y"]); raws.append(d["raw"])
        seconds.append((d["base"]["duration_s"].to_numpy(), d["y"]))
        for key, m in models.items():
            p = proba(m, d[key[1]])
            ps[key].append(p)
            if key[0] == SEEDS[0]:
                rows.append({"seed": key[0], "scope": n, "features": names[key[1]], "roc_auc": roc_auc_score(d["y"], p),
                             **evaluate_predictions(d["y"], (p >= t).astype(int))})
    y, raw = np.concatenate(ys), np.concatenate(raws)
    steps = {}
    for (seed, k), parts in ps.items():
        p = np.concatenate(parts)
        rows.append({"seed": seed, "scope": "ALL TEST", "features": names[k], "roc_auc": roc_auc_score(y, p),
                     **evaluate_predictions(y, (p >= t).astype(int))})
        if seed == SEEDS[0]:
            steps[names[k]] = pd.Series(p[y == 1] >= t).groupby(raw[y == 1]).mean()
    steps = pd.DataFrame(steps).assign(flows=pd.Series(raw[y == 1]).value_counts()).sort_values("flows", ascending=False)
    steps.to_csv(args.out / "recall_per_attack_step.csv")
    print(steps.head(9).round(3).to_string())
    table = pd.DataFrame(rows)
    table.to_csv(args.out / "results.csv", index=False)
    print(table[["seed", "scope", "features", "precision", "recall", "f1", "false_positive_rate", "roc_auc"]].round(3).to_string(index=False))

    d, y = (np.concatenate(v) for v in zip(*seconds))
    duration = pd.DataFrame([{"flows": name, "count": int(m.sum()), "exactly 0": float((d[m] == 0).mean()),
                              "under 1 ms": float((d[m] < 0.001).mean()), "median_s": float(np.median(d[m])),
                              "p99_s": float(np.quantile(d[m], .99)), "different values": int(len(np.unique(d[m])))}
                             for name, m in (("Normal", y == 0), ("Attack", y == 1))])
    duration.to_csv(args.out / "duration.csv", index=False)
    print(duration.to_string(index=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
