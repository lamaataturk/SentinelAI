"""Research Phase 3, part A: does the LOF result hold across network-level configurations?

    python scripts/research_lof_network_validation.py

Three rotations of the three non-test networks (russellmitchell, shaw, santos): fit on two
WITHOUT labels, choose the threshold on the third (its labels; never a test network's),
then score the five test networks (fox, harrison, wardbeck, wheeler, wilson) once.
A second, fully label-free threshold is also reported: the 99th percentile of the scores
on the fitting networks themselves.

Leakage controls
* no test label is used for fitting or for any threshold; test labels are joined only to
  compute the metrics after scoring;
* networks are separate captures: no flow or window of a test network is in a fit;
* window features are past-only (behavior.host_windows), so a window never sees the future;
* every random choice uses behavior.SEED (42).

Variants (flow unit: LOF on the 9 log features, stratified by service unless "global"):
    service k20 / k35 / k60, global k35, service k35 50k-row sample,
    service k35 benign-only reference (fit networks' attack flows removed: a reference
    that USES fit-network labels, to measure contamination)
Window unit (LOF on the 12 window features): k20 / k35 / k60, and k35 benign-only.

Investigation value, not only detection: per test network also the share of attack source
hosts with >= 1 anomalous window and the attack flows in anomalous windows that the
Detection Agent (RF OR tuned rules) did not alert on.

Writes outputs/phase3/lof_validation/: per_network.csv, summary.csv, summary.json.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import research_robust_baselines as R  # noqa: E402
from evaluate_investigation_findings import detection_flags  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation import behavior as B  # noqa: E402

DEV = ["russellmitchell", "shaw", "santos"]
ROTATIONS = [(("russellmitchell", "shaw"), "santos"), (("russellmitchell", "santos"), "shaw"),
             (("shaw", "santos"), "russellmitchell")]
FLOW_VARIANTS = {
    "flow service k35": dict(strat="service", k=35, max_rows=20000, benign=False),
    "flow service k20": dict(strat="service", k=20, max_rows=20000, benign=False),
    "flow service k60": dict(strat="service", k=60, max_rows=20000, benign=False),
    "flow global k35": dict(strat=None, k=35, max_rows=20000, benign=False),
    "flow service k35 50k": dict(strat="service", k=35, max_rows=50000, benign=False),
    "flow service k35 benign-only ref": dict(strat="service", k=35, max_rows=20000, benign=True),
}
WINDOW_VARIANTS = {
    "window k35": dict(k=35, benign=False), "window k20": dict(k=20, benign=False),
    "window k60": dict(k=60, benign=False), "window k35 benign-only ref": dict(k=35, benign=True),
}


def metrics(y, s, t) -> dict:
    pred = (s >= t).astype(int)
    out = R.prf(y, pred)
    neg = y == 0
    out["fpr"] = float(pred[neg].mean()) if neg.any() else np.nan
    out.update(R.ranked(y, s))
    return out


def prepare(data: Path, net: str, bundle) -> dict:
    f = R.load(data, [net])
    y = f["label"].to_numpy()
    runtime = f.drop(columns=["label", "label_raw"])
    w, idx = B.host_windows(runtime)
    yw, attw = R.window_labels(f, idx, len(w))
    d = {"X": B.flow_matrix(runtime), "svc": B.service_group(runtime["dst_port"], runtime["protocol"]), "y": y,
         "W": B.window_matrix(w), "yw": yw, "idx": idx, "src": runtime["src_ip"].to_numpy(),
         "w_src": w["src_ip"].to_numpy()}
    if bundle is not None:
        d["alerted"] = detection_flags(bundle, runtime)[0]
    return d


def ci95(values) -> tuple[float, float]:
    v = np.asarray([x for x in values if np.isfinite(x)])
    if len(v) < 2:
        return (np.nan, np.nan)
    h = stats.t.ppf(0.975, len(v) - 1) * v.std(ddof=1) / np.sqrt(len(v))
    return (float(v.mean() - h), float(v.mean() + h))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "detection_run" / "malak_random_forest.joblib")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "phase3" / "lof_validation")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    bundle = joblib.load(a.model)
    t0 = time.time()
    nets = {n: prepare(a.data, n, None) for n in DEV}
    tests = {n: prepare(a.data, n, bundle) for n in NETWORK_SPLIT["test"]}
    print(f"prepared in {time.time() - t0:.0f}s", flush=True)

    rows = []
    for fit_nets, thr_net in ROTATIONS:
        rot = f"fit {'+'.join(fit_nets)} / threshold {thr_net}"
        for name, v in {**FLOW_VARIANTS, **WINDOW_VARIANTS}.items():
            t = time.time()
            flow = name.startswith("flow")
            if flow:
                X = np.vstack([nets[n]["X"] for n in fit_nets])
                g = np.concatenate([nets[n]["svc"] for n in fit_nets]) if v["strat"] else None
                keep = np.concatenate([nets[n]["y"] == 0 for n in fit_nets]) if v["benign"] else np.ones(len(X), bool)
                m = B.LocalDensity(n_neighbors=v["k"], max_rows=v["max_rows"]).fit(X[keep], None if g is None else g[keep])
                score = lambda d: m.score(d["X"], d["svc"] if v["strat"] else None)  # noqa: E731
                ykey = "y"
            else:
                X = np.vstack([nets[n]["W"] for n in fit_nets])
                keep = np.concatenate([nets[n]["yw"] == 0 for n in fit_nets]) if v["benign"] else np.ones(len(X), bool)
                m = B.LocalDensity(min_rows=50, n_neighbors=v["k"]).fit(X[keep])
                score = lambda d: m.score(d["W"])  # noqa: E731
                ykey = "yw"
            fit_scores = np.concatenate([score(nets[n]) for n in fit_nets])
            t_free = float(np.quantile(fit_scores, 0.99))
            s_thr = score(nets[thr_net])
            t_val = R.best_threshold(nets[thr_net][ykey], s_thr)
            for tn, d in tests.items():
                s = score(d)
                for tname, thr in (("validation F1", t_val), ("label-free p99", t_free)):
                    r = {"rotation": rot, "variant": name, "unit": "flow" if flow else "window", "threshold_rule": tname,
                         "threshold": thr, "test_network": tn, **metrics(d[ykey], s, thr)}
                    if not flow:
                        anom_w = s >= thr
                        anom_flow = anom_w[d["idx"]]
                        att_src = set(d["src"][d["y"] == 1])
                        r["attack_hosts"] = len(att_src)
                        r["attack_host_coverage"] = (len(att_src & set(d["w_src"][anom_w])) / len(att_src)) if att_src else np.nan
                        r["unalerted_attack_flows"] = int(((d["y"] == 1) & ~d["alerted"]).sum())
                        r["unalerted_attack_flows_in_anomalous_windows"] = int(((d["y"] == 1) & ~d["alerted"] & anom_flow).sum())
                        r["anomalous_windows"] = int(anom_w.sum())
                    rows.append(r)
            print(f"{rot} | {name}: {time.time() - t:.0f}s", flush=True)
            pd.DataFrame(rows).to_csv(a.out / "per_network.csv", index=False)

    df = pd.DataFrame(rows)
    keys = ["unit", "variant", "threshold_rule"]
    cols = ["precision", "recall", "f1", "pr_auc", "fpr"]
    summ = []
    for k, g in df.groupby(keys):
        row = dict(zip(keys, k))
        for c in cols:
            per_net = g.groupby("test_network")[c].mean()        # mean over rotations, per network
            row[f"{c}_mean"] = float(g[c].mean())
            row[f"{c}_std_networks"] = float(per_net.std(ddof=1))
            row[f"{c}_std_rotations"] = float(g.groupby("rotation")[c].mean().std(ddof=1))
            lo, hi = ci95(per_net.to_numpy())
            row[f"{c}_ci95_lo"], row[f"{c}_ci95_hi"] = lo, hi
            row[f"{c}_min_network"] = float(per_net.min())
        if k[0] == "window":
            row["attack_host_coverage_mean"] = float(g["attack_host_coverage"].mean())
            row["unalerted_attack_flows_in_anomalous_windows_mean"] = float(g["unalerted_attack_flows_in_anomalous_windows"].mean())
        summ.append(row)
    S = pd.DataFrame(summ)
    S.to_csv(a.out / "summary.csv", index=False)
    (a.out / "summary.json").write_text(json.dumps({"rotations": [list(r[0]) + [r[1]] for r in ROTATIONS],
                                                    "seconds": round(time.time() - t0), "rows": len(df)}, indent=1))
    print(S[keys + ["f1_mean", "f1_std_networks", "pr_auc_mean", "fpr_mean", "f1_min_network"]].round(3).to_string())


if __name__ == "__main__":
    main()
