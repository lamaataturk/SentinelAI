"""Research Phase 3, part E: where does the ~14-minute finding delay come from?

    python scripts/research_window_delay.py

Phase 2 measured, per host, first alert time minus first finding START (median -14.3 min:
findings start after alerts). A window's features are only complete at its END, so the
time a finding can be shown to an analyst is the window end. This experiment varies the
window length (5 / 10 / 15 / 30 min) and the boundary offset (0 and half a window), with
everything else fixed (window LOF, 12 past-only features, k=35, fitted on the training
networks without labels, threshold chosen per configuration on santos window labels), and
measures on the five test networks:

* delay: for each attack source host, onset = its first attack flow START (labels, for
  evaluation only); alert availability = END of its first alerted flow at or after onset;
  finding availability = END of its first anomalous window that holds an attack flow;
  also the first anomalous window END regardless of content;
* why: for the first window that holds an attack flow, whether it was anomalous, its
  score / threshold ratio and the share of its flows that are attack flows (dilution);
* FP burden: benign-only anomalous windows per network-day;
* coverage: attack flows / attack hosts inside anomalous windows, unalerted attack flows
  covered, findings and sustained findings (FindingsConfig with that window length);
* stability: offset 0 vs half-window agreement of flagged attack hosts.

No predictive claim is made: this is a decomposition of an observed delay on five
recorded captures.

Writes outputs/phase3/window_delay/: config_summary.csv, host_delays.csv, first_window.csv.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import research_robust_baselines as R  # noqa: E402
from evaluate_investigation_findings import detection_flags  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation import behavior as B  # noqa: E402
from sentinelai.investigation.findings import FindingsConfig, build_findings  # noqa: E402

WINDOWS = (300, 600, 900, 1800)


def epoch(series) -> np.ndarray:
    return ((pd.to_datetime(series, utc=True) - pd.Timestamp(0, tz="UTC")) // pd.Timedelta(seconds=1)).to_numpy()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "detection_run" / "malak_random_forest.joblib")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "phase3" / "window_delay")
    ap.add_argument("--windows", type=int, nargs="+", default=list(WINDOWS))
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    bundle = joblib.load(a.model)
    train = R.load(a.data, NETWORK_SPLIT["train"]).drop(columns=["label", "label_raw"])
    valid = R.load(a.data, NETWORK_SPLIT["validation"])
    tests = {}
    for n in NETWORK_SPLIT["test"]:
        f = R.load(a.data, [n])
        rt = f.drop(columns=["label", "label_raw"])
        alerted = detection_flags(bundle, rt)[0]
        tests[n] = (f, rt, alerted, epoch(f["start_time"]), epoch(f["end_time"]))

    summary, host_rows, first_rows, flagged_hosts = [], [], [], {}
    for W in a.windows:
        for offset in (0, W // 2):
            t0 = time.time()
            wtr, _ = B.host_windows(train, W, offset)
            model = B.LocalDensity(min_rows=50).fit(B.window_matrix(wtr))
            wva, iva = B.host_windows(valid.drop(columns=["label", "label_raw"]), W, offset)
            yva, _ = R.window_labels(valid, iva, len(wva))
            thr = R.best_threshold(yva, model.score(B.window_matrix(wva)))
            explainer = B.RobustZ(min_rows=50).fit(B.window_matrix(wtr))
            cfg = FindingsConfig(window_s=W)
            agg = {"window_min": W / 60, "offset_min": offset / 60, "threshold": thr}
            tot = dict(windows=0, anomalous=0, benign_anomalous=0, days=0.0, attack_flows=0, attack_in_anom=0,
                       unalerted_attack=0, unalerted_attack_in_anom=0, tp=0, fp=0, fn=0, findings=0, sustained=0)
            for n, (f, rt, alerted, ts, te) in tests.items():
                y = f["label"].to_numpy()
                w, idx = B.host_windows(rt, W, offset)
                X = B.window_matrix(w)
                s = model.score(X)
                anom = s >= thr
                yw, attw = R.window_labels(f, idx, len(w))
                flows_w = np.bincount(idx, minlength=len(w))
                days = (ts.max() - ts.min()) / 86400
                tot["windows"] += len(w); tot["anomalous"] += int(anom.sum())
                tot["benign_anomalous"] += int((anom & (yw == 0)).sum()); tot["days"] += days
                tot["tp"] += int((anom & (yw == 1)).sum()); tot["fp"] += int((anom & (yw == 0)).sum())
                tot["fn"] += int((~anom & (yw == 1)).sum())
                af = anom[idx]
                tot["attack_flows"] += int(y.sum()); tot["attack_in_anom"] += int((af & (y == 1)).sum())
                tot["unalerted_attack"] += int(((y == 1) & ~alerted).sum())
                tot["unalerted_attack_in_anom"] += int(((y == 1) & ~alerted & af).sum())
                fnd = build_findings(rt, w, idx, s, explainer.zscores(X), thr, alerted=alerted, cfg=cfg)
                tot["findings"] += len(fnd); tot["sustained"] += sum(x["time_window"]["sustained"] for x in fnd)

                wstart = w["window_start"].to_numpy()
                wsrc = w["src_ip"].to_numpy()
                src = f["src_ip"].to_numpy()
                for host in np.unique(src[y == 1]):
                    hm = src == host
                    onset = ts[hm & (y == 1)].min()
                    al = hm & alerted & (ts >= onset)
                    hw = np.flatnonzero(wsrc == host)
                    att_w = hw[attw[hw] > 0]
                    anom_att = att_w[anom[att_w]]
                    anom_any = hw[anom[hw] & (wstart[hw] + W > onset)]
                    first_att = att_w[np.argmin(wstart[att_w])]
                    row = {"window_min": W / 60, "offset_min": offset / 60, "network": n, "host": host,
                           "attack_flows": int((hm & (y == 1)).sum()),
                           "alert_delay_min": (te[al].min() - onset) / 60 if al.any() else np.nan,
                           "finding_delay_min": (wstart[anom_att].min() + W - onset) / 60 if len(anom_att) else np.nan,
                           "finding_start_delay_min": (wstart[anom_att].min() - onset) / 60 if len(anom_att) else np.nan,
                           "any_anomalous_window_delay_min": (wstart[anom_any].min() + W - onset) / 60 if len(anom_any) else np.nan,
                           "first_attack_window_anomalous": bool(anom[first_att]),
                           "windows_until_first_anomalous_attack_window": int(np.searchsorted(np.sort(wstart[att_w]), wstart[anom_att].min())) if len(anom_att) else np.nan,
                           "first_attack_window_is_host_first_window": bool(wstart[first_att] == wstart[hw].min()),
                           }
                    host_rows.append(row)
                    first_rows.append({"window_min": W / 60, "offset_min": offset / 60, "network": n, "host": host,
                                       "score_over_threshold": float(s[first_att] / thr), "anomalous": bool(anom[first_att]),
                                       "attack_share": float(attw[first_att] / flows_w[first_att]),
                                       "flows": int(flows_w[first_att]),
                                       "is_host_first_window": row["first_attack_window_is_host_first_window"],
                                       "top_deviation": B.explain_window(explainer.zscores(X[first_att:first_att + 1])[0], top=1)[0]["feature"]})
                flagged_hosts[(W, offset, n)] = set(wsrc[anom]) & set(src[y == 1])

            hr = pd.DataFrame([r for r in host_rows if r["window_min"] == W / 60 and r["offset_min"] == offset / 60])
            p = tot["tp"] / max(1, tot["tp"] + tot["fp"]); r = tot["tp"] / max(1, tot["tp"] + tot["fn"])
            summary.append({**agg, "window_precision": p, "window_recall": r, "window_f1": 2 * p * r / max(1e-12, p + r),
                            "benign_anomalous_windows_per_network_day": tot["benign_anomalous"] / tot["days"],
                            "anomalous_windows": tot["anomalous"],
                            "attack_flow_coverage": tot["attack_in_anom"] / tot["attack_flows"],
                            "unalerted_attack_flows_covered": tot["unalerted_attack_in_anom"],
                            "unalerted_attack_flows": tot["unalerted_attack"],
                            "attack_hosts": len(hr), "attack_hosts_flagged": int(hr["finding_delay_min"].notna().sum()),
                            "findings": tot["findings"], "sustained_findings": tot["sustained"],
                            "median_alert_delay_min": hr["alert_delay_min"].median(),
                            "median_finding_delay_min": hr["finding_delay_min"].median(),
                            "median_finding_start_delay_min": hr["finding_start_delay_min"].median(),
                            "median_finding_minus_alert_min": (hr["finding_delay_min"] - hr["alert_delay_min"]).median(),
                            "first_attack_window_anomalous_share": hr["first_attack_window_anomalous"].mean(),
                            "first_attack_window_is_host_first_share": hr["first_attack_window_is_host_first_window"].mean(),
                            "seconds": round(time.time() - t0)})
            print(summary[-1], flush=True)
            pd.DataFrame(summary).to_csv(a.out / "config_summary.csv", index=False)

    stab = []
    for W in a.windows:
        for n in NETWORK_SPLIT["test"]:
            h0, h1 = flagged_hosts.get((W, 0, n), set()), flagged_hosts.get((W, W // 2, n), set())
            stab.append({"window_min": W / 60, "network": n, "flagged_offset0": len(h0), "flagged_offset_half": len(h1),
                         "jaccard": len(h0 & h1) / len(h0 | h1) if h0 | h1 else np.nan})
    pd.DataFrame(stab).to_csv(a.out / "offset_stability.csv", index=False)
    pd.DataFrame(host_rows).to_csv(a.out / "host_delays.csv", index=False)
    pd.DataFrame(first_rows).to_csv(a.out / "first_window.csv", index=False)
    print(pd.DataFrame(summary).round(3).T.to_string())


if __name__ == "__main__":
    main()
