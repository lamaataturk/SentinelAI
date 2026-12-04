"""Sliding vs tumbling 15-minute host windows for behavioural findings (Phase 4, decision 2).

    python scripts/research_sliding_windows.py

A. baseline: 15-minute tumbling windows (offset 0), as in Phase 2/3.
B. sliding: 15-minute windows evaluated every 5 minutes = the union of the tumbling grids at
   offsets 0, 5 and 10 minutes, so every flow is in three windows.

Same window LOF (12 past-only features, k=35) fitted once on the training networks without
labels; the threshold is chosen on santos separately for A and B (best window F1). Each test
network is scored once per design.

So that overlap cannot inflate anything:
* coverage is counted per FLOW (a flow is covered if any window holding it is anomalous);
* overlapping or touching anomalous windows of the same host are merged into one EPISODE, and
  the false-positive burden and the duplicate rate are measured on episodes (for both designs);
* latency per attack host = end of its first anomalous window holding an attack flow, minus
  the start of its first attack flow (labels used only for this evaluation).

Writes outputs/phase4/sliding_windows.json and sliding_per_network.csv.
"""
from __future__ import annotations

import json
import sys
import time
import tracemalloc
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import research_robust_baselines as R  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation import behavior as B  # noqa: E402

W = 900
DESIGNS = {"A tumbling 15 min": (0,), "B sliding 15 min every 5 min": (0, 300, 600)}
OUT = ROOT / "outputs" / "phase4"


def epoch(series) -> np.ndarray:
    return ((pd.to_datetime(series, utc=True) - pd.Timestamp(0, tz="UTC")) // pd.Timedelta(seconds=1)).to_numpy()


def windows_for(frame, offsets):
    """All windows of the design: (window table with offset column, flow->window index per offset)."""
    parts, idxs = [], []
    for off in offsets:
        w, idx = B.host_windows(frame, W, off)
        parts.append(w.assign(offset=off))
        idxs.append(idx)
    return parts, idxs


def episodes(rows: pd.DataFrame) -> list[tuple]:
    """Merge anomalous windows of one host that overlap or touch into episodes (host, start, end)."""
    out = []
    for host, g in rows.sort_values("window_start").groupby("src_ip"):
        start = end = None
        for s in g["window_start"].to_numpy():
            if start is None or s > end:
                if start is not None:
                    out.append((host, start, end))
                start, end = s, s + W
            else:
                end = max(end, s + W)
        out.append((host, start, end))
    return out


def evaluate_design(model, thr, frame, labels, offsets):
    tracemalloc.start()
    t0 = time.perf_counter()
    parts, idxs = windows_for(frame, offsets)
    scores = [model.score(B.window_matrix(w)) for w in parts]
    seconds = time.perf_counter() - t0
    peak_mb = tracemalloc.get_traced_memory()[1] / 1e6
    tracemalloc.stop()
    y = labels["label"].to_numpy()
    ts = epoch(labels["start_time"])
    src = frame["src_ip"].to_numpy()
    covered = np.zeros(len(frame), bool)
    anom_rows = []
    for w, idx, s in zip(parts, idxs, scores):
        anom = s >= thr
        covered |= anom[idx]
        att_in_w = np.bincount(idx, weights=y, minlength=len(w)) > 0
        anom_rows.append(w.assign(anomalous=anom, attack=att_in_w)[anom])
    anom_df = pd.concat(anom_rows, ignore_index=True) if anom_rows else pd.DataFrame()
    eps = episodes(anom_df) if len(anom_df) else []
    # an episode is benign when no attack flow of that host falls inside it
    att_host_times = pd.DataFrame({"src_ip": src[y == 1], "t": ts[y == 1]})
    benign_eps = 0
    by_host = {h: np.sort(g["t"].to_numpy()) for h, g in att_host_times.groupby("src_ip")}
    for host, s0, e0 in eps:
        t = by_host.get(host)
        if t is None or not ((t >= s0) & (t < e0)).any():
            benign_eps += 1
    # latency per attack host
    delays = []
    for host, t in by_host.items():
        onset = t.min()
        hostwin = anom_df[(anom_df["src_ip"] == host) & anom_df["attack"]] if len(anom_df) else anom_df
        if len(hostwin):
            delays.append((hostwin["window_start"].min() + W - onset) / 60)
    days = (ts.max() - ts.min()) / 86400
    return {"windows_scored": int(sum(len(w) for w in parts)), "anomalous_windows": int(len(anom_df)),
            "episodes": len(eps), "benign_episodes_per_day": benign_eps / days,
            "duplicate_window_share": 1 - len(eps) / len(anom_df) if len(anom_df) else 0.0,
            "attack_flow_coverage": float(covered[y == 1].mean()),
            "benign_flow_share_covered": float(covered[y == 0].mean()),
            "attack_hosts": len(by_host), "attack_hosts_flagged": len(delays),
            "median_latency_min": float(np.median(delays)) if delays else None,
            "flagged_attack_hosts": sorted({h for h, _, _ in eps} & set(by_host)),
            "score_seconds": round(seconds, 1), "peak_memory_mb": round(peak_mb, 1)}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    train = R.load(ROOT / "data" / "processed", NETWORK_SPLIT["train"]).drop(columns=["label", "label_raw"])
    wtr, _ = B.host_windows(train, W, 0)
    model = B.LocalDensity(min_rows=50).fit(B.window_matrix(wtr))
    valid = R.load(ROOT / "data" / "processed", NETWORK_SPLIT["validation"])
    rv = valid.drop(columns=["label", "label_raw"])
    thresholds, result = {}, {"window_s": W, "designs": {}}
    for name, offsets in DESIGNS.items():              # threshold per design, validation only
        parts, idxs = windows_for(rv, offsets)
        ys = [R.window_labels(valid, idx, len(w))[0] for w, idx in zip(parts, idxs)]
        ss = [model.score(B.window_matrix(w)) for w in parts]
        thresholds[name] = R.best_threshold(np.concatenate(ys), np.concatenate(ss))
        result["designs"][name] = {"threshold_on_santos": thresholds[name],
                                   "validation": evaluate_design(model, thresholds[name], rv, valid, offsets)}
        print(name, "santos", {k: v for k, v in result["designs"][name]["validation"].items()
                                if k != "flagged_attack_hosts"}, flush=True)
    rows = []
    for net in NETWORK_SPLIT["test"]:
        f = R.load(ROOT / "data" / "processed", [net])
        rt = f.drop(columns=["label", "label_raw"])
        for name, offsets in DESIGNS.items():
            r = evaluate_design(model, thresholds[name], rt, f, offsets)
            rows.append({"network": net, "design": name, **{k: v for k, v in r.items() if k != "flagged_attack_hosts"},
                         "flagged_attack_hosts_list": ";".join(r["flagged_attack_hosts"])})
            print(net, name, {k: v for k, v in r.items() if k != "flagged_attack_hosts"}, flush=True)
    per = pd.DataFrame(rows)
    per.to_csv(OUT / "sliding_per_network.csv", index=False)
    for name in DESIGNS:
        part = per[per["design"] == name]
        result["designs"][name]["test"] = {
            "median_latency_min_mean_over_networks": float(part["median_latency_min"].mean()),
            "attack_flow_coverage_mean": float(part["attack_flow_coverage"].mean()),
            "benign_episodes_per_day_mean": float(part["benign_episodes_per_day"].mean()),
            "duplicate_window_share_mean": float(part["duplicate_window_share"].mean()),
            "episodes_total": int(part["episodes"].sum()), "score_seconds_total": float(part["score_seconds"].sum()),
            "peak_memory_mb_max": float(part["peak_memory_mb"].max())}
    a = per[per["design"] == list(DESIGNS)[0]].set_index("network")["flagged_attack_hosts_list"]
    b = per[per["design"] == list(DESIGNS)[1]].set_index("network")["flagged_attack_hosts_list"]
    result["flagged_attack_host_jaccard"] = {n: (lambda x, y: len(x & y) / len(x | y) if x | y else None)(
        set(filter(None, a[n].split(";"))), set(filter(None, b[n].split(";")))) for n in a.index}
    (OUT / "sliding_windows.json").write_text(json.dumps(result, indent=2, default=str) + "\n")
    print(json.dumps({k: v.get("test") for k, v in result["designs"].items()}, indent=2))
    print("jaccard", result["flagged_attack_host_jaccard"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
