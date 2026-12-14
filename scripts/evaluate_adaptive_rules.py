"""Compare rule-threshold policies for the streaming Detection Agent (14 Dec 2026).

    python scripts/evaluate_adaptive_rules.py --networks santos            # validation: choose here
    python scripts/evaluate_adaptive_rules.py --networks fox --start 2022-01-17T23:55Z --end 2022-01-19T00:00Z

Replays each network from its original archive through the streaming Detection Agent only
(no other agents, no waiting), once per policy, and scores the alerts against the labels
AFTER the replay (labels never reach the agent). The policy is chosen on validation data
(santos, the H-6 validation network) and only reported on the test networks, as for the
published rule thresholds.

Writes <out>/adaptive_policy_comparison.csv and .md.
"""
from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.detection.adaptive import DEFAULT_BOUNDS, WIDE_BOUNDS, AdaptivePolicy, ThresholdStore  # noqa: E402
from sentinelai.detection.stream import StreamingDetectionAgent  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.streaming.replay import FlowReplayer, load_network_flows  # noqa: E402

TUNED_FLOOR = DEFAULT_BOUNDS           # the default since 14 Dec 2026

POLICIES = {
    "fixed": None,
    "adaptive_default": AdaptivePolicy(bounds=WIDE_BOUNDS),     # the first default (floors 5/300/350)
    "adaptive_tuned_floor": AdaptivePolicy(bounds=TUNED_FLOOR),
    "adaptive_warmup_24h": AdaptivePolicy(bounds=WIDE_BOUNDS, warmup_s=24 * 3600, min_hosts=10),
    "adaptive_tuned_floor_warmup_24h": AdaptivePolicy(bounds=TUNED_FLOOR, warmup_s=24 * 3600, min_hosts=10),
    "feedback_only": AdaptivePolicy(bounds=WIDE_BOUNDS, feedback_only=True),
}


def run(network, flows, labels, model, policy_name, start, end):
    policy = POLICIES[policy_name]
    with tempfile.TemporaryDirectory() as tmp:
        memory = SharedMemory(str(Path(tmp) / "eval.db"))
        agent = StreamingDetectionAgent(model, memory, adaptive=policy is not None, policy=policy)
        t = time.perf_counter()
        for batch in FlowReplayer(flows, speed=None, start=start, end=end, max_batch=512).batches():
            agent.process([e.flow for e in batch])
        seconds = time.perf_counter() - t
        alerted = {a["evidence_refs"][0][5:] for a in memory.read("Alert")}
        store = ThresholdStore(memory.db_path)
        final = store.thresholds_at(network) if store.latest_version(network) else {}
        versions = store.latest_version(network)
    replayed = set(FlowReplayer(flows, speed=None, start=start, end=end).flows["flow_id"])
    scored = [f for f in replayed if f in labels]
    attack = {f for f in scored if labels[f] == 1}
    tp = len(attack & alerted)
    fp = len((set(scored) - attack) & alerted)
    fn = len(attack - alerted)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"network": network, "policy": policy_name, "flows": len(scored), "attack_flows": len(attack),
            "tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
            "threshold_versions": versions,
            "final_thresholds": "; ".join(f"{k}={v:g}" for k, v in final.items()), "seconds": round(seconds, 1)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--networks", nargs="+", default=["santos"])
    ap.add_argument("--policies", nargs="+", default=list(POLICIES), choices=list(POLICIES))
    ap.add_argument("--data-dir", type=Path, default=ROOT / "data")
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "malak_random_forest.joblib")
    ap.add_argument("--start", default=None)
    ap.add_argument("--end", default=None)
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "adaptive_rules")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for network in args.networks:
        flows, source = load_network_flows(network, args.data_dir, "zip")
        labels = pd.read_csv(args.data_dir / "processed" / f"features_{network}.csv.gz",
                             usecols=["flow_id", "label"]).set_index("flow_id")["label"].to_dict()
        for name in args.policies:
            row = run(network, flows, labels, args.model, name, args.start, args.end)
            rows.append(row)
            print({k: row[k] for k in ("network", "policy", "tp", "fp", "fn", "precision", "recall", "f1",
                                       "final_thresholds", "seconds")}, flush=True)
    table = pd.DataFrame(rows)
    stem = "adaptive_policy_comparison" + ("" if args.networks == ["santos"] else "_" + "_".join(args.networks))
    table.to_csv(args.out / f"{stem}.csv", index=False)
    cols = ["network", "policy", "tp", "fp", "fn", "precision", "recall", "f1", "final_thresholds"]
    md = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    md += ["| " + " | ".join(str(r[c]) for c in cols) + " |" for r in rows]
    (args.out / f"{stem}.md").write_text("\n".join(md) + "\n")
    print(f"written {args.out / stem}.csv/.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
