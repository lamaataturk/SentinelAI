"""Audit of R-DNS-LARGE-QUERY (Phase 4, decision 3).

    python scripts/audit_dns_large_query.py

The rule fires when win5_dns_avg_bytes >= 450. That feature is the SOURCE HOST's mean byte
count over its port-53 flows in the previous five minutes (sentinelai/data/features.py), so
it describes the host, not the flow being scored: once a host has sent large DNS flows,
every flow it sends for five minutes inherits the value, including HTTP/HTTPS.

Variants compared (all keep the tuned 450-byte threshold and the other two rules unchanged):
  V0  current: any flow of the host
  V1  DNS only: the rule counts only on flows to port 53 (the DNS flows themselves)
Decision data: the three non-test networks, scored per network and averaged, the same
criterion the thresholds were tuned with. The test networks are reported once, for
information only. Labels are used only here, offline.

Writes outputs/phase4/dns_rule_audit.json and dns_rule_by_service.csv.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.rules import RULE_THRESHOLDS  # noqa: E402

OUT = ROOT / "outputs" / "phase4"
COLS = ["dst_port", "protocol", "win5_distinct_dst_ports", "win5_dns_count", "win5_dns_avg_bytes",
        "label", "label_raw"]
SERVICE = {53: "DNS (53)", 80: "HTTP (80)", 443: "HTTPS (443)"}


def metrics(y, p):
    tp, fp, fn = int((p & (y == 1)).sum()), int((p & (y == 0)).sum()), int((~p & (y == 1)).sum())
    tn = len(y) - tp - fp - fn
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": prec, "recall": rec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "tp": tp, "fp": fp, "fn": fn}


def rules(df, variant):
    ports = df["win5_distinct_dst_ports"].to_numpy() >= RULE_THRESHOLDS["many_ports_5min"]
    volume = df["win5_dns_count"].to_numpy() >= RULE_THRESHOLDS["dns_volume_high"]
    size = df["win5_dns_avg_bytes"].to_numpy() >= RULE_THRESHOLDS["dns_large_query_avg_bytes"]
    if variant == "V1":
        size &= df["dst_port"].to_numpy() == 53
    return size, ports | volume | size


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    result, by_service = {"thresholds": RULE_THRESHOLDS}, []
    for split in ("train", "validation", "test"):
        nets = NETWORK_SPLIT[split]
        per = {}
        for net in nets:
            df = pd.read_csv(ROOT / "data" / "processed" / f"features_{net}.csv.gz", usecols=COLS)
            y = df["label"].to_numpy()
            svc = df["dst_port"].map(lambda p: SERVICE.get(int(p), "other"))
            per[net] = {}
            for variant in ("V0", "V1"):
                size, any_rule = rules(df, variant)
                per[net][variant] = {"size_rule": metrics(y, size), "rules_only": metrics(y, any_rule),
                                     "size_rule_fires": int(size.sum())}
            size0, _ = rules(df, "V0")
            for s, part in pd.DataFrame({"svc": svc, "fire": size0, "y": y, "raw": df["label_raw"]}).groupby("svc"):
                fired = part[part["fire"]]
                by_service.append({"split": split, "network": net, "service": s, "flows": len(part),
                                   "size_rule_fires": len(fired),
                                   "attack_share_of_fires": float(fired["y"].mean()) if len(fired) else None,
                                   "top_labels_of_fires": "; ".join(f"{k} {v}" for k, v in
                                                                    fired["raw"].value_counts().head(3).items())})
        result[split] = per
    non_test = {**result["train"], **result["validation"]}
    result["decision_mean_f1_non_test"] = {v: float(np.mean([non_test[n][v]["rules_only"]["f1"] for n in non_test]))
                                           for v in ("V0", "V1")}
    (OUT / "dns_rule_audit.json").write_text(json.dumps(result, indent=2) + "\n")
    pd.DataFrame(by_service).to_csv(OUT / "dns_rule_by_service.csv", index=False)
    print(json.dumps(result["decision_mean_f1_non_test"], indent=2))
    table = pd.DataFrame(by_service)
    print(table.groupby(["split", "service"])[["flows", "size_rule_fires"]].sum())
    for split in ("train", "validation", "test"):
        for net, v in result[split].items():
            print(f"{split:10s} {net:16s} size-rule fires V0 {v['V0']['size_rule_fires']:7d} V1 {v['V1']['size_rule_fires']:7d} | "
                  f"rules-only F1 V0 {v['V0']['rules_only']['f1']:.3f} V1 {v['V1']['rules_only']['f1']:.3f} | "
                  f"size-rule precision V0 {v['V0']['size_rule']['precision']:.3f} V1 {v['V1']['size_rule']['precision']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
