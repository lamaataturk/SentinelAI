"""Offline analysis of the investigation Isolation Forest (evaluation only; reads labels).

    python scripts/analyze_investigation_iforest.py \
        --model outputs/investigation_iforest/investigation_iforest.joblib \
        --signals-db outputs/research_tmp/fox_copy.db --signals-network fox

Part 1 (detector): scores the five test networks with the saved model and explains the
recall and per-network results: score distribution per attack step, per-network PR-AUC
and base rate, and where false positives and misses concentrate (protocol, port, label).

Part 2 (investigation value): reads the anomaly signals that the opt-in enrichment wrote
into a DISPOSABLE copy of a run database, and measures incident coverage, redundancy, and
whether signals form sustained behavioural findings (same incident, source host, target
service and 15-minute window) or isolated unusual flows. Labels are joined only here.

Writes outputs/research/iforest_analysis.json and iforest_findings.csv.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation.anomaly import FEATURE_COLUMNS, FlowAnomalyModel  # noqa: E402

SERVICES = {53: "DNS", 80: "HTTP", 443: "HTTPS", 22: "SSH", 25: "SMTP", 587: "SMTP", 5353: "mDNS",
            67: "DHCP", 68: "DHCP", 137: "NetBIOS", 138: "NetBIOS", 123: "NTP", 1194: "OpenVPN"}
WINDOW_MIN = 15


def service(port) -> str:
    return SERVICES.get(int(port), "other")


def detector_analysis(model: FlowAnomalyModel, data: Path) -> dict:
    out = {"per_network": {}, "attack_steps": [], "false_positive_services": {}, "missed_services": {}}
    frames = []
    for net in NETWORK_SPLIT["test"]:
        df = pd.read_csv(data / f"features_{net}.csv.gz",
                         usecols=list(dict.fromkeys(list(FEATURE_COLUMNS) + ["src_ip", "label", "label_raw"])))
        df["network"] = net
        df["score"] = model.anomaly_scores(df[list(FEATURE_COLUMNS)].to_numpy(dtype=float))
        frames.append(df)
    test = pd.concat(frames, ignore_index=True)
    flagged = test["score"] >= model.threshold
    for net, part in test.groupby("network"):
        y, s, f = part["label"].to_numpy(), part["score"].to_numpy(), (part["score"] >= model.threshold).to_numpy()
        out["per_network"][net] = {
            "flows": len(part), "attack_base_rate": float(y.mean()), "pr_auc": float(average_precision_score(y, s)),
            "pr_auc_over_base_rate": float(average_precision_score(y, s) / y.mean()),
            "flagged": int(f.sum()), "recall": float(f[y == 1].mean()), "precision": float(y[f].mean()) if f.any() else None,
            "attack_score_median": float(np.median(s[y == 1])), "normal_score_median": float(np.median(s[y == 0])),
            "flagged_share_of_normal": float(f[y == 0].mean()),
        }
    attack = test[test["label"] == 1]
    for lab, part in attack.groupby("label_raw"):
        out["attack_steps"].append({"attack_step": lab, "flows": len(part),
                                    "recall": float((part["score"] >= model.threshold).mean()),
                                    "score_median": float(part["score"].median())})
    out["attack_steps"].sort(key=lambda r: -r["flows"])
    normal = test[test["label"] == 0]
    fp = normal[flagged[test["label"] == 0].to_numpy()]
    out["false_positives"] = int(len(fp))
    out["false_positive_services"] = dict(Counter(fp["dst_port"].map(service)).most_common(8))
    out["false_positive_labels"] = dict(Counter(fp["label_raw"]).most_common(8))
    out["false_positive_top_sources_share"] = float(fp["src_ip"].value_counts().head(10).sum() / max(len(fp), 1))
    missed = attack[attack["score"] < model.threshold]
    out["missed"] = int(len(missed))
    out["missed_services"] = dict(Counter(missed["dst_port"].map(service)).most_common(8))
    # Are misses quiet per flow? compare the window features of missed vs caught attack flows.
    caught = attack[attack["score"] >= model.threshold]
    out["missed_vs_caught_medians"] = {c: {"missed": float(missed[c].median()), "caught": float(caught[c].median())}
                                       for c in ("bytes", "packets", "win5_conn_count", "win5_distinct_dst_ports",
                                                 "win5_dns_count", "win5_dns_avg_bytes")}
    return out


def signal_analysis(db: Path, network: str, data: Path) -> tuple[dict, pd.DataFrame]:
    with closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as conn:
        sig = pd.read_sql_query("SELECT incident_id, evidence_ref, observed_at, anomaly_score, anomaly_percentile, "
                                "feature_deviations FROM investigation_signals", conn)
        incidents = conn.execute("SELECT COUNT(DISTINCT json_extract(body,'$.incident_id')) FROM messages "
                                 "WHERE message_type='IncidentUpdate'").fetchone()[0]
        linked = conn.execute("SELECT incident_id, COUNT(*) FROM evidence_links GROUP BY incident_id").fetchall()
    flows = pd.read_csv(data / f"features_{network}.csv.gz",
                        usecols=["flow_id", "src_ip", "dst_ip", "dst_port", "start_time", "label", "label_raw"]
                        ).set_index("flow_id")
    sig["flow_id"] = sig["evidence_ref"].str.removeprefix("flow:")
    sig = sig.join(flows, on="flow_id")
    sig["time"] = pd.to_datetime(sig["start_time"], utc=True)
    sig["service"] = sig["dst_port"].map(service)
    sig["window"] = sig["time"].dt.floor(f"{WINDOW_MIN}min")
    sig["top_deviation"] = sig["feature_deviations"].map(
        lambda s: max(json.loads(s), key=lambda d: abs(d["robust_deviation"]))["feature"] if s and json.loads(s) else "none")
    # near-duplicates: same incident, source, service, window and dominant deviation
    keys = ["incident_id", "src_ip", "service", "window"]
    findings = sig.groupby(keys).agg(signals=("flow_id", "size"), destinations=("dst_ip", "nunique"),
                                     first=("time", "min"), last=("time", "max"),
                                     attack_share=("label", "mean"), max_score=("anomaly_score", "max"),
                                     dominant_deviation=("top_deviation", lambda s: s.mode().iat[0]),
                                     attack_steps=("label_raw", lambda s: ";".join(sorted(set(s[s.index.isin(s.index)])))[:120]),
                                     ).reset_index()
    findings["sustained"] = findings["signals"] >= 5
    n_linked = sum(c for _, c in linked)
    summary = {
        "network": network, "incidents": incidents,
        "incidents_with_linked_flows": len(linked), "linked_flows": n_linked,
        "signals": len(sig), "incidents_with_signals": int(sig["incident_id"].nunique()),
        "signals_per_incident": sig["incident_id"].value_counts().to_dict(),
        "signal_attack_share": float(sig["label"].mean()),
        "behavioural_findings": len(findings),
        "signals_per_finding_median": float(findings["signals"].median()),
        "signal_reduction": float(1 - len(findings) / max(len(sig), 1)),
        "sustained_findings": int(findings["sustained"].sum()),
        "isolated_findings": int((findings["signals"] == 1).sum()),
        "findings_all_benign": int((findings["attack_share"] == 0).sum()),
        "findings_mostly_attack": int((findings["attack_share"] >= 0.5).sum()),
        "signals_in_all_benign_findings": int(findings.loc[findings["attack_share"] == 0, "signals"].sum()),
        "sustained_attack_share": float(np.average(findings.loc[findings["sustained"], "attack_share"],
                                                   weights=findings.loc[findings["sustained"], "signals"]))
        if findings["sustained"].any() else None,
        "isolated_attack_share": float(findings.loc[findings["signals"] == 1, "attack_share"].mean())
        if (findings["signals"] == 1).any() else None,
        "dominant_deviation_counts": dict(Counter(sig["top_deviation"]).most_common(6)),
    }
    return summary, findings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "investigation_iforest" / "investigation_iforest.joblib")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--signals-db", type=Path, required=True, help="a DISPOSABLE copy with investigation_signals")
    ap.add_argument("--signals-network", default="fox")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "research")
    args = ap.parse_args(argv)
    if "final_live" in args.signals_db.parts and "research_tmp" not in str(args.signals_db):
        ap.error("--signals-db must be a disposable copy, not a run database")
    args.out.mkdir(parents=True, exist_ok=True)
    model = FlowAnomalyModel.load(args.model)
    result = {"detector": detector_analysis(model, args.data)}
    summary, findings = signal_analysis(args.signals_db, args.signals_network, args.data)
    result["signals"] = summary
    findings.to_csv(args.out / "iforest_findings.csv", index=False)
    (args.out / "iforest_analysis.json").write_text(json.dumps(result, indent=2, default=str) + "\n")
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
