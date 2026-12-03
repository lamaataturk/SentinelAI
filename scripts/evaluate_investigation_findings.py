"""Research Phase 2, phases 2-4: build behavioural findings on the test networks and
measure whether they help an investigation (not only F1).

    python scripts/evaluate_investigation_findings.py \
        --model outputs/detection_run/malak_random_forest.joblib

Needs outputs/research/baselines/decision.json from research_robust_baselines.py (the
window and flow scorers chosen on santos). Runtime steps use no labels: the window
scorer is fitted on the training networks without labels, the Detection Agent's alert
decision is recomputed from the saved bundle (RF threshold OR tuned rules, the deployed
policy), and findings are grouped from those. Labels are joined only afterwards, to
measure.

Writes outputs/research/findings/ (git-ignored): findings_<network>.json, metrics.csv,
category_quality.csv, attack_coverage.csv, inspection.json, lead_time.csv, graph_hosts.csv.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import research_robust_baselines as R  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.rules import apply_rules  # noqa: E402
from sentinelai.investigation import behavior as B  # noqa: E402
from sentinelai.investigation.findings import CATEGORIES, FindingsConfig, build_findings, summarize  # noqa: E402


def detection_flags(bundle, frame):
    X = frame[bundle["feature_columns"]].apply(pd.to_numeric, errors="coerce")
    p = bundle["model"].predict_proba(X)[:, list(bundle["model"].classes_).index(1)]
    hits = apply_rules(frame, bundle.get("rule_thresholds"))
    rf = p >= bundle["threshold"]
    rule = np.array([bool(h) for h in hits])
    det = np.where(rf & rule, "hybrid", np.where(rf, "rf", np.where(rule, "rules", "")))
    return rf | rule, det, hits


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "detection_run" / "malak_random_forest.joblib")
    ap.add_argument("--baselines", type=Path, default=ROOT / "outputs" / "research" / "baselines")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "research" / "findings")
    ap.add_argument("--networks", nargs="+", default=list(NETWORK_SPLIT["test"]) + list(NETWORK_SPLIT["validation"]))
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    cfg = FindingsConfig()

    decision = json.loads((a.baselines / "decision.json").read_text())
    wval = pd.read_csv(a.baselines / "window_validation.csv").set_index("candidate")
    fval = pd.read_csv(a.baselines / "flow_validation.csv").set_index("candidate")
    wname, fname = decision["window_choice"], decision["flow_choice"]
    make_w, wcols = R.window_candidates()[wname]
    if make_w is not B.RobustZ:
        # findings need per-feature deviations for their explanation: keep the chosen scorer
        # for the score and a MAD profile on the same features for the explanation
        pass
    bundle = joblib.load(a.model)

    train = R.load(a.data, NETWORK_SPLIT["train"])
    wtr, _ = B.host_windows(train)
    Xw = B.window_matrix(wtr, wcols)
    wmodel = make_w(min_rows=50).fit(Xw)
    explainer = B.RobustZ(min_rows=50).fit(Xw)
    t_win = float(wval.loc[wname, "threshold_f1_santos"])
    fspec = R.flow_candidates()[fname]
    fmodel, *_ = R.fit_flow(fname, fspec, train, R.views(train))
    t_flow = float(fval.loc[fname, "threshold_f1_santos"])
    model_info = {"window_scorer": wname, "window_threshold_source": "santos F1",
                  "window_features": list(wcols), "trained_on": list(NETWORK_SPLIT["train"]),
                  "detection_bundle": a.model.name}
    del train

    metrics, cat_rows, cov_rows, lead_rows, graph_rows, inspection = [], [], [], [], [], {}
    for net in a.networks:
        te = R.load(a.data, [net])
        y, raw = te["label"].to_numpy(), te["label_raw"].astype(str).to_numpy()
        runtime = te.drop(columns=["label", "label_raw"])
        alerted, det, hits = detection_flags(bundle, runtime)
        flow_signals = fmodel.score(R.views(runtime)[fspec[1]], R.strata(runtime, fspec[2])) >= t_flow

        w, idx = B.host_windows(runtime)
        Xte = B.window_matrix(w, wcols)
        s, z = wmodel.score(Xte), explainer.zscores(Xte)
        findings = build_findings(runtime, w, idx, s, z, t_win, alerted=alerted, detectors=det,
                                  rule_hits=hits, model_info=model_info, cfg=cfg, feature_columns=list(wcols))
        (a.out / f"findings_{net}.json").write_text(json.dumps(findings, indent=1) + "\n")

        # ---------------- evaluation (labels joined only here)
        flow_pos = {fid: i for i, fid in enumerate(te["flow_id"])}
        in_finding = np.zeros(len(te), bool)
        for f in findings:
            pos = np.fromiter((flow_pos[r[5:]] for r in f["evidence_refs"]), int)
            in_finding[pos] = True
            att = y[pos]
            f_eval = {"network": net, "finding_id": f["finding_id"], "category": f["category"],
                      "sustained": f["time_window"]["sustained"], "flows": len(pos),
                      "attack_flows": int(att.sum()), "has_attack": bool(att.any()),
                      "unalerted_attack_flows": int((att.astype(bool) & ~alerted[pos]).sum()),
                      "alert_overlap": f["detection_overlap"]["share"],
                      "top_attack_labels": pd.Series(raw[pos][att == 1]).value_counts().head(3).to_dict(),
                      "top_benign_labels": pd.Series(raw[pos][att == 0]).value_counts().head(3).to_dict(),
                      "services": f["services"], "deviations": f["behavior"]["deviations"],
                      "source_host": f["source_host"], "start": f["time_window"]["start"]}
            cat_rows.append(f_eval)

        summ = summarize(findings)
        fr = pd.DataFrame([r for r in cat_rows if r["network"] == net])
        attack_unalerted = (y == 1) & ~alerted
        metrics.append({
            "network": net, "flows": len(te), "attack_flows": int(y.sum()),
            "detection_alerted_flows": int(alerted.sum()),
            "detection_recall": float(alerted[y == 1].mean()) if y.any() else np.nan,
            "flow_anomaly_signals": int(flow_signals.sum()),
            "anomalous_windows": int((s >= t_win).sum()), "windows": len(w),
            **{k: v for k, v in summ.items() if k != "by_category"},
            **{f"n_{c}": summ["by_category"][c] for c in CATEGORIES},
            "share_explained_by_alerts": summ["by_category"]["explained_by_alerts"] / max(1, summ["findings"]),
            "share_with_unalerted_flows": float((fr["alert_overlap"] < 1).mean()) if len(fr) else np.nan,
            "finding_precision": float(fr["has_attack"].mean()) if len(fr) else np.nan,
            "sustained_finding_precision": float(fr.loc[fr.sustained, "has_attack"].mean()) if fr.sustained.any() else np.nan,
            "single_window_finding_precision": float(fr.loc[~fr.sustained, "has_attack"].mean()) if (~fr.sustained).any() else np.nan,
            "benign_only_findings": int((~fr["has_attack"]).sum()) if len(fr) else 0,
            "benign_flows_to_review": int((fr["flows"] - fr["attack_flows"]).sum()) if len(fr) else 0,
            "attack_flow_coverage": float(in_finding[y == 1].mean()) if y.any() else np.nan,
            "unalerted_attack_flows": int(attack_unalerted.sum()),
            "unalerted_attack_flows_in_findings": int((attack_unalerted & in_finding).sum()),
            "attack_hosts": int(te.loc[y == 1, "src_ip"].nunique()),
            "attack_hosts_with_finding": int(len(set(te.loc[y == 1, "src_ip"]) & {f["source_host"] for f in findings})),
            "redundant_findings_same_host_signature": int(fr.assign(sig=fr["deviations"].map(lambda d: d[0]["feature"]))
                                                          .duplicated(["source_host", "sig"]).sum()) if len(fr) else 0,
        })

        for lab in np.unique(raw[y == 1]):
            k = (raw == lab) & (y == 1)
            cov_rows.append({"network": net, "attack_label": lab, "flows": int(k.sum()),
                             "alerted": int(alerted[k].sum()), "in_finding": int(in_finding[k].sum()),
                             "in_finding_not_alerted": int((in_finding & ~alerted & k).sum())})

        # behaviour before alerts: first anomalous window vs first alert, per host (label-free)
        tsec = (pd.to_datetime(te["start_time"], utc=True) - pd.Timestamp(0, tz="UTC")) // pd.Timedelta(seconds=1)
        first_alert = pd.Series(tsec[alerted].to_numpy()).groupby(te.loc[alerted, "src_ip"].to_numpy()).min()
        first_find = {}
        for f in findings:
            st = pd.Timestamp(f["time_window"]["start"]).timestamp()
            first_find[f["source_host"]] = min(first_find.get(f["source_host"], st), st)
        for host, fa in first_alert.items():
            if host in first_find:
                lead_rows.append({"network": net, "host": host, "attack_host": bool(((te.src_ip == host) & (y == 1)).any()),
                                  "lead_minutes": round((fa - first_find[host]) / 60, 1)})

        # lightweight graph view: per-host fan-out and destination churn over the capture
        hosts = runtime.groupby("src_ip").agg(flows=("flow_id", "size"), dst_hosts=("dst_ip", "nunique"),
                                              dst_ports=("dst_port", "nunique"))
        hosts["fanout_rank"] = hosts["dst_hosts"].rank(ascending=False)
        hosts["port_rank"] = hosts["dst_ports"].rank(ascending=False)
        hosts["new_dst_peak"] = w.groupby("src_ip")["new_dst_host_share"].max()
        att_hosts = set(te.loc[y == 1, "src_ip"])
        for h, r in hosts.iterrows():
            graph_rows.append({"network": net, "host": h, "attack_source": h in att_hosts, **r.to_dict(),
                               "hosts_in_network": len(hosts)})

        # representative cases for manual inspection
        fp = fr[~fr["has_attack"]].sort_values("flows", ascending=False) if len(fr) else fr
        inspection[net] = {
            "benign_only_findings_top": fp.head(5).to_dict("records") if len(fp) else [],
            "unalerted_attack_flows_found": fr[fr["unalerted_attack_flows"] > 0].sort_values(
                "unalerted_attack_flows", ascending=False).head(5).to_dict("records") if len(fr) else [],
            "mdns_heavy_findings": [r for r in fr.to_dict("records") if r["services"].get("local_discovery", 0) > 0.5 * r["flows"]][:5],
            "dns_exfiltration": {"flows": int(((raw == "data exfiltration")).sum()),
                                 "alerted": int(alerted[raw == "data exfiltration"].sum()),
                                 "in_finding": int(in_finding[raw == "data exfiltration"].sum()),
                                 "flow_anomaly_signal": int(flow_signals[raw == "data exfiltration"].sum())},
            "scan_rule_overlap": {"findings_with_many_ports_rule": int(sum(
                any("R-MANY-PORTS-5MIN" in k for k in f["detection_overlap"]["rules"]) for f in findings))},
        }
        print(f"{net}: {summ} precision={metrics[-1]['finding_precision']:.2f} "
              f"coverage={metrics[-1]['attack_flow_coverage']:.2f}", flush=True)

    pd.DataFrame(metrics).to_csv(a.out / "metrics.csv", index=False)
    pd.DataFrame(cat_rows).to_csv(a.out / "category_quality.csv", index=False)
    pd.DataFrame(cov_rows).to_csv(a.out / "attack_coverage.csv", index=False)
    pd.DataFrame(lead_rows).to_csv(a.out / "lead_time.csv", index=False)
    pd.DataFrame(graph_rows).to_csv(a.out / "graph_hosts.csv", index=False)
    (a.out / "inspection.json").write_text(json.dumps(inspection, indent=1, default=str) + "\n")
    cq = pd.DataFrame(cat_rows)
    if len(cq):
        q = cq.groupby("category").agg(findings=("finding_id", "size"), with_attack=("has_attack", "mean"),
                                       flows=("flows", "sum"), attack_flows=("attack_flows", "sum"),
                                       unalerted_attack_flows=("unalerted_attack_flows", "sum"))
        q["attack_flow_share"] = q.attack_flows / q.flows
        q.to_csv(a.out / "category_summary.csv")
        print(q.round(3).to_string())
    print(pd.DataFrame(metrics).round(3).T.to_string())


if __name__ == "__main__":
    main()
