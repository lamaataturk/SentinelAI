"""Research Phase 3, part D: evaluate the alert <-> finding correlation model against labels.

    python scripts/evaluate_evidence_links.py --runs outputs/phase3 --networks fox harrison ...

For every network it reads <runs>/live_<network>/sentinelai_live.db (read-only) and the
behavioural_findings.json next to it, links alerts to findings with
sentinelai/investigation/evidence_links.py (no labels), and only then joins the AIT labels
of each alert's flow and of each finding's supporting flows.

A link is judged:
    same_attack     the alert's flow is an attack flow AND its attack label is among the
                    attack labels of the finding's supporting flows
    attack_other    both carry attack flows, but of different attack labels
    both_benign     neither the alert's flow nor the finding has an attack flow
    mixed           one side is attack, the other benign (an inconsistent link)

Compared with two naive linkers (same host at any time; same host +- margin with no
service, hub or category checks) and an ablation that keeps every rejected candidate.

Writes <out>/links_by_network.csv, links_by_relation.csv, naive_baselines.csv, links_summary.json.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinelai.investigation.evidence_links import LinkConfig, alert_table, link_alerts_to_findings  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402

JUDGEMENTS = ("same_attack", "attack_other", "both_benign", "mixed")


def judge(alert_label, finding_labels: set) -> str:
    if alert_label and finding_labels:
        return "same_attack" if alert_label in finding_labels else "attack_other"
    if not alert_label and not finding_labels:
        return "both_benign"
    return "mixed"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=ROOT / "outputs" / "phase3")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--networks", nargs="+", default=["fox", "harrison", "wardbeck", "wheeler", "wilson"])
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "phase3" / "links")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    cfg = LinkConfig()
    ablation = replace(cfg, min_strength=0.0, hub_share=1.01, hub_min_sources=10 ** 9)
    rows, rel_rows, naive_rows, summary = [], [], [], {}

    for net in a.networks:
        run = a.runs / f"live_{net}"
        alerts = SharedMemory(str(run / "sentinelai_live.db")).read("Alert")
        findings = json.loads((run / "behavioral_findings.json").read_text())
        res = link_alerts_to_findings(alerts, findings, cfg)
        abl = link_alerts_to_findings(alerts, findings, ablation)

        # ---- labels joined only here
        lab = pd.read_csv(a.data / f"features_{net}.csv.gz", usecols=["flow_id", "label", "label_raw"], low_memory=False)
        attack = dict(zip(lab["flow_id"].astype(str), np.where(lab["label"] == 1, lab["label_raw"].astype(str), "")))
        at = alert_table(alerts)
        alert_label = dict(zip(at["alert_id"], at["flow_id"].map(attack)))
        f_labels = {f["finding_id"]: {attack[r[5:]] for r in f["evidence_refs"]} - {""} for f in findings}

        def judged(links):
            return [dict(l, judgement=judge(alert_label[l["alert_id"]], f_labels[l["finding_id"]])) for l in links]

        J, JA = pd.DataFrame(judged(res["links"])), pd.DataFrame(judged(abl["links"]))
        accepted = set(zip(J["alert_id"], J["finding_id"])) if len(J) else set()
        rejected_only = JA[[k not in accepted for k in zip(JA["alert_id"], JA["finding_id"])]] if len(JA) else JA

        def counts(df, name):
            c = Counter(df["judgement"]) if len(df) else Counter()
            n = sum(c.values())
            attack_links = c["same_attack"] + c["attack_other"] + c["mixed"]
            return {"network": net, "set": name, "links": n, **{k: c[k] for k in JUDGEMENTS},
                    "consistent_share": round((c["same_attack"] + c["both_benign"]) / n, 4) if n else np.nan,
                    "same_attack_share_of_attack_links": round(c["same_attack"] / attack_links, 4) if attack_links else np.nan}

        rows += [counts(J, "accepted"), counts(rejected_only, "rejected_by_model")]
        for (rel, lvl), g in (J.groupby(["relation", "level"]) if len(J) else []):
            rel_rows.append({**counts(g, f"{rel}/{lvl}"), "relation": rel, "level": lvl})

        # naive linkers (label-free), judged the same way
        idx_by_host = at.groupby("src").groups
        t = at["t"].to_numpy()
        naive_any, naive_time = [], []
        for f in findings:
            ids = idx_by_host.get(f["source_host"])
            if ids is None:
                continue
            ids = ids.to_numpy()
            fs = pd.Timestamp(f["time_window"]["start"]).timestamp() - cfg.time_margin_s
            fe = pd.Timestamp(f["time_window"]["end"]).timestamp() + cfg.time_margin_s
            for i in ids:
                naive_any.append({"alert_id": at.at[i, "alert_id"], "finding_id": f["finding_id"]})
            for i in ids[(t[ids] >= fs) & (t[ids] < fe)]:
                naive_time.append({"alert_id": at.at[i, "alert_id"], "finding_id": f["finding_id"]})
        naive_rows += [counts(pd.DataFrame(judged(naive_any)), "naive_same_host_any_time"),
                       counts(pd.DataFrame(judged(naive_time)), "naive_same_host_time_only")]

        alert_attack = {k for k, v in alert_label.items() if v}
        linked = {l["alert_id"] for l in res["links"]}
        summary[net] = {
            "alerts": res["alerts"], "findings": res["findings"], "links_by_relation": res["links_by_relation"],
            "links_by_level": res["links_by_level"], "rejected": res["rejected"], "hubs": res["hubs"][net] if net in res["hubs"] else [],
            "unmatched_alerts": res["unmatched_alerts"], "unmatched_findings": res["unmatched_findings"],
            "attack_alerts": len(alert_attack), "attack_alerts_linked": len(alert_attack & linked),
            "benign_alerts_linked": len(linked - alert_attack),
            "findings_with_attack_flows": sum(bool(v) for v in f_labels.values()),
            "findings_with_attack_flows_linked": sum(bool(f_labels[k]) and v["links"] > 0 for k, v in res["per_finding"].items()),
        }
        print(net, json.dumps(rows[-2]), flush=True)

    pd.DataFrame(rows).to_csv(a.out / "links_by_network.csv", index=False)
    rel = pd.DataFrame(rel_rows)
    if len(rel):
        pooled = rel.groupby(["relation", "level"])[["links", *JUDGEMENTS]].sum()
        pooled["consistent_share"] = (pooled.same_attack + pooled.both_benign) / pooled.links
        pooled.to_csv(a.out / "links_by_relation.csv")
        print(pooled.round(3).to_string())
    nv = pd.DataFrame(naive_rows + [r for r in rows])
    nv.groupby("set")[["links", *JUDGEMENTS]].sum().assign(
        consistent_share=lambda d: (d.same_attack + d.both_benign) / d.links).to_csv(a.out / "naive_baselines.csv")
    print(pd.read_csv(a.out / "naive_baselines.csv").round(3).to_string())
    (a.out / "links_summary.json").write_text(json.dumps(summary, indent=1, default=str) + "\n")


if __name__ == "__main__":
    main()
