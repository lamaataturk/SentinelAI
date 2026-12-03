"""Research Phase 3, part B: quality of the findings of the real four-agent runs.

    python scripts/evaluate_finding_quality.py --runs outputs/phase3

Reads <runs>/live_<network>/behavioral_findings.json and the run's database (read-only),
then joins AIT labels for evaluation only. Per network and pooled over the test networks:

precision            findings holding >= 1 attack flow (all / sustained / single-window)
coverage             attack flows and attack source hosts inside a finding
evidence completeness every finding has flow refs, a time window, deviations, destinations,
                     model provenance, and every ref resolves (flow in the feature file,
                     alert in the store, incident in the store)
duplicate rate       flows that sit in more than one finding; findings of one host whose
                     spans overlap; findings repeating (host, top deviation) - "redundant"
fragmentation        findings per (attack host, attack label) among those covered
overlap              attack labels whose flows are spread over findings of several hosts
host attribution     every supporting flow's src_ip is the finding's host
service consistency  share of a finding's flows in its dominant service group
temporal consistency every supporting flow starts inside the finding's span
alert linkage        findings with an incident_ref whose attack label matches the label most
                     common among that incident's attack alerts
attack-flow coverage per attack label

Writes <out>/quality_by_network.csv, quality_pooled.json, fragmentation.csv, per_label.csv.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinelai.investigation.behavior import service_group  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402

REQUIRED = ("finding_id", "network", "source_host", "time_window", "evidence_refs", "behavior", "destinations",
            "services", "anomaly_score", "detection_overlap", "category", "confidence", "uncertainty", "model")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=ROOT / "outputs" / "phase3")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--networks", nargs="+", default=["fox", "harrison", "wardbeck", "wheeler", "wilson"])
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "phase3" / "finding_quality")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    rows, frag_rows, label_rows = [], [], []

    for net in a.networks:
        run = a.runs / f"live_{net}"
        findings = json.loads((run / "behavioral_findings.json").read_text())
        mem = SharedMemory(str(run / "sentinelai_live.db"))
        alerts = {x["message_id"]: x for x in mem.read("Alert")}
        updates = mem.read("IncidentUpdate")
        latest = {}
        for u in updates:
            if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
                latest[u["incident_id"]] = u
        f = pd.read_csv(a.data / f"features_{net}.csv.gz", low_memory=False,
                        usecols=["flow_id", "src_ip", "dst_port", "protocol", "start_time", "label", "label_raw"])
        f["flow_id"] = f["flow_id"].astype(str)
        pos = {k: i for i, k in enumerate(f["flow_id"])}
        y = f["label"].to_numpy()
        lab = np.where(y == 1, f["label_raw"].astype(str), "")
        src = f["src_ip"].astype(str).to_numpy()
        svc = np.asarray(service_group(f["dst_port"], f["protocol"]))
        ts = pd.to_datetime(f["start_time"], utc=True)

        seen = Counter()
        complete = resolved = host_ok = time_ok = 0
        svc_share, prec, prec_sus, prec_single = [], [], [], []
        overlaps_same_host = 0
        by_host = defaultdict(list)
        covered = np.zeros(len(f), bool)
        link_ok = link_n = 0
        incident_label = {}
        for iid, u in latest.items():
            labs = Counter(lab[pos[alerts[x]["evidence_refs"][0][5:]]] for x in u["alert_ids"] if x in alerts)
            labs.pop("", None)
            incident_label[iid] = labs.most_common(1)[0][0] if labs else ""
        for fd in findings:
            p = np.fromiter((pos[r[5:]] for r in fd["evidence_refs"]), int)
            seen.update(p.tolist())
            covered[p] = True
            complete += all(fd.get(k) not in (None, [], {}) for k in REQUIRED if k != "uncertainty") and bool(fd["behavior"]["deviations"])
            resolved += (set(fd["alert_refs"]) <= alerts.keys()) and (set(fd["incident_refs"]) <= latest.keys())
            host_ok += bool((src[p] == fd["source_host"]).all())
            s0, e0 = pd.Timestamp(fd["time_window"]["start"]), pd.Timestamp(fd["time_window"]["end"])
            time_ok += bool(((ts.iloc[p] >= s0) & (ts.iloc[p] < e0)).all())
            svc_share.append(Counter(svc[p]).most_common(1)[0][1] / len(p))
            has = bool(y[p].any())
            prec.append(has)
            (prec_sus if fd["time_window"]["sustained"] else prec_single).append(has)
            by_host[fd["source_host"]].append((s0, e0, fd))
            labels = set(lab[p]) - {""}
            for iid in fd["incident_refs"]:
                link_n += 1
                link_ok += (incident_label.get(iid, "") in labels) if labels else (incident_label.get(iid, "") == "")
        for spans in by_host.values():
            spans.sort(key=lambda s: s[0])
            overlaps_same_host += sum(spans[i + 1][0] < spans[i][1] for i in range(len(spans) - 1))
        redundant = sum(n - 1 for n in Counter((fd["source_host"], fd["behavior"]["deviations"][0]["feature"])
                                               for fd in findings if fd["behavior"]["deviations"]).values() if n > 1)

        # fragmentation and cross-host spread per attack label
        att = pd.DataFrame({"src": src, "label": lab, "covered": covered})[y == 1]
        flow_finding = {}
        for fd in findings:
            for r in fd["evidence_refs"]:
                flow_finding[pos[r[5:]]] = fd["finding_id"]
        att["finding"] = [flow_finding.get(i) for i in np.flatnonzero(y == 1)]
        for (h, l), g in att.groupby(["src", "label"]):
            frag_rows.append({"network": net, "host": h, "attack_label": l, "attack_flows": len(g),
                              "covered_flows": int(g["covered"].sum()), "findings": int(g["finding"].nunique())})
        for l, g in att.groupby("label"):
            label_rows.append({"network": net, "attack_label": l, "attack_flows": len(g), "covered": int(g["covered"].sum()),
                               "coverage": float(g["covered"].mean()), "findings": int(g["finding"].nunique()),
                               "hosts_with_findings": int(g.loc[g["covered"], "src"].nunique())})
        n = len(findings)
        fr = pd.DataFrame([r for r in frag_rows if r["network"] == net])
        cov = fr[fr.covered_flows > 0]
        rows.append({
            "network": net, "findings": n, "sustained": len(prec_sus),
            "precision": float(np.mean(prec)) if n else np.nan,
            "precision_sustained": float(np.mean(prec_sus)) if prec_sus else np.nan,
            "precision_single_window": float(np.mean(prec_single)) if prec_single else np.nan,
            "attack_flow_coverage": float(covered[y == 1].mean()) if y.any() else np.nan,
            "attack_hosts": int(len(set(src[y == 1]))), "attack_hosts_covered": int(len(set(src[(y == 1) & covered]))),
            "attack_hosts_with_any_finding": int(len(set(src[y == 1]) & set(by_host))),     # Phase 2 definition
            "evidence_complete_share": complete / n if n else np.nan,
            "refs_resolve_share": resolved / n if n else np.nan,
            "flows_in_more_than_one_finding": int(sum(c > 1 for c in seen.values())),
            "same_host_overlapping_findings": int(overlaps_same_host),
            "redundant_host_signature_findings": int(redundant),
            "redundant_share": redundant / n if n else np.nan,
            "host_attribution_share": host_ok / n if n else np.nan,
            "temporal_consistency_share": time_ok / n if n else np.nan,
            "service_consistency_mean": float(np.mean(svc_share)) if svc_share else np.nan,
            "fragmentation_mean_findings_per_covered_host_label": float(cov["findings"].mean()) if len(cov) else np.nan,
            "fragmentation_max": int(cov["findings"].max()) if len(cov) else 0,
            "incident_links": link_n, "incident_link_label_match": link_ok / link_n if link_n else np.nan,
        })
        print(json.dumps(rows[-1], default=float), flush=True)

    df = pd.DataFrame(rows)
    df.to_csv(a.out / "quality_by_network.csv", index=False)
    pd.DataFrame(frag_rows).to_csv(a.out / "fragmentation.csv", index=False)
    pl = pd.DataFrame(label_rows)
    pl.to_csv(a.out / "per_label.csv", index=False)
    pooled = {"networks": a.networks, "findings": int(df.findings.sum()),
              "mean_over_networks": df.drop(columns=["network"]).mean(numeric_only=True).round(4).to_dict(),
              "std_over_networks": df.drop(columns=["network"]).std(numeric_only=True).round(4).to_dict(),
              "per_label_pooled": pl.groupby("attack_label")[["attack_flows", "covered"]].sum()
                                    .assign(coverage=lambda d: (d.covered / d.attack_flows).round(4)).to_dict("index")}
    (a.out / "quality_pooled.json").write_text(json.dumps(pooled, indent=1, default=float) + "\n")
    print(df.round(3).T.to_string())


if __name__ == "__main__":
    main()
