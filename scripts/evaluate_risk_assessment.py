"""Does a second sensor make the risk assessment more defensible? NetFlow-only vs NetFlow + AIT-ADS.

    python scripts/evaluate_risk_assessment.py --netflow-runs outputs/research_context_e2e \
        --two-sensor-runs outputs/two_sensor outputs/two_sensor_rest --labels data/raw/ait/ads/labels.csv

For every open incident of both setups the risk assessment (response/risk.py) is computed from
the stored incident, its alerts and its triage (read-only). Labels are joined afterwards, as in
run_two_sensor_pipeline.py. Reported per setup:
* O-4 severity distribution (expected: unchanged, Low, because no evidence is analyst-reviewed);
* risk category x incident attack content;
* precision / recall of "high_confidence_suspicious" for incidents that contain attack activity
  (attack share > 10%), and how many benign incidents it flags;
* investigation informativeness: techniques and AIT attack phases evidenced per attack incident.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.investigation.triage import IncidentTriage  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.response.risk import assess_risk  # noqa: E402

TEST = ["fox", "harrison", "wardbeck", "wheeler", "wilson"]


def score_db(db: Path, net: str, flows: pd.DataFrame, phases: pd.DataFrame, setup: str, triage: IncidentTriage):
    label = dict(zip(flows["flow_id"].astype(str), flows["label"].astype(int)))
    attack_ips = set(flows.loc[flows["label"] == 1, "src_ip"].astype(str)) | set(flows.loc[flows["label"] == 1, "dst_ip"].astype(str))
    win = phases[phases["scenario"] == net][["attack", "start", "end"]].to_numpy()
    msgs = SharedMemory(str(db)).read()
    alerts = {m["message_id"]: m for m in msgs if m["message_type"] == "Alert"}
    latest = {}
    for u in (m for m in msgs if m["message_type"] == "IncidentUpdate"):
        if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
            latest[u["incident_id"]] = u
    sev = {}
    for s in (m for m in msgs if m["message_type"] == "Assessment"):
        if s["incident_id"] in latest and s["incident_version"] == latest[s["incident_id"]]["version"]:
            sev[s["incident_id"]] = s
    rows = []
    for iid, u in latest.items():
        if u["status"] != "open":
            continue
        members = [alerts[a] for a in u["alert_ids"]]
        tri = (sev.get(iid) or {}).get("triage") or triage.assess(u, members)
        risk = assess_risk(u, members, tri)
        attack, phases_seen = 0, set()
        for a in members:
            if a["detector"] == "ids":
                ts = pd.Timestamp(a["first_seen"]).timestamp()
                hit = [p for p, s, e in win if s - 30 <= ts <= e + 30]
                if hit and {a.get("host_ip"), a.get("src_ip"), a.get("dst_ip")} & attack_ips:
                    attack += 1
                    phases_seen.add(hit[0])
            else:
                flow = next(r[5:] for r in a["evidence_refs"] if r.startswith("flow:"))
                attack += label.get(flow, 0)
        share = attack / len(members)
        rows.append({"setup": setup, "network": net, "incident_id": iid, "alerts": len(members),
                     "attack_share": share, "contains_attack": share > 0.1,
                     "kind": "attack_majority" if share >= 0.9 else "benign" if share <= 0.1 else "mixed",
                     "severity": (sev.get(iid) or {}).get("severity"), "category": risk["category"],
                     "confidence": risk["evidence_confidence"], "impact": risk["potential_impact"],
                     "techniques": len(risk["techniques_with_evidence"]),
                     "families": len(risk["sensor_families_with_technique_evidence"]),
                     "attack_phases": len(phases_seen)})
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--netflow-runs", type=Path, required=True)
    ap.add_argument("--two-sensor-runs", type=Path, nargs="+", required=True)
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "risk_eval")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    phases = pd.read_csv(args.labels)
    triage = IncidentTriage()
    rows = []
    for net in TEST:
        flows = pd.read_csv(args.data / f"features_{net}.csv.gz", usecols=["flow_id", "src_ip", "dst_ip", "label"])
        nf = args.netflow_runs / f"{net}_or.db"
        if not nf.exists():
            nf = args.netflow_runs / net / "sentinelai_live.db"
        rows += score_db(nf, net, flows, phases, "netflow_only", triage)
        db = next((p for d in args.two_sensor_runs for p in (d / f"{net}_two_sensor.db", d / net / "sentinelai_live.db")
                   if p.exists()), None)
        if db:
            rows += score_db(db, net, flows, phases, "netflow+ait_ads", triage)
    df = pd.DataFrame(rows)
    df.to_csv(args.out / "incidents.csv", index=False)
    summary = {}
    for setup, g in df.groupby("setup"):
        hcs = g["category"] == "high_confidence_suspicious"
        pos = g["contains_attack"]
        summary[setup] = {
            "incidents": int(len(g)), "with_attack": int(pos.sum()),
            "severity": dict(Counter(g["severity"].fillna("none"))),
            "category_by_content": {k: dict(Counter(v)) for k, v in g.groupby("category")["kind"]},
            "hcs_precision": round(float(pos[hcs].mean()), 3) if hcs.any() else None,
            "hcs_recall": round(float(hcs[pos].mean()), 3) if pos.any() else None,
            "benign_flagged_hcs": int((hcs & ~pos).sum()),
            "attack_incidents_unclassified": int(((g["category"] == "unclassified") & pos).sum()),
            "mean_techniques_per_attack_incident": round(float(g.loc[pos, "techniques"].mean()), 2) if pos.any() else None,
            "mean_attack_phases_per_attack_incident": round(float(g.loc[pos, "attack_phases"].mean()), 2) if pos.any() else None,
        }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
