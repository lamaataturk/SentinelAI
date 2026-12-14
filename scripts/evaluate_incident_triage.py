"""Evaluate the incident triage against simpler incident rankings (test networks, labels joined last).

    python scripts/evaluate_incident_triage.py --runs outputs/research_context_e2e --data data/processed

Reads the agent databases written by compare_alert_policies_end_to_end.py (read-only) and,
for every open incident, compares how well each label-free signal ranks incidents that
contain attack activity (>= 10% attack alerts, i.e. not "benign" in the evaluation's
definition) above benign-only ones:

* triage expected attack share (sentinelai/investigation/triage.py);
* the existing workflow uncertainty (medium < high), the published baseline;
* mean RF score of the incident's alerts; number of alerts (naive baselines).

Also: calibration of the expected share against the true share (mean absolute error), and
the analyst queue: incidents per triage priority and what they contain.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sklearn.metrics import roc_auc_score, average_precision_score  # noqa: E402

from sentinelai.investigation.triage import IncidentTriage  # noqa: E402
from sentinelai.investigation.workflow import investigate_incident  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402

TEST = ["fox", "harrison", "wardbeck", "wheeler", "wilson"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, required=True)
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    out = args.out or args.runs
    triage = IncidentTriage()
    rows = []
    for net in TEST:
        lab = pd.read_csv(args.data / f"features_{net}.csv.gz", usecols=["flow_id", "label"])
        label = dict(zip(lab["flow_id"].astype(str), lab["label"].astype(int)))
        for policy in ("or", "contextual"):
            db = args.runs / f"{net}_{policy}.db"
            if not db.exists():
                continue
            msgs = SharedMemory(str(db)).read()
            alerts = {m["message_id"]: m for m in msgs if m["message_type"] == "Alert"}
            latest = {}
            for u in (m for m in msgs if m["message_type"] == "IncidentUpdate"):
                if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
                    latest[u["incident_id"]] = u
            for iid, u in latest.items():
                if u["status"] != "open":
                    continue
                members = [alerts[a] for a in u["alert_ids"]]
                tri = triage.assess(u, members)
                wf = investigate_incident(u, members, None)
                y = np.array([label[next(r[5:] for r in a["evidence_refs"] if r.startswith("flow:"))] for a in members])
                rows.append({"network": net, "policy": policy, "incident_id": iid, "alerts": len(members),
                             "true_share": float(y.mean()), "contains_attack": bool(y.mean() > 0.1),
                             "attack_majority": bool(y.mean() >= 0.9),
                             "triage_share": tri["expected_attack_share"]["estimate"],
                             "triage_high": tri["expected_attack_share"]["high"],
                             "triage_priority": tri["priority"], "triage_assessment": tri["assessment"],
                             "workflow_uncertainty": wf["conclusion"]["uncertainty"],
                             "mean_rf": float(np.mean([a["rf_score"] for a in members])),
                             "attack_alerts": int(y.sum())})
    df = pd.DataFrame(rows)
    df.to_csv(out / "triage_incidents.csv", index=False)
    result = {}
    for policy, g in df.groupby("policy"):
        y = g["contains_attack"].to_numpy()
        res = {"incidents": int(len(g)), "with_attack": int(y.sum()), "benign_only": int((g["true_share"] == 0).sum())}
        signals = {"triage_expected_share": g["triage_share"],
                   "workflow_uncertainty_medium": (g["workflow_uncertainty"] == "medium").astype(float),
                   "mean_rf_score": g["mean_rf"], "alert_count": g["alerts"].astype(float)}
        for name, s in signals.items():
            res[f"roc_auc[{name}]"] = round(float(roc_auc_score(y, s)), 3) if 0 < y.sum() < len(y) else None
            res[f"pr_auc[{name}]"] = round(float(average_precision_score(y, s)), 3) if y.sum() else None
        res["triage_share_mae"] = round(float((g["triage_share"] - g["true_share"]).abs().mean()), 3)
        res["triage_share_mae_alert_weighted"] = round(float(np.average((g["triage_share"] - g["true_share"]).abs(),
                                                                      weights=g["alerts"])), 3)
        queue = {}
        for p, q in g.groupby("triage_priority"):
            queue[f"P{p}"] = {"incidents": int(len(q)), "with_attack": int(q["contains_attack"].sum()),
                              "attack_alerts": int(q["attack_alerts"].sum()), "alerts": int(q["alerts"].sum())}
        res["queue"] = queue
        res["attack_alerts_total"] = int(g["attack_alerts"].sum())
        wfq = {}
        for u, q in g.groupby("workflow_uncertainty"):
            wfq[u] = {"incidents": int(len(q)), "with_attack": int(q["contains_attack"].sum())}
        res["workflow_uncertainty_queue"] = wfq
        result[policy] = res
    (out / "triage_evaluation.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
