"""End-to-end comparison of two Detection Agent alert policies through the real agents.

    python scripts/compare_alert_policies_end_to_end.py --model outputs/.../rf_bundle.joblib \
        --context-model outputs/research_context/context_model.joblib --out outputs/research_context_e2e

For every network and policy ("or" = deployed default, "contextual" = opt-in second stage):
Detection Agent -> Orchestrator -> Investigation Agent -> Response Agent, each run into its
own new SQLite database (published databases are never opened). The agents never see
labels. Afterwards, and only for evaluation, flow labels are joined to the stored alerts
and incidents to compute the same label-based proxies the Investigation evaluation uses
(docs/evaluation/investigation_agent_evaluation.md §5): attack-majority (>= 90% attack
alerts) / mixed / benign (<= 10%) incidents, attack steps alerted and in an incident,
alert-weighted purity, and the alerts an analyst would have to look at.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.contracts.messages import validate_bundle  # noqa: E402
from sentinelai.detection.agent import DetectionAgent  # noqa: E402
from sentinelai.detection.data import load_feature_tables  # noqa: E402
from sentinelai.investigation import InvestigationAgent  # noqa: E402
from sentinelai.investigation.triage import IncidentTriage  # noqa: E402
from sentinelai.platform.orchestrator import Orchestrator  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.response.response_agent import ResponseAgent  # noqa: E402

TEST = ["fox", "harrison", "wardbeck", "wheeler", "wilson"]


def latest_versions(updates):
    out = {}
    for u in updates:
        if u["incident_id"] not in out or u["version"] > out[u["incident_id"]]["version"]:
            out[u["incident_id"]] = u
    return out


def run_policy(table: pd.DataFrame, policy: str, args, db: Path) -> dict:
    memory = SharedMemory(str(db))
    runtime = table.drop(columns=["label", "label_raw"])          # the agents never see labels
    t = time.perf_counter()
    agent = DetectionAgent(args.model, memory, decision_policy=policy,
                           context_model_path=args.context_model if policy == "contextual" else None)
    alerts = agent.run(runtime)
    detection_s = time.perf_counter() - t
    t = time.perf_counter()
    result = Orchestrator(memory, InvestigationAgent(), ResponseAgent(), None).run_once()
    orchestration_s = time.perf_counter() - t
    messages = memory.read()
    errors = validate_bundle(messages, set(table["flow_id"].astype(str)))
    return {"alerts": alerts, "messages": messages, "errors": errors + result["errors"],
            "detection_s": round(detection_s, 1), "orchestration_s": round(orchestration_s, 1)}


def evaluate(table: pd.DataFrame, run: dict, triage: IncidentTriage | None) -> tuple[dict, list[dict]]:
    label = dict(zip(table["flow_id"].astype(str), table["label"].astype(int)))
    step = dict(zip(table["flow_id"].astype(str), np.where(table["label"] == 1, table["label_raw"].astype(str), "")))
    alerts = {a["message_id"]: a for a in run["messages"] if a["message_type"] == "Alert"}
    flow_of = {aid: next(r[5:] for r in a["evidence_refs"] if r.startswith("flow:")) for aid, a in alerts.items()}
    latest = latest_versions([m for m in run["messages"] if m["message_type"] == "IncidentUpdate"])
    open_inc = {i: u for i, u in latest.items() if u["status"] == "open"}
    in_incident = {a for u in open_inc.values() for a in u["alert_ids"]}
    attack_steps = {s for s in step.values() if s}
    alerted_steps = {step[flow_of[a]] for a in alerts if step[flow_of[a]]}
    incident_steps = {step[flow_of[a]] for a in in_incident if step[flow_of[a]]}
    kinds, rows = Counter(), []
    weighted_pure = 0
    for iid, u in open_inc.items():
        lab = np.array([label[flow_of[a]] for a in u["alert_ids"]])
        share = float(lab.mean())
        kind = "attack_majority" if share >= 0.9 else ("benign" if share <= 0.1 else "mixed")
        kinds[kind] += 1
        weighted_pure += max(lab.sum(), len(lab) - lab.sum())
        row = {"incident_id": iid, "alerts": len(lab), "attack_alerts": int(lab.sum()), "attack_share": share,
               "kind": kind, "contains_attack": bool(lab.sum() > 0),
               "detectors": dict(Counter(alerts[a]["detector"] for a in u["alert_ids"])),
               "steps": sorted({step[flow_of[a]] for a in u["alert_ids"] if step[flow_of[a]]})}
        if triage is not None:
            tri = triage.assess(u, [alerts[a] for a in u["alert_ids"]])
            row.update({"triage_expected_share": tri["expected_attack_share"]["estimate"],
                        "triage_priority": tri["priority"], "triage_class": tri["assessment"]})
        rows.append(row)
    labels_alerted = np.array([label[f] for f in flow_of.values()]) if flow_of else np.zeros(0)
    summary = {
        "alerts": len(alerts), "alerts_attack": int(labels_alerted.sum()), "alerts_benign": int(len(labels_alerted) - labels_alerted.sum()),
        "alerts_by_detector": dict(Counter(a["detector"] for a in alerts.values())),
        "alerts_in_open_incidents": len(in_incident),
        "benign_alerts_in_open_incidents": int(sum(1 - label[flow_of[a]] for a in in_incident)),
        "incidents_open": len(open_inc), **{f"incidents_{k}": kinds.get(k, 0) for k in ("attack_majority", "mixed", "benign")},
        "alert_weighted_purity": round(weighted_pure / max(len(in_incident), 1), 4),
        "attack_steps": len(attack_steps), "attack_steps_alerted": len(alerted_steps),
        "attack_steps_in_incidents": len(incident_steps),
        "contract_errors": len(run["errors"]), "detection_s": run["detection_s"], "orchestration_s": run["orchestration_s"],
    }
    return summary, rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--model", type=Path, required=True)
    ap.add_argument("--context-model", type=Path, required=True)
    ap.add_argument("--networks", default=",".join(TEST))
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "research_context_e2e")
    args = ap.parse_args(argv)
    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"{args.out} is not empty; choose a new folder")
    args.out.mkdir(parents=True, exist_ok=True)
    triage = IncidentTriage()
    results, incident_rows = [], []
    for net in [n for n in args.networks.split(",") if n]:
        table = load_feature_tables([args.data / f"features_{net}.csv.gz"])
        table["flow_id"] = table["flow_id"].astype(str)
        for policy in ("or", "contextual"):
            run = run_policy(table, policy, args, args.out / f"{net}_{policy}.db")
            summary, rows = evaluate(table, run, triage)
            results.append({"network": net, "policy": policy, **summary})
            incident_rows += [{"network": net, "policy": policy, **r} for r in rows]
            print(net, policy, json.dumps({k: summary[k] for k in ("alerts", "alerts_benign", "incidents_open",
                                                                   "incidents_benign", "incidents_attack_majority",
                                                                   "attack_steps_in_incidents", "contract_errors")}), flush=True)
    pd.DataFrame(results).to_csv(args.out / "policy_comparison.csv", index=False)
    pd.DataFrame(incident_rows).to_json(args.out / "incidents.json", orient="records", indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
