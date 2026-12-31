"""Score a finished FOX (or other AIT) replay against the ground-truth labels: detection, grouping, severity.

    python scripts/run_live.py --network fox --source features --speed max --start 2022-01-18T10:45:00Z \
        --end 2022-01-18T13:30:00Z --out outputs/live_stream/fox_check
    python scripts/score_replay.py --db outputs/live_stream/fox_check/sentinelai_live.db --network fox --out fox.json

Offline evaluation only: the agents never read labels, and nothing is trained or tuned here.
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

from sentinelai.detection.agent import alert_id_for_flow  # noqa: E402
from sentinelai.detection.evaluation import evaluate_predictions  # noqa: E402
from sentinelai.investigation.correlation import investigate  # noqa: E402
from sentinelai.investigation.live import alerts_frame  # noqa: E402
from sentinelai.platform.sessions import live_status  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402


def replayed(db: Path, table: pd.DataFrame) -> pd.DataFrame:
    """The rows this replay processed: its stored first and last event, checked against its stored flow count."""
    status = live_status(db)
    start = pd.to_datetime(table["start_time"], utc=True, format="mixed").dt.floor("s")
    rows = table[(start >= pd.Timestamp(status["first_event"])) & (start <= pd.Timestamp(status["last_event"]))]
    if len(rows) != status["flows_processed"]:
        raise SystemExit(f"{len(rows)} labelled flows in the replayed period, {status['flows_processed']} were processed")
    return rows


def score(db: Path, table: pd.DataFrame) -> dict:
    """table: flow_id, start_time, label, label_raw of the replayed network."""
    messages = SharedMemory(str(db)).read()
    alerts = {m["message_id"]: m for m in messages if m["message_type"] == "Alert"}
    flows = replayed(db, table)
    ids = flows["flow_id"].map(alert_id_for_flow)
    alerted = ids.isin(alerts)
    label, step = dict(zip(ids, flows["label"])), dict(zip(ids, flows["label_raw"]))
    latest, rated = {}, {}
    for m in messages:
        if m["message_type"] == "IncidentUpdate" and m["version"] >= latest.get(m["incident_id"], m)["version"]:
            latest[m["incident_id"]] = m
        elif m["message_type"] == "Assessment":
            rated[m["incident_id"], m["incident_version"]] = m
    incidents = []
    for i, u in sorted(latest.items(), key=lambda kv: -len(kv[1]["alert_ids"])):
        members, a = u["alert_ids"], rated.get((i, u["version"]))
        incidents.append({
            "incident_id": i, "alerts": len(members), "duplicates": len(members) - len(set(members)),
            "attack_share": round(sum(label.get(x, 0) for x in members) / len(members), 4),
            "sources": len({alerts[x]["src_ip"] for x in members}), "severity": a["severity"] if a else None,
            "policy_rule_id": a["policy_rule_id"] if a else None,
            "techniques": [f"{t['technique_id']} ({t['support']})" for t in u["candidate_techniques"]],
            "true_steps": dict(Counter(step.get(x) for x in members).most_common(6))})
    missed = flows[(flows["label"] == 1) & ~alerted]["label_raw"].value_counts().head(5)
    wrong = flows[(flows["label"] == 0) & alerted]["label_raw"].value_counts().head(5)
    groups = investigate(alerts_frame(alerts.values()))[1]
    return {"flows": int(len(flows)), "attack_flows": int(flows["label"].sum()), "alerts": len(alerts),
            "bursts": int(len(groups)), "metrics": evaluate_predictions(flows["label"], alerted.astype(int)),
            "missed_by_type": {k: int(v) for k, v in missed.items()},
            "false_positives_by_type": {k: int(v) for k, v in wrong.items()}, "incidents": incidents}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--db", type=Path, required=True)
    ap.add_argument("--network", default="fox")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)
    table = pd.read_csv(args.data / f"features_{args.network}.csv.gz", usecols=["flow_id", "start_time", "label", "label_raw"])
    result = json.dumps(score(args.db, table), indent=2)
    if args.out:
        args.out.write_text(result + "\n", encoding="utf-8")
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
