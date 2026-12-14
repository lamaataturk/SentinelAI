"""Two-sensor study: NetFlow Detection Agent alerts + AIT-ADS host/network IDS alerts.

    python scripts/ingest_ait_ads.py ...            (raw JSON -> data/processed/ads/ads_<net>.parquet)
    python scripts/run_two_sensor_pipeline.py --netflow-runs outputs/research_context_e2e \
        --ads data/processed/ads --labels data/raw/ait/ads/labels.csv --out outputs/two_sensor

    # dashboard-ready, from the published NetFlow runs (read only), risk block on:
    python scripts/run_two_sensor_pipeline.py --netflow-runs outputs/final_live --ads data/processed/ads \
        --labels data/raw/ait/ads/labels.csv --risk --platform-layout --out outputs/two_sensor_live
    python scripts/run_platform.py --network wardbeck --runs outputs/two_sensor_live

For each network, a NEW database receives (a) the NetFlow alerts of the stored run (read-only
copy) and (b) every AIT-ADS alert of that network, then the unchanged Investigation and Response
Agents run (triage on). Nothing is relabelled and no relationship between the two sources is
assumed: alerts end up in the same incident only through the correlation rules (shared host or
IP, time). The IDS observation adapter (investigation/knowledge.py) turns mapped IDS signatures
into *suspected* evidence; strong support still requires analyst review (mapper.py).

Evaluation (labels joined afterwards): per incident, the share of attack evidence = NetFlow
alerts on attack-labelled flows + IDS alerts inside an AIT attack-phase window that involve an
IP seen in that network's attack flows. Phase windows are time ranges, so IDS labels are noisier
than flow labels; this is reported, not hidden.
"""
from __future__ import annotations

import argparse
import gc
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
from sentinelai.investigation import InvestigationAgent  # noqa: E402
from sentinelai.investigation.ait_ads import raw_table_to_alert_messages  # noqa: E402
from sentinelai.investigation.triage import IncidentTriage  # noqa: E402
from sentinelai.platform.orchestrator import Orchestrator  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.platform.metadata import set_meta  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.response.response_agent import ResponseAgent  # noqa: E402

TEST = ["fox", "harrison", "wardbeck", "wheeler", "wilson"]
SEV = ["Low", "Medium", "High", "Critical"]


def latest(msgs):
    out = {}
    for u in (m for m in msgs if m["message_type"] == "IncidentUpdate"):
        if u["incident_id"] not in out or u["version"] > out[u["incident_id"]]["version"]:
            out[u["incident_id"]] = u
    return out


def run(net: str, args) -> Path:
    db = args.out / net / "sentinelai_live.db" if args.platform_layout else args.out / f"{net}_two_sensor.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    if db.exists():
        raise SystemExit(f"{db} exists; choose a new --out")
    source = args.netflow_runs / f"{net}_or.db"           # compare_alert_policies_end_to_end.py layout
    if not source.exists():                                  # run_live_pipeline.py layout (e.g. outputs/final_live)
        source = args.netflow_runs / net / "sentinelai_live.db"
    if not source.exists():
        raise SystemExit(f"no NetFlow run for {net} in {args.netflow_runs}")
    table = pd.read_parquet(args.ads / f"ads_{net}.parquet")   # inputs checked before any database is created
    mem = SharedMemory(str(db))
    set_meta(db, "data_source", "agents")
    netflow = SharedMemory(str(source)).read("Alert")      # read only
    n_netflow = len(netflow)
    mem.write_many(netflow)
    del netflow
    n_ids = 0
    for start in range(0, len(table), 50_000):   # chunked: keeps peak memory down on ~600k-alert networks
        ids = raw_table_to_alert_messages(table.iloc[start:start + 50_000], net)
        n_ids += len(ids)
        mem.write_many(ids)
    del table, ids
    gc.collect()
    t = time.perf_counter()
    # The Investigation Agent investigates a whole network at once: under the Orchestrator the first
    # Alert triggers investigate_network() over every stored alert and the rest are skipped. Calling
    # it directly does exactly that without the Orchestrator also holding all ~700k alerts in memory
    # (an 8 GB workspace otherwise runs out on harrison/wheeler/wilson). The Response Agent then runs
    # under the Orchestrator as usual.
    InvestigationAgent().investigate_network(net, mem)
    gc.collect()
    res = Orchestrator(mem, None, ResponseAgent(triage=IncidentTriage(), risk=args.risk), None).run_once()
    if args.platform_layout:        # the dashboard's Reports page: one report, for the largest open incident
        open_inc = [u for u in latest(mem.read("IncidentUpdate")).values() if u["status"] == "open"]
        if open_inc:
            main = max(open_inc, key=lambda u: len(u["alert_ids"]))
            assessment = next(a for a in mem.read("Assessment")
                              if a["incident_id"] == main["incident_id"] and a["incident_version"] == main["version"])
            request = {"message_id": f"repreq-{main['incident_id']}-v{main['version']}", "message_type": "ReportRequest",
                       "schema_version": "1.0", "created_at": assessment["created_at"], "producer": "orchestrator",
                       "evidence_refs": [f"incident:{main['incident_id']}", f"assessment:{assessment['message_id']}"],
                       "incident_id": main["incident_id"], "assessment_id": assessment["message_id"],
                       "requested_by_reason": "Largest open incident", "format": "markdown"}
            mem.write(request)
            flows = set(pd.read_csv(args.data / f"features_{net}.csv.gz", usecols=["flow_id"])["flow_id"].astype(str))
            ReportingAgent(db.parent / "reports", flow_ids=flows).run(request, mem)
    print(f"{net}: {n_netflow:,} NetFlow + {n_ids:,} IDS alerts -> {res['incidents_processed']} incident "
          f"updates in {time.perf_counter() - t:.0f}s, {len(res['errors'])} errors", flush=True)
    return db


def evaluate(net: str, db: Path, args, flows: pd.DataFrame, phases: pd.DataFrame) -> tuple[list[dict], dict]:
    label = dict(zip(flows["flow_id"].astype(str), flows["label"].astype(int)))
    attack_ips = set(flows.loc[flows["label"] == 1, "src_ip"].astype(str)) | set(flows.loc[flows["label"] == 1, "dst_ip"].astype(str))
    windows = phases[phases["scenario"] == net]
    msgs = SharedMemory(str(db)).read()
    alerts = {m["message_id"]: m for m in msgs if m["message_type"] == "Alert"}
    inc = {i: u for i, u in latest(msgs).items() if u["status"] == "open"}
    cur = {}
    for s in (m for m in msgs if m["message_type"] == "Assessment"):
        if s["incident_id"] in inc and s["incident_version"] == inc[s["incident_id"]]["version"]:
            cur[s["incident_id"]] = s

    win = windows[["attack", "start", "end"]].to_numpy()

    def phase_of(a):
        ts = pd.Timestamp(a["first_seen"]).timestamp()
        return next((p for p, s, e in win if s - 30 <= ts <= e + 30), None)

    rows = []
    for iid, u in inc.items():
        members = [alerts[a] for a in u["alert_ids"]]
        attack, phase_seen, sources = 0, Counter(), Counter()
        for a in members:
            if a["detector"] == "ids":
                sources[a["ids_source"]] += 1
                ph = phase_of(a)
                if ph and {a.get("host_ip"), a.get("src_ip"), a.get("dst_ip")} & attack_ips:
                    attack += 1
                    phase_seen[ph] += 1
            else:
                sources["netflow"] += 1
                flow = next(r[5:] for r in a["evidence_refs"] if r.startswith("flow:"))
                attack += label.get(flow, 0)
        share = attack / len(members)
        s = cur.get(iid, {})
        rows.append({"network": net, "incident_id": iid, "alerts": len(members), "attack_share": round(share, 4),
                     "kind": "attack_majority" if share >= 0.9 else "benign" if share <= 0.1 else "mixed",
                     "sources": dict(sources), "two_sensors": sources.get("netflow", 0) > 0 and sum(
                         v for k, v in sources.items() if k != "netflow") > 0,
                     "severity": s.get("severity"), "policy_rule": s.get("policy_rule_id"),
                     "techniques": ";".join(f"{t['technique_id']}({t['support']})" for t in u["candidate_techniques"]),
                     "stages": ";".join(f"{x['stage']}({x['support']})" for x in u["stage_hypotheses"]),
                     "attack_phases": ";".join(sorted(phase_seen)),
                     "triage_priority": (s.get("triage") or {}).get("priority")})
    info = {"alerts": len(alerts), "ids_alerts": sum(a["detector"] == "ids" for a in alerts.values()),
            "contract_errors": len(validate_bundle(msgs, set(flows["flow_id"].astype(str))))}
    return rows, info


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--netflow-runs", type=Path, required=True)
    ap.add_argument("--ads", type=Path, required=True)
    ap.add_argument("--labels", type=Path, required=True)
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--networks", default=",".join(TEST))
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "two_sensor")
    ap.add_argument("--risk", action="store_true", help="attach the risk block to every Assessment (severity unchanged)")
    ap.add_argument("--platform-layout", action="store_true",
                    help="write <out>/<network>/sentinelai_live.db plus one report, so that "
                         "scripts/run_platform.py --network <network> --runs <out> can show it")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    phases = pd.read_csv(args.labels)
    rows, infos = [], {}
    for net in [n for n in args.networks.split(",") if n]:
        db = run(net, args)
        flows = pd.read_csv(args.data / f"features_{net}.csv.gz", usecols=["flow_id", "src_ip", "dst_ip", "label"])
        r, info = evaluate(net, db, args, flows, phases)
        rows += r
        infos[net] = info
        pd.DataFrame(rows).to_csv(args.out / "incidents.csv", index=False)
        (args.out / "runs.json").write_text(json.dumps(infos, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
