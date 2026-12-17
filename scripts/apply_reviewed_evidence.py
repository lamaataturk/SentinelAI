"""Record analyst-reviewed evidence for an incident of a live run and re-rate it (14 Dec 2026).

    python scripts/apply_reviewed_evidence.py --run outputs/live_stream/fox-18jan-archive \
        --incident inc-fox-77b7075fdda3 --alert alert-... --technique T1048 \
        --evidence raw_log:dns-server/query.log#2022-01-18T13:05 \
        --stage-evidence raw_log:proxy/egress.log#2022-01-18T13:05 --analyst Reem

    python scripts/apply_reviewed_evidence.py --run outputs/live_stream/fox-18jan-archive   # apply what is recorded

Use it only after checking the real log behind the alert: the reference is stored as
analyst-verified evidence and makes the technique STRONG. The Investigation Agent then writes
a new incident version, the unchanged severity policy re-rates it (one strong technique ->
Medium; three linked stages with strong Actions on Objectives -> High), the containment step
escalates on the simulated layer, and the Reporting Agent writes the new report. Same as the
dashboard's "Confirm evidence" form; a running replay does this by itself.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.investigation import InvestigationAgent  # noqa: E402
from sentinelai.platform.config import load_flow_ids  # noqa: E402
from sentinelai.platform.live import EventDispatcher  # noqa: E402
from sentinelai.platform.review_escalation import (ReviewError, apply_reviewed_evidence,  # noqa: E402
                                                   explain, record_reviewed_evidence)
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.platform.timing import TimedMemory, TimingStore  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.response.containment import ContainmentEngine, containment_report  # noqa: E402
from sentinelai.response.enforcement import SimulatedEnforcement  # noqa: E402
from sentinelai.response.response_agent import DEMO_ASSET_INVENTORY, ResponseAgent  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", type=Path, required=True, help="folder of a live run (holds sentinelai_live.db)")
    ap.add_argument("--incident")
    ap.add_argument("--alert")
    ap.add_argument("--technique")
    ap.add_argument("--evidence", help="raw_log reference of the log you checked")
    ap.add_argument("--stage-evidence", default=None, help="a second, independent log for the Kill Chain stage")
    ap.add_argument("--analyst", default="")
    ap.add_argument("--external-sources", default="",
                    help="comma-separated IPs known to be outside the network (mapper context: a confirmed scan "
                         "from one of them can be strong T1595 with a Reconnaissance stage)")
    ap.add_argument("--asset-inventory", type=Path, default=None)
    ap.add_argument("--flows", type=Path, default=None, help="feature file for flow: reference checks")
    args = ap.parse_args(argv)

    db = args.run / "sentinelai_live.db"
    if not db.is_file():
        raise SystemExit(f"no live run database at {db}")
    base = SharedMemory(str(db))
    memory = TimedMemory(base, TimingStore(db))
    networks = set()
    if args.incident:
        if not (args.alert and args.technique and args.evidence):
            raise SystemExit("--incident needs --alert, --technique and --evidence")
        try:
            stored = record_reviewed_evidence(base, args.incident, args.alert, args.technique, args.evidence,
                                              args.stage_evidence, args.analyst)
        except ReviewError as exc:
            raise SystemExit(f"not recorded: {exc}") from exc
        print("recorded:", json.dumps(stored, indent=2))
        networks.add(base.get(args.alert)["network"])
    else:
        networks = {base.get(o["alert_id"])["network"] for o in base.investigation_observations()
                    if base.get(o["alert_id"])}
    if not networks:
        print("no reviewed evidence recorded; nothing to apply")
        return 0

    inventory = {k: dict(v) for k, v in DEMO_ASSET_INVENTORY.items()}
    if args.asset_inventory:
        for net, assets in json.loads(args.asset_inventory.read_text()).items():
            inventory.setdefault(net, {}).update(assets)
    flows = args.flows
    if flows is None:
        guess = ROOT / "data" / "processed" / f"features_{sorted(networks)[0]}.csv.gz"
        flows = guess if guess.is_file() else None
    external = [ip for ip in args.external_sources.split(",") if ip]
    dispatcher = EventDispatcher(memory, InvestigationAgent(external_sources=external),
                                 ResponseAgent(asset_inventory=inventory,
                                               containment=ContainmentEngine(SimulatedEnforcement(db), inventory)),
                                 ReportingAgent(args.run / "reports", flow_ids=load_flow_ids(flows) if flows else None),
                                 report_interval_s=0.0)
    result = apply_reviewed_evidence(memory, dispatcher, networks)
    if args.incident:
        result["result"] = explain(base, args.incident, args.technique)
    print(json.dumps(result, indent=2))
    for incident_id in {a["incident_id"] for a in result["assessments"]}:
        text = containment_report(base, incident_id)
        if text:
            (args.run / "reports" / f"containment-{incident_id}.md").write_text(text, encoding="utf-8")
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
