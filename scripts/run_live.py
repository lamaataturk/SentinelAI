"""Replay one AIT network as a live stream through all agents (14 Dec 2026).

    python scripts/run_live.py --network fox --speed 60
    python scripts/run_live.py --network fox --speed 60 --start 2022-01-18T00:00Z --end 2022-01-18T12:00Z
    python scripts/run_live.py --synthetic --speed 600         # no AIT data needed (SYNTHETIC flows)

This REPLAYS RECORDED Netflow records (AIT data set) as a live stream; it does not capture
packets. Flows are emitted one by one in start-time order at the chosen speed-up (60 = one
hour of capture per minute, "max" = no waiting). Each flow gets its 5-minute window features
incrementally (the same past-only code as the batch build), is scored by the Random Forest
and the rules at once, and an alert goes straight to shared memory. Investigation, Response
(with containment on the simulated enforcement layer) and Reporting react to each new
message through the event-driven dispatcher (sentinelai/platform/live.py).

Watch it while it runs (second terminal):
    python scripts/run_platform.py --network fox --runs outputs/live_stream

Writes into --out (default outputs/live_stream/<network>/):
    sentinelai_live.db          shared memory (messages, thresholds, containment, timings)
    reports/                    incident reports and containment reports
    live_summary.json           counts, threshold changes, latency metrics, checks
    latency_results.md          the latency table (mean, p50, p95, max) for the slides
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.contracts.features import WINDOW_FEATURES  # noqa: E402
from sentinelai.contracts.messages import validate_bundle  # noqa: E402
from sentinelai.detection.adaptive import AdaptivePolicy, ThresholdStore  # noqa: E402
from sentinelai.detection.stream import StreamingDetectionAgent  # noqa: E402
from sentinelai.investigation import InvestigationAgent  # noqa: E402
from sentinelai.platform.live import EventDispatcher  # noqa: E402
from sentinelai.platform.metadata import set_meta  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.platform.timing import TimedMemory, TimingStore, latency_report, results_table  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.response.containment import ContainmentEngine, containment_report  # noqa: E402
from sentinelai.response.enforcement import SimulatedEnforcement  # noqa: E402
from sentinelai.response.response_agent import DEMO_ASSET_INVENTORY, ResponseAgent  # noqa: E402
from sentinelai.streaming.pipeline import LivePipeline  # noqa: E402
from sentinelai.streaming.replay import FlowReplayer, load_network_flows  # noqa: E402


def parse_speed(value: str):
    if value.lower() in ("max", "none", "0"):
        return None
    speed = float(value)
    if speed <= 0:
        raise argparse.ArgumentTypeError("speed must be positive, or 'max'")
    return speed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--network", default="fox", help="AIT network (fox, harrison, wardbeck, wheeler, wilson, ...)")
    ap.add_argument("--synthetic", action="store_true",
                    help="replay SYNTHETIC AIT-shaped flows with a small model trained on them (no data needed)")
    ap.add_argument("--speed", type=parse_speed, default=60.0, help="speed-up: 1 = real time, 60, 600, or 'max'")
    ap.add_argument("--data-dir", type=Path, default=ROOT / "data")
    ap.add_argument("--source", choices=("auto", "zip", "features"), default="auto",
                    help="raw archive (exact times) or Habiba's feature file; auto = archive first")
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "malak_random_forest.joblib",
                    help="a model bundle you trained yourself (joblib files can run code when loaded)")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--db", type=Path, default=None, help="default: <out>/sentinelai_live.db (must not exist)")
    ap.add_argument("--start", default=None, help="replay only flows starting at or after this time (UTC)")
    ap.add_argument("--end", default=None, help="... and before this time")
    ap.add_argument("--max-flows", type=int, default=None)
    ap.add_argument("--no-adaptive", action="store_true", help="keep the rule thresholds fixed")
    ap.add_argument("--no-containment", action="store_true", help="Response Agent advises only (old behaviour)")
    ap.add_argument("--external-sources", default="",
                    help="comma-separated IPs known to be outside the network (mapper context: a confirmed scan "
                         "from one of them can be strong T1595 with a Reconnaissance stage)")
    ap.add_argument("--asset-inventory", type=Path, default=None,
                    help='JSON {network: {"ip:<addr>" or "host:<name>": "critical" | "high" | ...}}')
    ap.add_argument("--reports", choices=("latest", "none"), default="latest")
    ap.add_argument("--report-interval", type=float, default=30.0,
                    help="seconds (wall) between two reports of the same incident")
    ap.add_argument("--update-every", type=float, default=3600.0,
                    help="adaptive rules: event-time seconds between threshold updates")
    args = ap.parse_args(argv)

    network = "synth" if args.synthetic else args.network
    out = args.out or ROOT / "outputs" / "live_stream" / network
    out.mkdir(parents=True, exist_ok=True)
    db = args.db or out / "sentinelai_live.db"
    if db.exists():
        raise SystemExit(f"{db} already exists; choose a new --out or --db so runs do not mix")

    labels = None
    reference_windows = None
    if args.synthetic:
        from sentinelai.streaming.synthetic import synthetic_flows, synthetic_labels, train_synthetic_bundle
        flows = synthetic_flows(network=network)
        source = "SYNTHETIC flows (sentinelai/streaming/synthetic.py), not AIT data"
        model_path = train_synthetic_bundle(out / "synthetic_model.joblib")
        labels = dict(zip(flows["flow_id"], synthetic_labels(flows)))
    else:
        flows, source = load_network_flows(network, args.data_dir, args.source)
        model_path = args.model
        feature_file = args.data_dir / "processed" / f"features_{network}.csv.gz"
        if feature_file.is_file():
            import pandas as pd
            table = pd.read_csv(feature_file, usecols=["flow_id", "label", *WINDOW_FEATURES]).set_index("flow_id")
            labels = table["label"].to_dict()                  # evaluation only, after the run
            reference_windows = table[WINDOW_FEATURES]
    if not Path(model_path).is_file():
        raise SystemExit(f"no model bundle at {model_path} (train one with scripts/run_malak_pipeline.py)")

    inventory = {k: dict(v) for k, v in DEMO_ASSET_INVENTORY.items()}
    if args.asset_inventory:
        for net, assets in json.loads(args.asset_inventory.read_text()).items():
            inventory.setdefault(net, {}).update(assets)

    base = SharedMemory(str(db))
    base.initialize()
    set_meta(db, "data_source", "agents")
    set_meta(db, "live_source", source)
    timing = TimingStore(db)
    memory = TimedMemory(base, timing)
    policy = AdaptivePolicy(update_every_s=args.update_every)
    detector = StreamingDetectionAgent(model_path, memory, adaptive=not args.no_adaptive, policy=policy,
                                       timing=timing)
    enforcement = SimulatedEnforcement(db)
    response = ResponseAgent(asset_inventory=inventory,
                             containment=None if args.no_containment else ContainmentEngine(enforcement, inventory))
    reports_dir = out / "reports"
    flow_ids = set(flows["flow_id"])
    external = [ip for ip in args.external_sources.split(",") if ip]
    dispatcher = EventDispatcher(memory, InvestigationAgent(external_sources=external), response,
                                 ReportingAgent(reports_dir, flow_ids=flow_ids), timing=timing,
                                 reports=args.reports, report_interval_s=args.report_interval)
    replayer = FlowReplayer(flows, speed=args.speed, start=args.start, end=args.end, max_flows=args.max_flows)
    if not len(replayer):
        raise SystemExit("no flows in the chosen time window")

    streamed = []           # window features as computed live; compared with the file after the run

    def keep_windows(batch, result):
        if reference_windows is not None:
            streamed.extend((row["flow_id"], *(row[c] for c in WINDOW_FEATURES)) for row in result.rows)

    speed_label = "max (no waiting)" if args.speed is None else f"x{args.speed:g}"
    print(f"Replaying {len(replayer):,} recorded flows of {network} ({source}) at {speed_label}.")
    print("This replays recorded Netflow records as a live stream; it is not packet capture.")
    hours = (replayer.last_event_ts - replayer.first_event_ts) / 3600
    if args.speed:
        print(f"Event time covered: {hours:.1f} h -> about {hours * 3600 / args.speed / 60:.1f} min of wall time.")
    pipeline = LivePipeline(replayer, detector, dispatcher, network=network, speed=args.speed,
                            on_batch=keep_windows)
    t = time.perf_counter()
    status = pipeline.run()
    wall_s = time.perf_counter() - t

    # ---- checks and metrics (after the agents are done)
    window_check = None
    if reference_windows is not None:
        import pandas as pd
        live = pd.DataFrame(streamed, columns=["flow_id", *WINDOW_FEATURES]).set_index("flow_id")
        common = live.index.intersection(reference_windows.index)
        diff = (live.loc[common, WINDOW_FEATURES] - reference_windows.loc[common, WINDOW_FEATURES]).abs() > 1e-6
        window_check = {"flows_compared": int(len(common)),
                        "flows_with_a_difference": int(diff.any(axis=1).sum()),
                        "mismatches_per_feature": {c: int(diff[c].sum()) for c in WINDOW_FEATURES},
                        "reference": "Habiba's feature file"
                                     + (" (times rounded to ms: ties can differ)" if source.startswith("feature")
                                        else " (archive replay: should be identical)")}
    messages = base.read()
    bundle_errors = validate_bundle(messages, flow_ids)
    report = latency_report(base, timing)
    title = f"{network} replay at {speed_label}, {len(replayer):,} flows ({source.split(' ')[0]})"
    table_md = results_table(report, title)
    (out / "latency_results.md").write_text(
        table_md + "\nDefinitions: see sentinelai/platform/timing.py. Wall-clock seconds on the machine that "
        "ran the replay; 'event' is when the replay clock reached the flow's start, so the numbers include any "
        "backlog (a real exporter sends a record when the flow ends, which adds the flow's duration).\n")
    incidents = sorted({m["incident_id"] for m in messages if m["message_type"] == "IncidentUpdate"})
    reports_dir.mkdir(parents=True, exist_ok=True)
    for incident_id in incidents:
        text = containment_report(base, incident_id)
        if text:
            (reports_dir / f"containment-{incident_id}.md").write_text(text, encoding="utf-8")
    latest = {}
    for u in base.read("IncidentUpdate"):
        if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
            latest[u["incident_id"]] = u
    assessments = {(a["incident_id"], a["incident_version"]): a for a in base.read("Assessment")}
    severity = Counter(assessments[(i["incident_id"], i["version"])]["severity"]
                       for i in latest.values() if (i["incident_id"], i["version"]) in assessments)
    alerts = base.read("Alert")
    evaluation = None
    if labels is not None:          # evaluation only: labels never reached an agent
        alerted = {a["evidence_refs"][0][5:] for a in alerts}
        replayed = set(replayer.flows["flow_id"])
        attack = {f for f in replayed if labels.get(f) == 1}
        evaluation = {"attack_flows_replayed": len(attack), "attack_flows_alerted": len(attack & alerted),
                      "benign_flows_alerted": len(alerted - attack)}
    summary = {
        "network": network, "source": source, "speed": args.speed, "model": str(model_path), "database": str(db),
        "note": "Replay of recorded Netflow records as a live stream (not live packet capture).",
        "adaptive_rules": not args.no_adaptive, "containment": not args.no_containment,
        "status": status, "wall_s": round(wall_s, 1),
        "detection_busy_s": round(pipeline.detection_busy_s, 1), "dispatcher_busy_s": round(dispatcher.busy_s, 1),
        "messages": dict(Counter(m["message_type"] for m in messages)),
        "alerts_by_detector": dict(Counter(a["detector"] for a in alerts)),
        "incidents": len(latest), "severity_latest": dict(severity),
        "containment": dict(Counter(f"{c['action']}:{c['operation']}" for c in base.read("ContainmentAction"))),
        "threshold_versions": {n: ThresholdStore(db).latest_version(n) for n in ThresholdStore(db).networks()},
        "threshold_history": ThresholdStore(db).history(network, limit=50),
        "streaming_window_check": window_check,
        "latency": report["summary"], "latency_definitions": report["definitions"],
        "dispatcher_errors": dispatcher.errors[:20],
        "contract_and_reference_errors": bundle_errors[:20],
        "audit_chain": {k: v for k, v in base.verify_chain().items() if k in ("status", "chained", "head")},
        "evaluation_only": evaluation,
    }
    (out / "live_summary.json").write_text(json.dumps(summary, indent=2, default=str) + "\n")
    print(table_md)
    print(json.dumps({k: summary[k] for k in ("messages", "incidents", "severity_latest", "containment",
                                               "threshold_versions", "streaming_window_check")}, indent=2))
    print(f"Summary: {out / 'live_summary.json'}; contract/reference errors: {len(bundle_errors)}; "
          f"dispatcher errors: {len(dispatcher.errors)}")
    return 1 if bundle_errors or dispatcher.errors else 0


if __name__ == "__main__":
    sys.exit(main())
