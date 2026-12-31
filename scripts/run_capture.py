"""Run all agents on REAL packets captured on your own lab network (not an AIT replay).

    python scripts/run_capture.py --list
    python scripts/run_capture.py --iface "Wi-Fi" --only 192.168.43.20 --rules-only
    python scripts/run_capture.py --iface "Wi-Fi" --only 192.168.43.20 --minutes 10
    python scripts/run_capture.py --iface "Wi-Fi" --only 192.168.43.20 --rules-only --respond firewall
    python scripts/run_capture.py --pcap saved.pcap --rules-only --network lab-file
    python scripts/run_capture.py --clear-firewall

Capture only on a network you own or may test. Use --only so that nobody else's traffic is
read. Only addresses, ports, flags, sizes and times are used; payloads are never stored.

Stop with Ctrl+C (or --minutes). Watch it in a second terminal:
    python scripts/run_platform.py --mode live --network lab --runs outputs/live_stream

Writes into --out (default outputs/live_stream/<network>/): sentinelai_live.db, reports/,
features_<network>.csv (the captured flow records) and capture_summary.json.
Response to a source that keeps raising alerts (--respond):
    watch     only log and monitor it, as the Low severity policy says (default)
    block     also block it on the simulated layer
    firewall  also block it for real in THIS machine's firewall, until Undo in the dashboard or the
              end of the capture. Needs an administrator terminal and --only with the other laptop's address.
Step-by-step guide: docs/live_capture_lab.md
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import re
import signal
import sys
import threading
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.contracts.messages import validate_bundle  # noqa: E402
from sentinelai.detection.stream import StreamingDetectionAgent  # noqa: E402
from sentinelai.investigation import InvestigationAgent  # noqa: E402
from sentinelai.platform.capture_control import SingleInstance  # noqa: E402
from sentinelai.platform.live import EventDispatcher  # noqa: E402
from sentinelai.platform.live_store import LiveFlowStore  # noqa: E402
from sentinelai.platform.metadata import set_meta  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.platform.timing import TimedMemory, TimingStore, latency_report, results_table  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.response.containment import ContainmentEngine, LiveBlock, containment_report  # noqa: E402
from sentinelai.response.enforcement import SimulatedEnforcement  # noqa: E402
from sentinelai.response.lab_firewall import (LabFirewall, firewall_state, is_admin, lab_targets,  # noqa: E402
                                              system_rules)
from sentinelai.response.response_agent import DEMO_ASSET_INVENTORY, ResponseAgent  # noqa: E402
from sentinelai.streaming.capture import CaptureSource, read_pcap, write_rules_only_bundle  # noqa: E402
from sentinelai.streaming.pipeline import LivePipeline  # noqa: E402
from sentinelai.streaming.replay import FLOW_COLUMNS  # noqa: E402


def capture_filter(only: str) -> str:
    """BPF filter for a comma-separated list of IPv4 addresses or networks."""
    parts = []
    for item in filter(None, (p.strip() for p in only.split(","))):
        net = ipaddress.IPv4Network(item, strict=False)        # raises on anything that is not an address
        parts.append(f"host {net.network_address}" if net.prefixlen == 32 else f"net {net}")
    return "ip and (tcp or udp)" + (f" and ({' or '.join(parts)})" if parts else "")


def list_interfaces() -> None:
    from scapy.interfaces import get_working_ifaces

    for iface in get_working_ifaces():
        print(f"{iface.name:<32} {iface.ip or '-':<16} {iface.description}")


def own_addresses() -> tuple[set[str], str | None]:
    """This machine's IPv4 addresses and its router."""
    import scapy.layers.inet  # noqa: F401
    from scapy.config import conf
    from scapy.interfaces import get_working_ifaces

    gateway = conf.route.route("0.0.0.0")[2]
    return {iface.ip for iface in get_working_ifaces() if iface.ip}, None if gateway == "0.0.0.0" else gateway


def interface_address(name: str | None) -> str | None:
    """This machine's address on the captured interface (shown on the dashboard)."""
    if not name:
        return None
    try:
        from scapy.interfaces import get_working_ifaces
        return next((i.ip for i in get_working_ifaces() if i.name == name and i.ip), None)
    except Exception:  # noqa: BLE001 - only a label
        return None


def stop_when_stdin_closes(stop) -> None:
    """The capture helper stops this process by closing its input. If the helper dies, the input closes too,
    so a capture (and its real block) never outlives the window that started it."""
    def wait():
        try:
            while sys.stdin.buffer.read(1):
                pass
        except (OSError, ValueError):
            pass
        stop()
    threading.Thread(target=wait, daemon=True).start()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("--list", action="store_true", help="list the network interfaces and exit")
    source.add_argument("--iface", help='interface name from --list, for example "Wi-Fi"')
    source.add_argument("--clear-firewall", action="store_true",
                        help="remove lab block rules left behind by a capture that was killed, and exit")
    source.add_argument("--pcap", type=Path, help="read a saved capture file instead of an interface")
    ap.add_argument("--only", default="", help="capture only these IPv4 addresses or networks (comma-separated)")
    ap.add_argument("--network", default="lab", help="name of this run in the messages and the dashboard")
    ap.add_argument("--minutes", type=float, default=None, help="stop after this long (default: until Ctrl+C)")
    ap.add_argument("--max-wait", type=float, default=5.0,
                    help="seconds before an unfinished connection is scored with its totals so far")
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "malak_random_forest.joblib",
                    help="a model bundle you trained yourself (joblib files can run code when loaded)")
    ap.add_argument("--rules-only", action="store_true",
                    help="run without the Random Forest: only the three rules can raise alerts")
    ap.add_argument("--respond", choices=("watch", "block", "firewall"), default="watch",
                    help="what to do about a source that keeps raising alerts (see above)")
    ap.add_argument("--block-after", type=int, default=5, help="alerts from one source before it is blocked")
    ap.add_argument("--adaptive", action="store_true",
                    help="let the rule thresholds adapt (off: a short lab run has no baseline to learn)")
    ap.add_argument("--external-sources", default="", help="comma-separated IPs declared outside the network")
    ap.add_argument("--asset-inventory", type=Path, default=None,
                    help='JSON {network: {"ip:<addr>" or "host:<name>": "critical" | "high" | ...}}')
    ap.add_argument("--report-interval", type=float, default=10.0, help="seconds between two reports of one incident")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--stop-on-stdin-close", action="store_true", help=argparse.SUPPRESS)   # used by capture_helper.py
    args = ap.parse_args(argv)

    if args.list:
        list_interfaces()
        return 0
    if args.clear_firewall:
        if not is_admin():
            ap.error("--clear-firewall needs an administrator terminal")
        system_rules().clear()
        print("No SentinelAI lab rule is left in this machine's firewall.")
        return 0
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", args.network):
        ap.error("--network may hold letters, digits, - and _ only")
    if args.minutes is not None and args.minutes <= 0:
        ap.error("--minutes must be positive")
    try:
        bpf = capture_filter(args.only)
    except ValueError as error:
        ap.error(f"--only: {error}")
    if args.pcap and not args.pcap.is_file():
        ap.error(f"no capture file at {args.pcap}")
    if args.pcap and args.only:
        ap.error("--only filters a live capture; it is not applied to --pcap")
    if not args.rules_only and not args.model.is_file():
        ap.error(f"no model bundle at {args.model}. Copy the trained model there, or use --rules-only")

    if args.block_after < 1:
        ap.error("--block-after must be at least 1")
    live_block = None
    if args.respond != "watch":
        if not args.iface:
            ap.error("--respond needs a live capture (--iface)")
        try:
            targets = lab_targets(args.only, *own_addresses())
        except ValueError as error:
            ap.error(f"--respond {args.respond}: {error}")
        if args.respond == "firewall" and not is_admin():
            ap.error("--respond firewall needs an administrator terminal (right-click PowerShell, Run as administrator)")
        live_block = LiveBlock(frozenset(targets), args.block_after, real_firewall=args.respond == "firewall",
                               model=not args.rules_only)

    out = args.out or ROOT / "outputs" / "live_stream" / args.network
    db = out / "sentinelai_live.db"
    if db.exists():
        ap.error(f"{db} already exists. Use another --network (for example {args.network}2) so runs do not mix")
    lock = SingleInstance("capture")
    if args.iface and not lock.acquire():
        ap.error("another live capture is already running on this machine. Stop it first")
    try:
        return _capture(args, out, db, bpf, live_block)
    finally:
        lock.release()


def _capture(args, out: Path, db: Path, bpf: str, live_block) -> int:
    out.mkdir(parents=True, exist_ok=True)
    model_path = write_rules_only_bundle(out / "rules_only.joblib") if args.rules_only else args.model

    inventory = {k: dict(v) for k, v in DEMO_ASSET_INVENTORY.items()}
    if args.asset_inventory:
        for net, assets in json.loads(args.asset_inventory.read_text(encoding="utf-8")).items():
            inventory.setdefault(net, {}).update(assets)

    capture = CaptureSource(args.network, packets=read_pcap(args.pcap) if args.pcap else None, iface=args.iface,
                            bpf=bpf, duration_s=args.minutes * 60 if args.minutes else None,
                            max_wait_s=args.max_wait)
    if args.rules_only:
        capture.note += " Rules only: no trained model is loaded, so every RF score of 0 is a placeholder."
    base = SharedMemory(str(db))
    timing = TimingStore(db)
    memory = TimedMemory(base, timing)
    # The model is loaded before the database is created: a model that cannot be read leaves no empty session.
    detector = StreamingDetectionAgent(model_path, memory, adaptive=args.adaptive, timing=timing)
    base.initialize()
    set_meta(db, "data_source", "agents")
    set_meta(db, "live_source", capture.note)
    response = ResponseAgent(asset_inventory=inventory, containment=ContainmentEngine(
        SimulatedEnforcement(db), inventory, live_block=live_block))
    reports_dir = out / "reports"
    external = [ip.strip() for ip in args.external_sources.split(",") if ip.strip()]
    dispatcher = EventDispatcher(memory, InvestigationAgent(external_sources=external), response,
                                 ReportingAgent(reports_dir, flow_ids=capture.flow_ids), timing=timing,
                                 report_interval_s=args.report_interval)

    def show(_batch, result):
        for a in result.alerts:
            print(f"ALERT {a['first_seen']}  {a['src_ip']} -> {a['dst_ip']}:{a['dst_port']}  "
                  f"{', '.join(a['rule_hits']) or 'Random Forest'}", flush=True)

    context = {"interface": args.iface, "monitored_ip": interface_address(args.iface), "filter": bpf if args.iface else None,
               "watched": [p.strip() for p in args.only.split(",") if p.strip()], "respond": args.respond,
               "block_after": args.block_after if live_block else None,
               "blockable": sorted(live_block.targets) if live_block else [],
               "detection": "rules only" if args.rules_only else "Random Forest + rules",
               "rf_threshold": None if args.rules_only else detector.threshold, "pid": os.getpid()}
    pipeline = LivePipeline(capture, detector, dispatcher, network=args.network, speed=1.0, on_batch=show,
                            flow_store=LiveFlowStore(db), context=context)
    signal.signal(signal.SIGINT, lambda *_: capture.stop())
    if args.stop_on_stdin_close:
        stop_when_stdin_closes(capture.stop)
    print(capture.note)
    if args.iface:
        print(f"Filter: {bpf}\nCapturing. Stop with Ctrl+C.", flush=True)
    started = time.perf_counter()
    firewall = LabFirewall(db, live_block.targets, every_s=0.25) if live_block and live_block.real_firewall else None
    try:
        if firewall:
            firewall.start()
            print(f"Real blocking is ON for {', '.join(sorted(live_block.targets))}, on this machine only.", flush=True)
        pipeline.run()
    finally:
        if firewall:
            firewall.stop()
    wall_s = time.perf_counter() - started

    if not len(capture):
        print(f"WARNING: no flow was captured (counters: {dict(capture.stats)}). Check --iface and --only.",
              file=sys.stderr)
    with (out / f"features_{args.network}.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, FLOW_COLUMNS)
        writer.writeheader()
        writer.writerows(capture.flows)
    messages = base.read()
    errors = validate_bundle(messages, capture.flow_ids)
    latest = {}
    for update in base.read("IncidentUpdate"):
        if update["incident_id"] not in latest or update["version"] > latest[update["incident_id"]]["version"]:
            latest[update["incident_id"]] = update
    reports_dir.mkdir(parents=True, exist_ok=True)
    for incident_id in latest:
        text = containment_report(base, incident_id, firewall_state(db), capture_ended=True)
        if text:
            (reports_dir / f"containment-{incident_id}.md").write_text(text, encoding="utf-8")
    severity = {(a["incident_id"], a["incident_version"]): a["severity"] for a in base.read("Assessment")}
    alerts = base.read("Alert")
    report = latency_report(base, timing)
    summary = {
        "network": args.network, "source": capture.note, "filter": bpf if args.iface else None,
        "model": "none (rules only)" if args.rules_only else str(args.model), "wall_s": round(wall_s, 1),
        "capture": dict(capture.stats), "flows": len(capture),
        "messages": dict(Counter(m["message_type"] for m in messages)),
        "alerts_by_rule": dict(Counter(r for a in alerts for r in a["rule_hits"])),
        "alerts_by_detector": dict(Counter(a["detector"] for a in alerts)),
        "incidents": [{"incident_id": i, "version": u["version"], "alerts": len(u["alert_ids"]),
                       "techniques": [f"{t['technique_id']} ({t['support']})" for t in u["candidate_techniques"]],
                       "severity": severity.get((i, u["version"]))} for i, u in latest.items()],
        "containment": dict(Counter(f"{c['action']}:{c['operation']}" for c in base.read("ContainmentAction"))),
        "respond": args.respond, "firewall_events": firewall_state(db)["events"],
        "latency": report["summary"], "dispatcher_errors": dispatcher.errors[:20],
        "contract_and_reference_errors": errors[:20],
        "audit_chain": base.verify_chain()["status"],
    }
    (out / "capture_summary.json").write_text(json.dumps(summary, indent=2, default=str) + "\n", encoding="utf-8")
    if args.iface and alerts:
        print(results_table(report, f"{args.network}: live capture, {len(capture):,} flows"))
    print(json.dumps({k: summary[k] for k in ("capture", "flows", "messages", "alerts_by_rule", "incidents",
                                              "containment")}, indent=2))
    print(f"Summary: {out / 'capture_summary.json'}; contract/reference errors: {len(errors)}; "
          f"dispatcher errors: {len(dispatcher.errors)}")
    return 1 if errors or dispatcher.errors else 0


if __name__ == "__main__":
    sys.exit(main())
