"""ALL-3: run all four agents on one real AIT network, in live mode.

    python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz \
        --model outputs/malak_random_forest.joblib

1. Detection Agent (Malak): scores every flow of the feature file (labels removed)
   and writes Alerts to the shared-memory database.
2. Orchestrator (Lama) routes the Alerts to the Investigation Agent (Reem, live
   adapter), the IncidentUpdates to the Response Agent (Omar) and creates one
   ReportRequest per Assessment.
3. The Reporting Agent (Lama) writes the report of the main incident (most alerts,
   then highest severity). --reports all writes every report; that re-validates the
   whole database once per report, so it is slow on a full network.
4. Checks: every message follows the contract and every reference resolves, including
   flow: references against the feature file (L-5 EvidenceValidator).
5. Evaluation only, after the agents are done: how many attack flows were alerted and
   how many of those alerts ended up in an incident. Labels never reach an agent.

Writes <out>/all3_live_summary.json. The database defaults to a new file in <out>,
never the demo database. Use --db to write to the platform's live database instead.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import tracemalloc
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.contracts.messages import validate_bundle  # noqa: E402
from sentinelai.detection.agent import DetectionAgent  # noqa: E402
from sentinelai.detection.data import load_feature_tables  # noqa: E402
from sentinelai.investigation import InvestigationAgent  # noqa: E402
from sentinelai.investigation.triage import IncidentTriage  # noqa: E402
from sentinelai.platform.metadata import set_meta  # noqa: E402
from sentinelai.platform.orchestrator import Orchestrator  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.reporting.traceability import EvidenceValidator  # noqa: E402
from sentinelai.response.response_agent import ResponseAgent  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--features", required=True, type=Path, help="one features_<network>.csv.gz file")
    ap.add_argument("--model", required=True, type=Path, help="a model bundle you trained yourself")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "all3_live")
    ap.add_argument("--db", type=Path, default=None)
    ap.add_argument("--reports", choices=["main", "all"], default="main")
    ap.add_argument("--external-sources", default="",
                    help="comma-separated IPs known to be outside the network (mapper context)")
    ap.add_argument("--dns-rule-match", choices=["all", "any"], default="any",
                    help="T1048 from detector DNS rules: any (default) or all (original rule), docs/frameworks/o3-mapper.md")
    ap.add_argument("--decision-policy", choices=["or", "and", "contextual", "fusion"], default="or",
                    help="Detection alert policy: or (default, published results), and, or contextual "
                         "(opt-in second stage, needs --context-model; docs/research/agent_intelligence_upgrade.md)")
    ap.add_argument("--fusion-model", type=Path, default=None,
                    help="with --decision-policy fusion: a JSON from configs/fusion (vote, majority or stacking)")
    ap.add_argument("--context-model", type=Path, default=None, help="context model bundle you trained yourself")
    ap.add_argument("--triage", action="store_true",
                    help="attach the advisory incident triage to every Assessment (severity is unchanged)")
    ap.add_argument("--risk", action="store_true",
                    help="attach the uncertainty-aware risk block (evidence confidence, impact, missing telemetry)")
    args = ap.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)
    db = args.db or args.out / "sentinelai_live.db"
    if Path(db).exists():
        raise SystemExit(f"{db} already exists; choose a new --db so runs do not mix")
    memory = SharedMemory(str(db))
    set_meta(Path(db), "data_source", "agents")
    timing = {}

    table = load_feature_tables([args.features])
    networks = sorted(table["network"].astype(str).unique())
    flow_ids = set(table["flow_id"])
    runtime = table.drop(columns=["label", "label_raw"])          # the agents never see labels

    t = time.perf_counter()
    alerts = DetectionAgent(args.model, memory, decision_policy=args.decision_policy,
                            context_model_path=args.context_model,
                            fusion_model_path=args.fusion_model).run(runtime)
    timing["detection_s"] = round(time.perf_counter() - t, 1)
    print(f"Detection Agent: {len(alerts):,} alerts from {len(table):,} flows ({timing['detection_s']} s)")

    external = [ip for ip in args.external_sources.split(",") if ip]
    reports_dir = args.out / "reports"
    triage = IncidentTriage() if args.triage else None
    orchestrator = Orchestrator(memory, InvestigationAgent(external_sources=external, dns_rule_match=args.dns_rule_match),
                                ResponseAgent(triage=triage, risk=args.risk),
                                ReportingAgent(reports_dir, flow_ids=flow_ids) if args.reports == "all" else None)
    t = time.perf_counter()
    result = orchestrator.run_once()
    timing["orchestrator_s"] = round(time.perf_counter() - t, 1)
    print(f"Orchestrator: {json.dumps({k: v for k, v in result.items() if k != 'errors'})}, "
          f"{len(result['errors'])} errors ({timing['orchestrator_s']} s)")

    latest = {}
    for update in memory.read("IncidentUpdate"):
        if update["incident_id"] not in latest or update["version"] > latest[update["incident_id"]]["version"]:
            latest[update["incident_id"]] = update
    assessments = {(a["incident_id"], a["incident_version"]): a for a in memory.read("Assessment")}
    rank = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
    incidents = sorted(latest.values(), key=lambda i: (
        len(i["alert_ids"]), rank[assessments[(i["incident_id"], i["version"])]["severity"]]), reverse=True)

    report_paths = []
    if incidents and args.reports == "main":
        main_incident = incidents[0]
        assessment = assessments[(main_incident["incident_id"], main_incident["version"])]
        request = next(r for r in memory.read("ReportRequest") if r["assessment_id"] == assessment["message_id"])
        t = time.perf_counter()
        tracemalloc.start()
        report_paths.append(str(ReportingAgent(reports_dir, flow_ids=flow_ids).run(request, memory)))
        timing["reporting_s"] = round(time.perf_counter() - t, 1)
        timing["reporting_peak_python_memory_mb"] = round(tracemalloc.get_traced_memory()[1] / 1e6, 1)
        tracemalloc.stop()
    elif args.reports == "all":
        report_paths = sorted(str(p) for p in reports_dir.glob("*.md"))

    t = time.perf_counter()
    messages = memory.read()
    bundle_errors = validate_bundle(messages, flow_ids)
    validation = EvidenceValidator().validate(memory, flow_ids)
    timing["checks_s"] = round(time.perf_counter() - t, 1)

    # ---- evaluation only (labels), after every agent has finished
    labels = table.set_index("flow_id")["label"]
    alerted_flows = {a["evidence_refs"][0][len("flow:"):]: a["message_id"] for a in alerts}
    in_incident = {a for i in latest.values() if i["status"] == "open" for a in i["alert_ids"]}
    attack_flows = int((labels == 1).sum())
    alerted_attack = [f for f in alerted_flows if labels[f] == 1]
    summary = {
        "features": str(args.features), "networks": networks, "dns_rule_match": args.dns_rule_match, "model": str(args.model), "database": str(db),
        "decision_policy": args.decision_policy, "context_model": str(args.context_model) if args.context_model else None,
        "triage": bool(args.triage),
        "risk": bool(args.risk),
        # External copy of the message log's hash-chain head: lets a later check detect a
        # database whose messages AND chain were rewritten (memory.verify_chain()).
        "audit_chain": {k: v for k, v in memory.verify_chain().items() if k in ("status", "chained", "head")},
        "flows": len(table), "attack_flows": attack_flows,
        "alerts": len(alerts), "alerts_by_detector": dict(Counter(a["detector"] for a in alerts)),
        "alerted_attack_flows": len(alerted_attack),
        "alerted_benign_flows": len(alerted_flows) - len(alerted_attack),
        "alerted_attack_flows_in_an_incident": sum(alerted_flows[f] in in_incident for f in alerted_attack),
        "alerts_not_in_an_open_incident": len(set(alerted_flows.values()) - in_incident),
        "orchestrator": {k: v for k, v in result.items() if k != "errors"},
        "orchestrator_errors": result["errors"][:20],
        "incidents": len(latest),
        "incidents_open": sum(i["status"] == "open" for i in latest.values()),
        "severity": dict(Counter(assessments[(i["incident_id"], i["version"])]["severity"]
                                 for i in latest.values())),
        "policy_rules": dict(Counter(assessments[(i["incident_id"], i["version"])]["policy_rule_id"]
                                     for i in latest.values())),
        "techniques": dict(Counter(f"{t['technique_id']} ({t['support']})"
                                   for i in latest.values() for t in i["candidate_techniques"])),
        "stages": dict(Counter(f"{s['stage']} ({s['support']})"
                               for i in latest.values() for s in i["stage_hypotheses"])),
        "top_incidents": [
            {"incident_id": i["incident_id"], "version": i["version"], "alerts": len(i["alert_ids"]),
             "attack_alerts": None,  # evaluation only, filled below
             "severity": assessments[(i["incident_id"], i["version"])]["severity"],
             "policy_rule_id": assessments[(i["incident_id"], i["version"])]["policy_rule_id"],
             "start_time": i["start_time"], "end_time": i["end_time"], "hosts": i["entities"]["hosts"][:5],
             "techniques": [f"{t['technique_id']} ({t['support']})" for t in i["candidate_techniques"]],
             "stages": [f"{s['stage']} ({s['support']})" for s in i["stage_hypotheses"]]}
            for i in incidents[:10]],
        "contract_and_reference_errors": bundle_errors[:20],
        "evidence_validation": {k: validation[k] for k in ("valid", "messages_checked", "flow_references_checked")},
        "reports": report_paths,
        "report_files_bytes": {p.name: p.stat().st_size for p in sorted(reports_dir.glob("*"))} if reports_dir.exists() else {},
        "timing": timing,
    }
    flow_of_alert = {a["message_id"]: a["evidence_refs"][0][len("flow:"):] for a in alerts}
    for item in summary["top_incidents"]:
        members = latest[item["incident_id"]]["alert_ids"]
        item["attack_alerts"] = int(sum(labels[flow_of_alert[a]] == 1 for a in members if a in flow_of_alert))
    (args.out / "all3_live_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: summary[k] for k in ("alerts", "incidents", "severity", "techniques",
                                               "evidence_validation", "timing")}, indent=2))
    print(f"Contract/reference errors: {len(bundle_errors)}; summary: {args.out / 'all3_live_summary.json'}")
    if bundle_errors or not validation["valid"] or result["errors"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
