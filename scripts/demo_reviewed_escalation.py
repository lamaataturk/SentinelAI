"""Legacy offline demonstration with synthetic observation placeholders.

    python scripts/demo_reviewed_escalation.py                      # fox
    python scripts/run_platform.py --network fox-reviewed           # show it

Works on a COPY of a test network's real agent output (outputs/final_live/<network>),
written to outputs/final_live/<network>-reviewed. The original run is not changed.

This script selects example alerts using dataset labels and creates placeholder references.
Those observations are explicitly synthetic and are filtered out before ATT&CK inference.
It must not be used as an operational review or as real telemetry. Use the normalized
evidence contract for sourced records.

No observations from this harness are eligible for ATT&CK inference. The agents never
receive labels; labels are used here only to select offline demonstration alert IDs.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.frameworks.mapper import EvidenceObservation  # noqa: E402
from sentinelai.investigation.live import InvestigationAgent  # noqa: E402
from sentinelai.platform.orchestrator import Orchestrator  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.response.response_agent import ResponseAgent  # noqa: E402

ATTACKERS = {"fox": "172.17.130.196"}   # docs/contracts/feature_contract.md


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--network", default="fox", choices=sorted(ATTACKERS))
    ap.add_argument("--runs", type=Path, default=ROOT / "outputs" / "final_live")
    ap.add_argument("--features", type=Path, default=ROOT / "data" / "processed")
    args = ap.parse_args(argv)

    net, attacker = args.network, ATTACKERS[args.network]
    source, target = args.runs / net, args.runs / f"{net}-reviewed"
    if not (source / "sentinelai_live.db").is_file():
        print(f"No agent output at {source}; run scripts/run_live_pipeline.py first.", file=sys.stderr)
        return 2
    if target.exists():
        shutil.rmtree(target)
    (target / "reports").mkdir(parents=True)
    shutil.copy2(source / "sentinelai_live.db", target / "sentinelai_live.db")
    memory = SharedMemory(target / "sentinelai_live.db")

    # The main incident: the open incident with the most alerts.
    latest = {}
    for update in memory.read("IncidentUpdate"):
        if update["incident_id"] not in latest or update["version"] > latest[update["incident_id"]]["version"]:
            latest[update["incident_id"]] = update
    main_incident = max(latest.values(), key=lambda u: len(u["alert_ids"]))
    in_incident = set(main_incident["alert_ids"])
    before = next(a for a in memory.read("Assessment")
                  if a["incident_id"] == main_incident["incident_id"]
                  and a["incident_version"] == main_incident["version"])

    labels = pd.read_csv(args.features / f"features_{net}.csv.gz",
                         usecols=["flow_id", "label_raw"]).set_index("flow_id")["label_raw"]
    alerts = sorted((a for a in memory.read("Alert") if a["message_id"] in in_incident),
                    key=lambda a: (a["created_at"], a["message_id"]))

    def first(test, what):
        for alert in alerts:
            if test(alert, labels.get(alert["evidence_refs"][0].removeprefix("flow:"))):
                return alert["message_id"]
        raise SystemExit(f"No {what} alert in {main_incident['incident_id']}")

    scan = first(lambda a, lab: a.get("src_ip") == attacker and "R-MANY-PORTS-5MIN" in a.get("rule_hits", []),
                 "scan")
    exploit = first(lambda a, lab: lab == "upload_rce_shell", "web exploit")
    shell_alerts = [a["message_id"] for a in alerts
                    if labels.get(a["evidence_refs"][0].removeprefix("flow:")) == "upload_rce_shell"]
    shell = shell_alerts[-1]          # the second upload flow: the shell itself
    command = first(lambda a, lab: lab == "check_user_id", "web shell command")

    synthetic_observations = [
        EvidenceObservation("active_scanning_verified", scan, f"raw_log:{net}/review-scan-sweep-from-attacker",
                            origin="synthetic_demo", verification_status="unverified", source_id="offline_demo"),
        EvidenceObservation("target_discovery", scan, f"raw_log:{net}/review-hosts-and-ports-discovered",
                            origin="synthetic_demo", verification_status="unverified", source_id="offline_demo"),
        EvidenceObservation("public_app_exploit_verified", exploit, f"raw_log:{net}/review-apache-upload-request",
                            origin="synthetic_demo", verification_status="unverified", source_id="offline_demo"),
        EvidenceObservation("exploitation_stage", exploit, f"raw_log:{net}/review-uploaded-php-file",
                            origin="synthetic_demo", verification_status="unverified", source_id="offline_demo"),
        EvidenceObservation("web_shell_verified", shell, f"raw_log:{net}/review-php-shell-in-uploads-folder",
                            origin="synthetic_demo", verification_status="unverified", source_id="offline_demo"),
        EvidenceObservation("web_shell_installation", shell, f"raw_log:{net}/review-shell-file-written",
                            origin="synthetic_demo", verification_status="unverified", source_id="offline_demo"),
        EvidenceObservation("interpreter_verified", command, f"raw_log:{net}/review-shell-command-log",
                            origin="synthetic_demo", verification_status="unverified", source_id="offline_demo"),
        EvidenceObservation("remote_tasking", command, f"raw_log:{net}/review-commands-from-attacker",
                            origin="synthetic_demo", verification_status="unverified", source_id="offline_demo"),
    ]

    # Only new messages are handled: everything already stored counts as processed.
    orchestrator = Orchestrator(memory, None, ResponseAgent(), ReportingAgent(target / "reports"))
    orchestrator.processed = {m["message_id"] for m in memory.read()}
    investigation = InvestigationAgent(external_sources={net: [attacker]},
                                        reviewed_observations=synthetic_observations)
    investigation.investigate_network(net, memory)
    result = orchestrator.run_once()

    after_update = memory.latest_incident(main_incident["incident_id"])
    after = next(a for a in memory.read("Assessment")
                 if a["incident_id"] == after_update["incident_id"]
                 and a["incident_version"] == after_update["version"])

    def show(update, assessment):
        return {"version": update["version"],
                "severity": assessment["severity"],
                "policy_rule": assessment["policy_rule_id"],
                "techniques": [f"{t['technique_id']} ({t['support']})" for t in update["candidate_techniques"]],
                "stages": [f"{s['stage']} ({s['support']})" for s in update["stage_hypotheses"]],
                "reasons": assessment["severity_reasons"]}

    summary = {"incident_id": main_incident["incident_id"], "network": net, "source_run": str(source),
               "synthetic_demo_alerts": {"scan": scan, "exploit": exploit,
                                          "web_shell": shell, "command": command},
               "before": show(main_incident, before), "after": show(after_update, after),
               "orchestrator": {k: v for k, v in result.items() if k != "errors"},
               "errors": result["errors"],
               "reports": sorted(p.name for p in (target / "reports").glob("*.md"))}
    (target / "escalation_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if not result["errors"] else 1


if __name__ == "__main__":
    sys.exit(main())
