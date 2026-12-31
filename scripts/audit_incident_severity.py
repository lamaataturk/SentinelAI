"""Offline audit: why is every real incident rated Low? (evaluation only)

    python scripts/audit_incident_severity.py            # the five test networks
    -> outputs/evaluation/incident_severity_audit.csv     one row per incident
       outputs/evaluation/incident_severity_audit.json    totals and the per-step reasons

For every incident's latest version it records what the agents produced (alerts, distinct
Kill Chain stages, techniques, strong/weak support, Actions on Objectives, severity and the
deciding policy rule) and recomputes the severity the O-4 policy table gives for that
content, independently of the Response Agent. It also reads AIT's ground-truth labels
(here only, never by an agent) to show which attack steps the incident really contains and
whether attack steps were split across incidents.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402

NETWORKS = ["fox", "harrison", "wardbeck", "wheeler", "wilson"]

# Ground truth, for evaluation only: the Kill Chain stage each AIT attack label belongs to.
# Scans and discovery from the attacker's VPN foothold are listed as reconnaissance/discovery.
TRUE_STAGE = {
    "host_discover_local": "reconnaissance", "host_discover_dmz": "reconnaissance",
    "service_scan": "reconnaissance", "dns_brute_force_start": "reconnaissance",
    "wpscan": "reconnaissance", "dirb_scan": "reconnaissance", "vpn_connect": "delivery",
    "online_cracking": "exploitation", "upload_rce_shell": "exploitation",
    "data exfiltration": "actions_on_objectives",
}
STAGE_ORDER = ["reconnaissance", "weaponization", "delivery", "exploitation", "installation",
               "command_and_control", "actions_on_objectives"]


def true_stage(label: str) -> str:
    # Commands run through the web shell (check_*, read_*, list_*, dump_*, clear) = C2.
    return TRUE_STAGE.get(label, "command_and_control")


def policy_severity(update: dict, alerts: dict | None = None) -> tuple[str, str]:
    """The O-4 table (docs/specs/4_response_agent.md), applied to the incident's content.

    alerts: Alert messages by ID, for the scan rule of 31 Dec 2026 (written here a second time on purpose)."""
    stages = {s["stage"]: s["support"] for s in update["stage_hypotheses"]}
    findings = list(update["candidate_techniques"]) + list(update["stage_hypotheses"])
    strong = any(f["support"] == "strong" for f in findings)
    if stages.get("exploitation") == "strong" and False:  # needs reviewed proof + a critical asset
        return "Critical", "SEV-CRITICAL-ASSET-EXPLOIT"
    if len(stages) >= 3 and stages.get("actions_on_objectives") == "strong":
        return "High", "SEV-MULTISTAGE-OBJECTIVE"
    if strong:
        return "Medium", "SEV-STRONG-EVIDENCE"
    if len(stages) >= 2:
        return "Medium", "SEV-MULTISTAGE-WEAK"
    cited = {r[6:] for t in update["candidate_techniques"] if t["technique_id"] == "T1595" for r in t["evidence_refs"]
             if r.startswith("alert:")} & set(update["alert_ids"])
    targets = defaultdict(set)
    for a in (alerts[i] for i in cited if i in (alerts or {})):
        if a["detector"] == "hybrid":
            targets[a["src_ip"]].add((a["dst_ip"], a["dst_port"]))
    if max(map(len, targets.values()), default=0) >= 10:
        return "Medium", "SEV-CORROBORATED-SCAN"
    if len(update["alert_ids"]) == 1:
        mapped = bool(update["candidate_techniques"] or update["stage_hypotheses"])
        return "Low", "SEV-SINGLE-WEAK" if mapped else "SEV-SINGLE-UNMAPPED"
    return "Low", "SEV-LIMITED-EVIDENCE"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=ROOT / "outputs" / "final_live")
    ap.add_argument("--features", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "evaluation")
    ap.add_argument("--networks", default=",".join(NETWORKS))
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)

    rows, fragmentation = [], {}
    for net in args.networks.split(","):
        memory = SharedMemory(args.runs / net / "sentinelai_live.db")
        labels = pd.read_csv(args.features / f"features_{net}.csv.gz",
                             usecols=["flow_id", "label", "label_raw"]).set_index("flow_id")
        alerts = {a["message_id"]: a for a in memory.read("Alert")}
        flow_of = {i: a["evidence_refs"][0].removeprefix("flow:") for i, a in alerts.items()}
        latest = {}
        for u in memory.read("IncidentUpdate"):
            if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
                latest[u["incident_id"]] = u
        assessment = {}
        for a in memory.read("Assessment"):
            if a["incident_version"] == latest[a["incident_id"]]["version"]:
                assessment[a["incident_id"]] = a
        label_incidents = defaultdict(Counter)
        for inc in latest.values():
            raw = labels.loc[[flow_of[a] for a in inc["alert_ids"]], ["label", "label_raw"]]
            attack = raw[raw["label"] == 1]["label_raw"]
            for lab, n in attack.value_counts().items():
                label_incidents[lab][inc["incident_id"]] += int(n)
            stages = {s["stage"]: s["support"] for s in inc["stage_hypotheses"]}
            findings = inc["candidate_techniques"] + inc["stage_hypotheses"]
            expected, expected_rule = policy_severity(inc, alerts)
            a = assessment.get(inc["incident_id"])
            true_stages = sorted({true_stage(l) for l in attack.unique()}, key=STAGE_ORDER.index)
            rows.append({
                "incident_id": inc["incident_id"], "network": net, "alerts": len(inc["alert_ids"]),
                "distinct_stages": len(stages),
                "stages": ";".join(f"{s} ({v})" for s, v in stages.items()) or "none",
                "techniques": len(inc["candidate_techniques"]),
                "technique_list": ";".join(f"{t['technique_id']} ({t['support']})" for t in inc["candidate_techniques"]),
                "strong_evidence": sum(f["support"] == "strong" for f in findings),
                "weak_evidence": sum(f["support"] == "weak" for f in findings),
                "actions_on_objectives": stages.get("actions_on_objectives", "none"),
                "current_severity": a["severity"] if a else "Unassessed",
                "current_rule": a["policy_rule_id"] if a else "",
                "expected_policy_severity": expected, "expected_rule": expected_rule,
                "discrepancy": (a["severity"] if a else None) != expected,
                # evaluation only (ground truth):
                "gt_attack_alerts": len(attack), "gt_attack_share": round(len(attack) / len(inc["alert_ids"]), 3),
                "gt_attack_steps": len(attack.unique()),
                "gt_stages": ";".join(true_stages) or "none",
            })
        fragmentation[net] = {lab: len(c) for lab, c in label_incidents.items()}

    df = pd.DataFrame(rows).sort_values(["network", "alerts"], ascending=[True, False])
    df.to_csv(args.out / "incident_severity_audit.csv", index=False)
    summary = {
        "incidents": len(df),
        "severity": dict(Counter(df["current_severity"])),
        "discrepancies": int(df["discrepancy"].sum()),
        "with_any_stage": int((df["distinct_stages"] > 0).sum()),
        "with_2plus_stages": int((df["distinct_stages"] >= 2).sum()),
        "with_3plus_stages": int((df["distinct_stages"] >= 3).sum()),
        "with_2plus_techniques": int((df["techniques"] >= 2).sum()),
        "with_strong_evidence": int((df["strong_evidence"] > 0).sum()),
        "with_weak_evidence": int((df["weak_evidence"] > 0).sum()),
        "with_actions_on_objectives": int((df["actions_on_objectives"] != "none").sum()),
        "technique_support": dict(Counter(t for x in df["technique_list"] for t in x.split(";") if t)),
        "current_rules": dict(Counter(df["current_rule"])),
        "gt_incidents_with_attacks": int((df["gt_attack_alerts"] > 0).sum()),
        "gt_incidents_with_2plus_true_stages": int((df["gt_stages"].str.count(";") >= 1).sum()),
        "attack_label_spread_over_incidents": fragmentation,
    }
    (args.out / "incident_severity_audit.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
