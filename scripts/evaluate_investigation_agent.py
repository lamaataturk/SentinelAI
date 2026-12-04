"""Evaluate the Investigation Agent's output on real four-agent runs (final validation).

    python scripts/evaluate_investigation_agent.py --runs outputs/phase3 \
        --networks fox harrison wardbeck wheeler wilson santos

For every network it reads <runs>/live_<network>/sentinelai_live.db READ-ONLY (SharedMemory.read
uses a mode=ro connection), behavioral_findings.json and the reports folder, runs the
deterministic investigation workflow on the latest version of every incident, and checks the
result in two groups:

A. Label-free checks (what the system claims must be supported by what it stored):
   1 evidence preservation  Detection fields survive into the incident, the assessment and the report
   2 workflow statements    every statement has evidence references that resolve; kinds are used
                            correctly (findings are only model observations, hypotheses never name a
                            technique or stage, uncertainty is never "low", only humans conclude);
                            a finding reached only by weak links is named as such and never counts as
                            behavioural support (added in the final validation)
   3 missing evidence       unavailable telemetry is declared, and no statement claims DNS query
                            names, payloads, process, user or authentication facts
   4 ATT&CK mapping         every candidate technique's evidence is in the incident; detector or IDS
                            evidence alone is never "strong"
   5 reporting              report IDs, severity and techniques equal the stored messages; every
                            alert ID in a report belongs to the incident; claims carry a source tag
   6 duplicates/conflicts   one incident per alert, one assessment per incident version

B. Label-based checks (AIT labels joined only here, after the agents ran):
   7 incident grouping      purity of incidents, attack alerts in incidents, fragmentation of the
                            attack over incidents, attack steps covered
   8 technique support      share of a technique's alert evidence whose flow carries an attack step
                            the technique describes (only for techniques with a defined step set)

Nothing here changes a database, a message or a finding. Writes <out>/investigation_agent_eval.json
and per_network.csv, per_incident.csv.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.investigation.evidence_links import network_hubs  # noqa: E402
from sentinelai.investigation.workflow import STEPS, investigate_incident  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402

# Attack steps (AIT label_raw) each technique describes. Techniques not listed are not judged.
TECHNIQUE_STEPS = {
    "T1048": {"data exfiltration"},
    "T1595": {"host_discover_local", "host_discover_dmz", "service_scan", "dirb_scan", "wpscan",
              "dns_brute_force_start"},
}
STATEMENT_SECTIONS = ("observed_facts", "verified_detection_evidence", "model_observations",
                      "statistical_deviations", "unexplained_observations", "cross_host_and_time", "hypotheses")
# Claims flow records cannot support. Checked in every statement (not in the missing-evidence list).
UNSUPPORTED_CLAIMS = re.compile(
    r"query name|queried domain|\bdomain name\b|payload contain|command line|process (?:name|ran|started)|"
    r"\bexecuted\b|logged in|login (?:succeeded|failed)|user account|password was|file (?:was )?(?:written|read)",
    re.I)
TECHNIQUE_OR_STAGE = re.compile(
    r"\bT1\d{3}\b|reconnaissance|weaponi[sz]ation|delivery|exploitation|installation|command and control|"
    r"actions on objectives", re.I)
REQUIRED_UNAVAILABLE = ("dns_query_logs", "endpoint_logs", "authentication_logs", "process_telemetry",
                        "packet_payloads")
ALERT_ID = re.compile(r"\balert-[0-9a-f]{16}\b")
TAG = re.compile(r"\[(?:Incident|Assessment|Alert|Report request|Finding)[: ]")


def latest_versions(updates):
    latest = {}
    for u in updates:
        if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
            latest[u["incident_id"]] = u
    return latest


def resolve(ref: str, ids: dict) -> bool:
    """Is a statement's evidence reference something that is stored?"""
    if ref.startswith("alert-"):
        return ref in ids["alert"]
    kind, _, value = ref.partition(":")
    if kind == "alert":
        return value in ids["alert"]
    if kind == "finding":
        return value in ids["finding"]
    if kind == "flow":
        return value in ids["flow"]
    if kind == "incident":
        return value in ids["incident"]
    if ref.startswith("review-") or kind == "review":
        return True                     # human review records live in a separate table
    return False


def check_workflow(rec: dict, ids: dict) -> dict:
    out = Counter()
    for section in STATEMENT_SECTIONS:
        for s in rec.get(section) or []:
            out["statements"] += 1
            refs = s.get("evidence_refs") or []
            if section == "statistical_deviations":
                ok_refs = bool(s.get("finding_id")) and s["finding_id"] in ids["finding"]
            else:
                ok_refs = bool(refs) and all(resolve(r, ids) for r in refs[:200])
            out["unsupported_statements"] += not ok_refs
            if s["kind"] == "analyst_conclusion":
                out["machine_written_conclusions"] += 1
            if section in ("model_observations", "unexplained_observations") and s["kind"] != "model_observation":
                out["finding_presented_as_fact_or_detection"] += 1
            if section in ("observed_facts", "verified_detection_evidence") and any(
                    str(r).startswith("finding:") for r in refs):
                out["finding_presented_as_fact_or_detection"] += 1
            if s["kind"] == "hypothesis" and TECHNIQUE_OR_STAGE.search(s["statement"]):
                out["hypothesis_names_technique_or_stage"] += 1
            if UNSUPPORTED_CLAIMS.search(s["statement"]):
                out["claims_unavailable_telemetry"] += 1
    # weak alert-finding links must be named as weak and never count as behavioural support
    lf = rec["linked_findings"]
    for s in rec.get("model_observations") or []:
        if s.get("strongest_link") == "weak" and "a host linked to the incident's alerts" in s["statement"] \
                and "weak link" not in s["statement"]:
            out["weak_link_presented_without_level"] += 1
        out["findings_entering_by_weak_links_only"] += "weak link(s) only" in s["statement"]
    weak_only = bool(lf["linked_by_alerts"]) and all(set(x["by_level"]) == {"weak"} for x in lf["linked_by_alerts"])
    if weak_only and not lf["on_incident_hosts"] and rec["confidence"]["behavioral_support"] not in ("none", "weak links only"):
        out["support_from_weak_links_only"] += 1
    c = rec["conclusion"]
    out["statements"] += 1
    out["conclusion_low_uncertainty"] += c.get("uncertainty") == "low"
    out["conclusion_is_hypothesis"] += c["kind"] == "hypothesis"
    out["conclusion_states_uncertainty_reasons"] += bool(c.get("uncertainty_reasons"))
    if UNSUPPORTED_CLAIMS.search(c["statement"]):
        out["claims_unavailable_telemetry"] += 1
    tel = rec["telemetry"]
    out["declares_required_gaps"] += all(not tel[k]["available"] for k in REQUIRED_UNAVAILABLE) and bool(
        rec["missing_evidence"])
    out["all_steps_present"] += list(rec["steps"]) == list(STEPS) and bool(rec["observed_facts"]) and bool(
        rec["verified_detection_evidence"]) and bool(rec["timeline"]) and bool(rec["missing_evidence"])
    return dict(out)


def check_report(path: Path, req: dict, assessment: dict, incident: dict) -> dict:
    text = path.read_text(encoding="utf-8")
    head = dict(re.findall(r"^\*\*(Incident|Assessment|Incident version):\*\* (\S+)", text, re.M))
    inc_alerts = set(incident["alert_ids"])
    mentioned = set(ALERT_ID.findall(text))
    tech_line = re.search(r"Candidate ATT&CK techniques: (.*?)\. \[", text)
    stored_tech = sorted(f"{t['technique_id']} ({t['support']})" for t in incident["candidate_techniques"])
    reported_tech = sorted(x.strip() for x in tech_line.group(1).split(",")) if tech_line and \
        tech_line.group(1) != "none" else []
    sev = re.search(r"\*\*Assigned severity:\*\* (\w+)", text)
    # claim lines of sections 1-8 must carry a source tag (sections 9-11 are general text)
    body = text.split("## 9.")[0]
    claims = [ln for ln in body.splitlines() if ln.startswith("- ") and "hypotheses from the stored evidence" not in ln]
    untagged = [ln for ln in claims if not TAG.search(ln) and "alert:" not in ln and "Evidence export" not in ln]
    csv_path = path.parent / (path.stem + ".evidence.csv")
    csv_rows = len(pd.read_csv(csv_path, usecols=["alert_id"])) if csv_path.exists() else None
    return {
        "report": path.name,
        "ids_match": head.get("Incident") == incident["incident_id"] and head.get("Assessment") == assessment["message_id"]
        and head.get("Incident version") == str(incident["version"]),
        "severity_matches": bool(sev) and sev.group(1) == assessment["severity"],
        "techniques_match": reported_tech == stored_tech,
        "foreign_alert_ids": len(mentioned - inc_alerts),
        "alert_ids_mentioned": len(mentioned),
        "claim_lines": len(claims), "untagged_claim_lines": len(untagged), "untagged_examples": untagged[:3],
        "has_uncertainty_section": "## 8. Uncertainty and Missing Evidence" in text,
        "has_benign_section": "## 9. Possible Benign Explanations" in text,
        "has_human_review_section": "## 10. Human Review" in text,
        "evidence_csv_rows": csv_rows,
        "evidence_csv_complete": csv_rows is None or csv_rows == len(inc_alerts),
    }


def evaluate_network(net: str, runs: Path, data: Path) -> tuple[dict, list[dict]]:
    run = runs / f"live_{net}"
    t0 = time.perf_counter()
    msgs = SharedMemory(str(run / "sentinelai_live.db")).read()
    by = defaultdict(list)
    for m in msgs:
        by[m["message_type"]].append(m)
    alerts = {a["message_id"]: a for a in by["Alert"]}
    latest = latest_versions(by["IncidentUpdate"])
    fpath = run / "behavioral_findings.json"
    findings = json.loads(fpath.read_text()) if fpath.exists() else None
    flow_tab = pd.read_csv(data / f"features_{net}.csv.gz", usecols=["flow_id", "start_time", "src_ip", "network"],
                           low_memory=False)
    ids = {"alert": set(alerts), "finding": {f["finding_id"] for f in findings or []},
           "flow": set(flow_tab["flow_id"].astype(str)), "incident": set(latest)}

    # 1 evidence preservation: Detection fields -> incident -> assessment
    flow_start = dict(zip(flow_tab["flow_id"].astype(str), pd.to_datetime(flow_tab["start_time"], utc=True)))
    flow_net = dict(zip(flow_tab["flow_id"].astype(str), flow_tab["network"].astype(str)))
    bad = Counter()
    for a in alerts.values():
        flow = next((r[5:] for r in a["evidence_refs"] if r.startswith("flow:")), None)
        if flow is None or flow not in flow_start:
            bad["alert_without_resolvable_flow"] += 1
            continue
        if abs((pd.Timestamp(a["first_seen"]) - flow_start[flow]).total_seconds()) > 0.001:
            bad["alert_time_differs_from_flow"] += 1
        if a.get("network") != flow_net[flow]:
            bad["alert_network_differs_from_flow"] += 1
        if a["detector"] in ("rf", "hybrid") and a.get("rf_score") is None:
            bad["rf_alert_without_score"] += 1
        if a["detector"] in ("rules", "hybrid") and not a.get("rule_hits"):
            bad["rule_alert_without_rule_hits"] += 1
    owner = Counter(aid for u in latest.values() if u["status"] != "closed" for aid in set(u["alert_ids"]))
    for u in latest.values():
        if u["network"] != net:
            bad["incident_network_wrong"] += 1
        if any(alerts[x]["network"] != net for x in u["alert_ids"] if x in alerts):
            bad["incident_holds_other_network_alert"] += 1
        span = [pd.Timestamp(alerts[x]["first_seen"]) for x in u["alert_ids"] if x in alerts]
        if span and (min(span).floor("s") < pd.Timestamp(u["start_time"]) or
                     max(span).floor("s") > pd.Timestamp(u["end_time"])):
            bad["incident_span_excludes_its_alerts"] += 1
        if not set(u["entities"]["ips"]) >= {alerts[x].get("src_ip") for x in u["alert_ids"] if x in alerts} - {None}:
            bad["incident_drops_alert_source_ip"] += 1
    assess_by_version = defaultdict(list)
    for s in by["Assessment"]:
        assess_by_version[(s["incident_id"], s["incident_version"])].append(s)
    current = {k: v for k, v in assess_by_version.items() if latest.get(k[0], {}).get("version") == k[1]}
    for (iid, ver), lst in current.items():
        inc_refs = {f"alert:{x}" for x in latest[iid]["alert_ids"]} | {f"incident:{iid}"}
        for s in lst:
            refs = [r for r in s["evidence_refs"] if r.startswith(("alert:", "incident:"))]
            if not set(refs) <= inc_refs:
                bad["assessment_cites_evidence_outside_incident"] += 1
    duplicates = {
        "alerts_in_two_open_incidents": sum(n > 1 for n in owner.values()),
        "incident_versions_with_two_assessments": sum(len(v) > 1 for v in assess_by_version.values()),
        "open_incidents_without_current_assessment": sum(1 for i, u in latest.items()
                                                          if u["status"] != "closed" and (i, u["version"]) not in current),
        "duplicate_finding_ids": (len(ids["finding"]) != len(findings)) if findings is not None else None,
    }

    # 4 ATT&CK mapping support (label-free part)
    tech = Counter()
    for u in latest.values():
        inc_alert_refs = {f"alert:{x}" for x in u["alert_ids"]}
        for t in u["candidate_techniques"]:
            tech["techniques"] += 1
            tech[f"support_{t['support']}"] += 1
            arefs = [r for r in t["evidence_refs"] if r.startswith("alert:")]
            tech["technique_evidence_outside_incident"] += not set(arefs) <= inc_alert_refs
            tech["technique_without_alert_evidence"] += not arefs
            if t["support"] == "strong" and not any(r.startswith(("raw_log:", "observation:")) for r in t["evidence_refs"]):
                tech["strong_from_alert_evidence_only"] += 1

    # 2-3 workflow over every open incident (latest version)
    hubs = network_hubs(list(alerts.values()), findings or [])
    wf = Counter()
    per_incident = []
    t_wf = time.perf_counter()
    for iid, u in sorted(latest.items()):
        if u["status"] == "closed":
            continue
        rec = investigate_incident(u, [alerts[x] for x in u["alert_ids"] if x in alerts], findings, hubs=hubs)
        c = check_workflow(rec, ids)
        wf.update(c)
        wf["incidents"] += 1
        per_incident.append({"network": net, "incident_id": iid, "version": u["version"], "alerts": len(u["alert_ids"]),
                             "hosts": len(u["entities"]["hosts"]), "link_confidence": u["confidence"],
                             "techniques": ";".join(f"{t['technique_id']}({t['support']})" for t in u["candidate_techniques"]),
                             "uncertainty": rec["conclusion"]["uncertainty"],
                             "findings_on_hosts": rec["linked_findings"]["on_incident_hosts"],
                             "severity": next((s["severity"] for s in current.get((iid, u["version"]), [])), None),
                             **{k: c.get(k, 0) for k in ("statements", "unsupported_statements")}})
    wf_seconds = time.perf_counter() - t_wf

    # 5 reports
    assessments = {s["message_id"]: s for s in by["Assessment"]}
    reports = []
    for r in by["ReportRequest"]:
        path = run / "reports" / f"{r['message_id']}.md"
        if path.exists():
            s = assessments[r["assessment_id"]]
            inc = next(u for u in by["IncidentUpdate"] if u["incident_id"] == s["incident_id"]
                       and u["version"] == s["incident_version"])
            reports.append(check_report(path, r, s, inc))

    # B. labels, joined only now
    lab = pd.read_csv(data / f"features_{net}.csv.gz", usecols=["flow_id", "label", "label_raw"], low_memory=False)
    step = dict(zip(lab["flow_id"].astype(str), np.where(lab["label"] == 1, lab["label_raw"].astype(str), "")))
    a_step = {aid: step.get(next((r[5:] for r in a["evidence_refs"] if r.startswith("flow:")), ""), "")
              for aid, a in alerts.items()}
    attack_alerts = {k for k, v in a_step.items() if v}
    in_open = {aid for aid in owner}
    inc_rows = []
    for row in per_incident:
        u = latest[row["incident_id"]]
        n_att = sum(bool(a_step.get(x)) for x in u["alert_ids"])
        share = n_att / len(u["alert_ids"]) if u["alert_ids"] else 0.0
        row.update(attack_alerts=n_att, attack_share=round(share, 4),
                   grouping=("attack" if share >= 0.9 else "benign" if share <= 0.1 else "mixed"),
                   attack_steps=";".join(sorted({a_step[x] for x in u["alert_ids"] if a_step.get(x)})))
        inc_rows.append(row)
    inc_df = pd.DataFrame(inc_rows)
    att_inc = inc_df[inc_df["attack_alerts"] > 0] if len(inc_df) else inc_df
    flows_attack_steps = set(lab.loc[lab["label"] == 1, "label_raw"].astype(str))
    alerted_steps = {v for v in a_step.values() if v}
    steps_in_incidents = {a_step[x] for x in in_open if a_step.get(x)}
    largest = att_inc["attack_alerts"].max() if len(att_inc) else 0
    grouping = {
        "incidents": int(len(inc_df)),
        "attack_incidents (>=90% attack alerts)": int((inc_df["grouping"] == "attack").sum()) if len(inc_df) else 0,
        "benign_incidents (<=10% attack alerts)": int((inc_df["grouping"] == "benign").sum()) if len(inc_df) else 0,
        "mixed_incidents": int((inc_df["grouping"] == "mixed").sum()) if len(inc_df) else 0,
        "incidents_holding_attack_alerts": int(len(att_inc)),
        "attack_alerts": len(attack_alerts),
        "attack_alerts_in_an_incident": len(attack_alerts & in_open),
        "attack_alerts_in_largest_attack_incident_share": round(largest / max(1, len(attack_alerts & in_open)), 4),
        "benign_alerts_inside_attack_majority_incidents": int(
            (inc_df.loc[inc_df["attack_share"] >= 0.5, "alerts"] - inc_df.loc[inc_df["attack_share"] >= 0.5,
                                                                              "attack_alerts"]).sum()) if len(inc_df) else 0,
        "alert_weighted_purity": round(float(
            (np.maximum(inc_df["attack_alerts"], inc_df["alerts"] - inc_df["attack_alerts"])).sum() / inc_df["alerts"].sum()), 4)
        if len(inc_df) else None,
        "attack_steps_in_flows": len(flows_attack_steps), "attack_steps_alerted": len(alerted_steps),
        "attack_steps_in_incidents": len(steps_in_incidents),
        "attack_steps_never_alerted": sorted(flows_attack_steps - alerted_steps),
        "high_link_confidence_incidents_that_are_benign": int(
            ((inc_df["link_confidence"] == "high") & (inc_df["grouping"] == "benign")).sum()) if len(inc_df) else 0,
    }
    tech_support = {}
    for u in latest.values():
        for t in u["candidate_techniques"]:
            want = TECHNIQUE_STEPS.get(t["technique_id"])
            if want is None:
                continue
            refs = [r[6:] for r in t["evidence_refs"] if r.startswith("alert:")]
            d = tech_support.setdefault(t["technique_id"], Counter())
            d["incidents"] += 1
            d["evidence_alerts"] += len(refs)
            d["evidence_alerts_with_matching_step"] += sum(a_step.get(x, "") in want for x in refs)
            d["evidence_alerts_benign"] += sum(not a_step.get(x) for x in refs)
            d["incidents_with_any_matching_step"] += any(a_step.get(x, "") in want for x in refs)

    summary = {
        "network": net, "alerts": len(alerts), "incidents_latest": len(latest),
        "open_incidents": sum(u["status"] != "closed" for u in latest.values()),
        "findings": None if findings is None else len(findings),
        "preservation_failures": dict(bad), "duplicates_and_conflicts": duplicates,
        "attack_mapping": dict(tech), "workflow": dict(wf), "workflow_seconds": round(wf_seconds, 1),
        "reports": reports, "grouping": grouping,
        "technique_label_support": {k: dict(v) for k, v in tech_support.items()},
        "severity": dict(Counter(r["severity"] for r in inc_rows)),
        "uncertainty": dict(Counter(r["uncertainty"] for r in inc_rows)),
        "seconds": round(time.perf_counter() - t0, 1),
    }
    return summary, inc_rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=ROOT / "outputs" / "phase3")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--networks", nargs="+", default=["fox", "harrison", "wardbeck", "wheeler", "wilson", "santos"])
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "phase4" / "investigation_agent")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    result, rows, flat = {}, [], []
    for net in a.networks:
        s, inc_rows = evaluate_network(net, a.runs, a.data)
        result[net] = s
        rows += inc_rows
        wf, g = s["workflow"], s["grouping"]
        flat.append({"network": net, "alerts": s["alerts"], "open_incidents": s["open_incidents"],
                     "findings": s["findings"],
                     "preservation_failures": sum(s["preservation_failures"].values()),
                     "statements": wf.get("statements", 0), "unsupported_statements": wf.get("unsupported_statements", 0),
                     "hypothesis_names_technique_or_stage": wf.get("hypothesis_names_technique_or_stage", 0),
                     "claims_unavailable_telemetry": wf.get("claims_unavailable_telemetry", 0),
                     "finding_presented_as_fact_or_detection": wf.get("finding_presented_as_fact_or_detection", 0),
                     "declares_required_gaps": f"{wf.get('declares_required_gaps', 0)}/{wf.get('incidents', 0)}",
                     "all_steps_present": f"{wf.get('all_steps_present', 0)}/{wf.get('incidents', 0)}",
                     "low_uncertainty": wf.get("conclusion_low_uncertainty", 0),
                     "weak_link_presented_without_level": wf.get("weak_link_presented_without_level", 0),
                     "support_from_weak_links_only": wf.get("support_from_weak_links_only", 0),
                     "findings_entering_by_weak_links_only": wf.get("findings_entering_by_weak_links_only", 0),
                     **{k: v for k, v in g.items() if not isinstance(v, list)},
                     "techniques": s["attack_mapping"].get("techniques", 0),
                     "strong_from_alert_evidence_only": s["attack_mapping"].get("strong_from_alert_evidence_only", 0),
                     "reports_checked": len(s["reports"]),
                     "reports_consistent": sum(r["ids_match"] and r["severity_matches"] and r["techniques_match"]
                                               and not r["foreign_alert_ids"] and r["evidence_csv_complete"]
                                               for r in s["reports"]),
                     "untagged_claim_lines": sum(r["untagged_claim_lines"] for r in s["reports"])})
        print(json.dumps(flat[-1], default=str), flush=True)
    (a.out / "investigation_agent_eval.json").write_text(json.dumps(result, indent=1, default=str) + "\n")
    pd.DataFrame(flat).to_csv(a.out / "per_network.csv", index=False)
    pd.DataFrame(rows).to_csv(a.out / "per_incident.csv", index=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
