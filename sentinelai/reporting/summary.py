"""Grouped report sections for large incidents (L-4 extension, 2 Dec 2026).

A real AIT incident can hold tens of thousands of alerts (fox: 52,214). Listing each
one made a 35 MB report. For incidents above ReportingAgent.detail_limit the report
instead summarises the alerts in one pass (counts, distributions, groups) and keeps
every statement traceable: each line cites example alert IDs, and the complete list of
alerts with their evidence references is written to <request_id>.evidence.csv.

Everything here is computed from the stored messages only; nothing is inferred.
"""
from __future__ import annotations

import csv
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

TOP = 10                 # rows per "top" table
EXAMPLES = 3             # example alert IDs cited per line
REPRESENTATIVE = 12      # alerts shown in full
REF_PREVIEW = 20         # evidence references printed per technique/stage line

EVIDENCE_COLUMNS = ["alert_id", "first_seen", "last_seen", "detector", "producer", "alert_type",
                    "src_ip", "dst_ip", "host_ip", "dst_port", "protocol", "rf_score", "rule_hits",
                    "ids_source", "signature", "evidence_refs"]


def alert_type(alert: dict) -> str:
    """The alert's type as an analyst reads it (detector + rules, or the IDS signature)."""
    if alert["detector"] in ("rf", "rules", "hybrid", "context"):
        fallback = "Context model score" if alert["detector"] == "context" else "Random Forest score"
        return "Detection Agent: " + (" + ".join(alert["rule_hits"]) or fallback)
    return alert.get("signature") or alert.get("summary") or alert["detector"]


def _ref(ids) -> str:
    ids = list(ids)
    return "[Alert: " + ", ".join(ids[:EXAMPLES]) + (f", … {len(ids) - EXAMPLES} more" if len(ids) > EXAMPLES else "") + "]"


def write_evidence_export(alerts: list[dict], path: Path) -> int:
    """Every alert of the incident with its evidence references (CSV, one row per alert)."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(EVIDENCE_COLUMNS)
        for a in alerts:
            writer.writerow([a["message_id"], a["first_seen"], a["last_seen"], a["detector"], a["producer"],
                             alert_type(a), a.get("src_ip") or "", a.get("dst_ip") or "", a.get("host_ip") or "",
                             "" if a.get("dst_port") is None else a["dst_port"],
                             "" if a.get("protocol") is None else a["protocol"],
                             "" if a.get("rf_score") is None else repr(a["rf_score"]),
                             ";".join(a.get("rule_hits") or []), a.get("ids_source") or "",
                             a.get("signature") or "", ";".join(a["evidence_refs"])])
    return len(alerts)


def refs_line(refs: list[str], export_name: str | None) -> str:
    """Evidence references of a technique or stage, shortened when there are many."""
    if len(refs) <= REF_PREVIEW:
        return ", ".join(refs) or "No supporting references recorded"
    kinds = Counter(r.partition(":")[0] for r in refs)
    by_kind = ", ".join(f"{n:,} {k}" for k, n in sorted(kinds.items()))
    where = f"; full list in {export_name} and the IncidentUpdate" if export_name else ""
    return f"{len(refs):,} references ({by_kind}); first {REF_PREVIEW}: " + ", ".join(refs[:REF_PREVIEW]) + where


def _bucket(span_s: float) -> tuple[str, str]:
    if span_s <= 2 * 3600:
        return "10min", "10 minutes"
    if span_s <= 2 * 86400:
        return "1h", "1 hour"
    return "1D", "1 day"


def summary_sections(incident: dict, alerts: list[dict], export_name: str) -> list[str]:
    """Sections 2 (timeline) and 3 (evidence) for a large incident, in one pass."""
    incident_ref = f"[Incident: {incident['incident_id']}]"
    frame = pd.DataFrame({
        "id": [a["message_id"] for a in alerts],
        "t": pd.to_datetime([a["first_seen"] for a in alerts], utc=True, format="mixed"),
        "type": [alert_type(a) for a in alerts],
        "detector": [a["detector"] for a in alerts],
        "src": [a.get("src_ip") or a.get("host_ip") or "" for a in alerts],
        "dst": [a.get("dst_ip") or "" for a in alerts],
        "port": [a.get("dst_port") for a in alerts],
        "score": [np.nan if a.get("rf_score") is None else float(a["rf_score"]) for a in alerts],
    })
    lines = ["## 2. Event Timeline (summary)", "",
             f"{len(alerts):,} alerts; listed individually in `{export_name}`. {incident_ref}", ""]
    span = (frame["t"].max() - frame["t"].min()).total_seconds()
    freq, label = _bucket(span)
    buckets = frame.groupby(frame["t"].dt.floor(freq), sort=True)
    lines += [f"| Period start ({label}) | Alerts | Main alert types | Example alerts |", "|---|---:|---|---|"]
    for start, part in buckets:
        types = ", ".join(f"{t} ({n:,})" for t, n in part["type"].value_counts().head(2).items())
        lines.append(f"| {start:%Y-%m-%d %H:%M} | {len(part):,} | {types} | {_ref(part['id'])} |")
    counts = buckets.size()
    peak = counts.idxmax()
    lines += ["", f"- First alert: {frame['t'].min():%Y-%m-%dT%H:%M:%SZ} {_ref(frame.sort_values('t')['id'][:1])}",
              f"- Last alert: {frame['t'].max():%Y-%m-%dT%H:%M:%SZ} {_ref(frame.sort_values('t')['id'][-1:])}",
              f"- Busiest period: {peak:%Y-%m-%d %H:%M} with {counts.max():,} alerts "
              f"({counts.max() / max(counts.median(), 1):.1f}x the median period) "
              f"{_ref(buckets.get_group(peak)['id'])}", ""]

    lines += ["## 3. Evidence and Detection Results (summary)", "", "### Detection statistics", "",
              "| Detector | Alerts | Example alerts |", "|---|---:|---|"]
    for det, part in frame.groupby("detector"):
        lines.append(f"| {det} | {len(part):,} | {_ref(part['id'])} |")

    rule_ids = defaultdict(list)
    for a in alerts:
        for rule in a.get("rule_hits") or []:
            rule_ids[rule].append(a["message_id"])
    lines += ["", "### Detection rule contributions", ""]
    if rule_ids:
        lines += ["| Rule | Alerts it fired on | Share of alerts | Example alerts |", "|---|---:|---:|---|"]
        for rule, ids in sorted(rule_ids.items(), key=lambda x: -len(x[1])):
            lines.append(f"| {rule} | {len(ids):,} | {len(ids) / len(alerts):.1%} | {_ref(ids)} |")
    else:
        lines.append(f"No detection rule fired on these alerts. {incident_ref}")

    scored = frame.dropna(subset=["score"])
    lines += ["", "### Random Forest scores", ""]
    if scored.empty:
        lines.append(f"No alert carries a Random Forest score. {incident_ref}")
    else:
        q = scored["score"].quantile([0.0, 0.5, 0.9, 1.0])
        lines += [f"- {len(scored):,} alerts carry a score: min {q[0.0]:.3f}, median {q[0.5]:.3f}, "
                  f"90th percentile {q[0.9]:.3f}, max {q[1.0]:.3f} {_ref(scored.sort_values('score')['id'][-1:])}",
                  "", "| Score range | Alerts | Example alerts |", "|---|---:|---|"]
        edges = [0.0, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0001]
        binned = pd.cut(scored["score"], edges, right=False)
        for interval, part in scored.groupby(binned, observed=True):
            hi = min(interval.right, 1.0)
            lines.append(f"| {interval.left:.1f}–{hi:.1f} | {len(part):,} | {_ref(part['id'])} |")

    lines += ["", "### Source and destination context", ""]
    for title, column in (("Source IP (or reporting host)", "src"), ("Destination IP", "dst"),
                          ("Destination port", "port")):
        values = frame[frame[column].notna() & (frame[column] != "")]
        if values.empty:
            continue
        lines += [f"| {title} | Alerts | Example alerts |", "|---|---:|---|"]
        top = values.groupby(column)["id"]
        for value, n in values[column].value_counts().head(TOP).items():
            lines.append(f"| {value} | {n:,} | {_ref(top.get_group(value))} |")
        others = values[column].nunique() - TOP
        if others > 0:
            lines.append(f"| … {others:,} more | | see `{export_name}` |")
        lines.append("")

    lines += ["### Evidence grouped by alert type", "",
              "| Alert type | Alerts | First seen | Last seen | Distinct sources | Distinct destinations | Example alerts |",
              "|---|---:|---|---|---:|---:|---|"]
    for name, part in sorted(frame.groupby("type"), key=lambda x: -len(x[1])):
        lines.append(f"| {name} | {len(part):,} | {part['t'].min():%Y-%m-%d %H:%M:%S} | {part['t'].max():%Y-%m-%d %H:%M:%S}"
                     f" | {part['src'].nunique():,} | {part['dst'].nunique():,} | {_ref(part.sort_values('t')['id'])} |")

    # Representative alerts: first and last of each type and the highest scores.
    chosen = []
    for _, part in frame.sort_values("t").groupby("type", sort=False):
        chosen += [part["id"].iloc[0], part["id"].iloc[-1]]
    chosen += list(scored.sort_values("score", ascending=False)["id"][:3])
    chosen = list(dict.fromkeys(chosen))[:REPRESENTATIVE]
    by_id = {a["message_id"]: a for a in alerts}
    lines += ["", "### Representative alerts", "",
              "First and last alert of each type and the highest Random Forest scores. "
              f"Every other alert is in `{export_name}`.", ""]
    for alert_id in chosen:
        a = by_id[alert_id]
        ref = f"[Alert: {alert_id}]"
        score = "Not available" if a["rf_score"] is None else a["rf_score"]
        lines += [f"#### {alert_id}",
                  f"- Time: {a['first_seen']} {ref}",
                  f"- Source IP: {a['src_ip']} {ref}", f"- Destination IP: {a['dst_ip']} {ref}",
                  f"- Detector: {a['detector']} {ref}", f"- Random Forest score: {score} {ref}",
                  f"- Rule hits: {', '.join(a['rule_hits']) or 'None recorded'} {ref}",
                  f"- Evidence references: {', '.join(a['evidence_refs'])} {ref}", ""]
    lines += [f"- Full evidence export: `{export_name}` ({len(alerts):,} alerts, every evidence reference). "
              f"{incident_ref}", ""]
    return lines


def conclusions(incident: dict, assessment: dict, n_alerts: int) -> list[str]:
    """Investigation conclusions: the recorded facts only, with their sources."""
    incident_ref = f"[Incident: {incident['incident_id']}]"
    assessment_ref = f"[Assessment: {assessment['message_id']}]"
    techniques = ", ".join(f"{t['technique_id']} ({t['support']})" for t in incident["candidate_techniques"]) \
        or "none supported by the evidence"
    stages = ", ".join(f"{s['stage']} ({s['support']})" for s in incident["stage_hypotheses"]) or "none"
    hosts = incident["entities"].get("hosts", [])
    return ["### Investigation conclusions", "",
            f"- {n_alerts:,} alerts linked into one possible incident across {len(hosts):,} host(s) and "
            f"{len(incident['entities'].get('ips', [])):,} IP address(es). {incident_ref}",
            f"- Candidate ATT&CK techniques: {techniques}. {incident_ref}",
            f"- Kill Chain stage hypotheses: {stages}. {incident_ref}",
            f"- Evidence-based severity: {assessment['severity']} ({assessment['policy_rule_id']}). {assessment_ref}",
            "- These are hypotheses from the stored evidence, not confirmed findings.", ""]
