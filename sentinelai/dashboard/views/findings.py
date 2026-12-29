"""Behavioural findings page: what the label-free baseline found, and how it relates to alerts.

Findings are model observations, never alerts: they are drawn with a dashed violet frame
and the label "Behavioural finding (not an alert)", while verified detections keep the
alert colours used elsewhere. Every finding lists its supporting flows, the alerts that
already cover part of it, why it is unusual and what is uncertain.
"""
from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinelai.dashboard import theme
from sentinelai.dashboard.views.common import fetch, system

FINDING_COLOR = "#A78BFA"
CATEGORY_LABELS = {
    "explained_by_alerts": ("Already explained by alerts", "#22C55E"),
    "overlaps_alerts": ("Overlaps existing alerts", "#3B82F6"),
    "unexplained_suspicious": ("Not explained by any detection", "#F97316"),
    "unusual_likely_benign": ("Unusual, likely routine (peer-wide)", "#94A3B8"),
    "insufficient_evidence": ("Insufficient evidence", "#64748B"),
}
SORTS = {"start": "Start time", "score": "Anomaly score", "flows": "Supporting flows", "unalerted": "Unalerted flows"}
PAGE = 50
REF_PAGE = 500
NEXT_STEPS = {
    "explained_by_alerts": "Review it with the overlapping alerts; it mainly confirms their timing and extent.",
    "overlaps_alerts": "Look at the supporting flows that no alert covers: same destinations and ports as the alerted ones?",
    "unexplained_suspicious": "Inspect the supporting flows and destinations; decide whether a detection is missing.",
    "unusual_likely_benign": "Check that the same pattern on other hosts is routine (e.g. discovery or update traffic).",
    "insufficient_evidence": "Usually safe to skip unless the host appears in an incident.",
}


def finding_card(f: dict) -> None:
    label, color = CATEGORY_LABELS.get(f["category"], (f["category"], "#64748B"))
    tw = f["time_window"]
    with st.container(border=True):
        theme.html_block(
            f"<div style='border-left:4px dashed {FINDING_COLOR};padding-left:10px'>"
            f"<b>{theme.esc(f['finding_id'])}</b> "
            + theme.badge("Behavioural finding (not an alert)", FINDING_COLOR)
            + theme.badge(label, color) + theme.badge(f"Anomaly confidence: {f['confidence']}", "#94A3B8")
            + "</div>")
        dst = ", ".join(f"{d['ip']} ({d['flows']})" for d in f["destinations"]["top_hosts"])
        ports = ", ".join(f"{p['port']} ({p['flows']})" for p in f["destinations"]["top_ports"])
        why = "; ".join(f"{d['feature'].replace('_', ' ')} {d['direction']} (robust z {d['robust_z']})"
                        for d in f["behavior"]["deviations"])
        ov = f["detection_overlap"]
        theme.kv([
            ("What happened", f"{f['supporting_flows']:,} flows from {f['source_host']} that deviate from the learned baseline"),
            ("Host", f["source_host"]),
            ("When", f"{theme.fmt_ts(tw['start'])} to {theme.fmt_ts(tw['end'])} "
                     f"({tw['windows']} window(s) of 15 min{', sustained' if tw['sustained'] else ''})"),
            ("Why unusual", why),
            ("Destinations", f"{f['destinations']['distinct_hosts']} hosts: {dst}"),
            ("Ports / services", f"{ports} · " + ", ".join(f"{k} {v}" for k, v in f["services"].items())),
            ("Already explained?", f"{ov['alerted_flows']:,} of {f['supporting_flows']:,} flows alerted "
                                   f"({ov['share']:.0%}); " + f["category_reason"]),
            ("Incidents", ", ".join(f["incident_refs"]) or "none linked"),
            ("Anomaly score", f"peak {f['anomaly_score']['peak']} (threshold {f['anomaly_score']['threshold']})"),
            ("Uncertain", "; ".join(f["uncertainty"])),
            ("Investigate next", NEXT_STEPS.get(f["category"], "")),
            ("Model", f"{f['model'].get('behavior_version')} · {f['model'].get('window_scorer', '')} · "
                      f"config {f['model'].get('findings_config')}"),
        ])
        with st.expander(f"Supporting flows ({f['evidence_refs_total']:,}) and alerts ({f['alert_refs_total']:,})"):
            full = fetch(f"/api/findings/{f['finding_id']}", max_refs=REF_PAGE)
            if full["evidence_refs_total"] > REF_PAGE or full["alert_refs_total"] > REF_PAGE:
                st.caption(f"Showing the first {REF_PAGE:,} references of each kind; the API pages the rest "
                           f"(/api/findings/{f['finding_id']}?max_refs=...&refs_offset=...).")
            st.dataframe(pd.DataFrame({"evidence_ref": full["evidence_refs"]}), hide_index=True, height=220)
            if full["alert_refs"]:
                st.dataframe(pd.DataFrame({"alert_id": full["alert_refs"]}), hide_index=True, height=160)
        with st.expander("Linked alerts (correlation model: direct / same host and time / contacted host)"):
            links = fetch(f"/api/findings/{f['finding_id']}/alerts", limit=50)
            st.caption(f"{links['total']:,} linked alert(s) · by relation {links['links_by_relation'] or '{}'} · "
                       f"by strength {links['links_by_level'] or '{}'} · rejected candidates "
                       f"{sum(links['rejected'].values()):,} · model {links['link_model']}")
            if links["missing_alert_refs"]:
                theme.banner(f"{len(links['missing_alert_refs'])} alert(s) referenced by this finding are not in the "
                             "alert store.", "warn")
            if links["links"]:
                st.dataframe(pd.DataFrame([{
                    "alert": l["alert_id"], "relation": l["relation"], "evidence type": l["evidence_type"],
                    "strength": l["strength"], "level": l["level"], "supporting": "; ".join(l["supporting"]),
                    "conflicting": "; ".join(l["conflicting"])} for l in links["links"]]),
                    hide_index=True, use_container_width=True, height=240)
            else:
                theme.empty("No alert is linked to this finding.")


def render(embedded: bool = False) -> None:
    sys_info = system()
    if not embedded:
        theme.header("Behavioural Findings",
                     "Unusual host behaviour found by a label-free baseline, and how much of it existing alerts already explain.")
        theme.demo_banner(sys_info)
    data = fetch("/api/findings", limit=1)
    if data.get("error"):
        theme.banner(f"Behavioural findings are unavailable: {data['error']}", "warn")
        return
    if not data["available"]:
        theme.empty(f"No behavioural findings file ({data['source']}). Run scripts/build_live_findings.py for this "
                    "database, or point SENTINELAI_FINDINGS at a findings file.")
        return
    theme.banner(data["notice"], "info")
    counts = data["by_category"]
    cols = st.columns(len(CATEGORY_LABELS))
    for col, (cat, (label, color)) in zip(cols, CATEGORY_LABELS.items()):
        with col:
            theme.metric(label, counts.get(cat, 0), color=color)

    view = st.radio("View", ["Individual findings", "Grouped by host and behaviour"], horizontal=True,
                    key="finding-view", label_visibility="collapsed")
    c1, c2, c3, c4 = st.columns([2, 2, 1.4, 1.2])
    with c1:
        category = st.selectbox("Category", [None, *CATEGORY_LABELS],
                                format_func=lambda c: "All" if c is None else CATEGORY_LABELS[c][0])
    with c2:
        host = st.text_input("Source host", "").strip() or None
    if view.startswith("Grouped"):
        _grouped(category, host)
        return
    with c3:
        sort = st.selectbox("Sort by", list(SORTS), format_func=SORTS.get)
    with c4:
        sustained = st.selectbox("Windows", [None, True, False],
                                 format_func=lambda v: "All" if v is None else "Sustained" if v else "Single")
    total = fetch("/api/findings", category=category, host=host, sustained=sustained, limit=1)["total"]
    pages = max(1, -(-total // PAGE))
    page_no = st.number_input(f"Page (of {pages})", min_value=1, max_value=pages, value=1, step=1) if pages > 1 else 1
    page = fetch("/api/findings", category=category, host=host, sustained=sustained, sort=sort,
                 limit=PAGE, offset=(page_no - 1) * PAGE)
    if not page["total"]:
        theme.empty("No finding matches these filters.")
        return
    st.caption(f"{page['total']:,} finding(s); showing {page['offset'] + 1}-{page['offset'] + len(page['findings'])}.")
    table = pd.DataFrame([{
        "finding": f["finding_id"], "host": f["source_host"], "start": f["time_window"]["start"],
        "windows": f["time_window"]["windows"], "flows": f["supporting_flows"],
        "alerted share": f["detection_overlap"]["share"], "peak score": f["anomaly_score"]["peak"],
        "incidents": ", ".join(f["incident_refs"]), "category": CATEGORY_LABELS[f["category"]][0],
        "confidence": f["confidence"]} for f in page["findings"]])
    st.dataframe(table, hide_index=True, use_container_width=True)
    ids = [f["finding_id"] for f in page["findings"]]
    chosen = st.selectbox("Open a finding", ids, key="finding-open")
    finding_card(next(f for f in page["findings"] if f["finding_id"] == chosen))


def _grouped(category, host) -> None:
    """Per-host roll-up: findings of the same host, category and primary deviation, each kept by ID."""
    data = fetch("/api/findings/rollup", category=category, host=host)
    if not data["groups_total"]:
        theme.empty("No finding matches these filters.")
        return
    st.caption(f"{data['findings_total']:,} finding(s) in {data['groups_total']:,} group(s). " + data["notice"])
    st.dataframe(pd.DataFrame([{
        "host": g["source_host"], "behaviour (primary deviation)": g["primary_deviation"],
        "category": CATEGORY_LABELS.get(g["category"], (g["category"],))[0], "occurrences": g["occurrences"],
        "sustained": g["sustained_occurrences"], "first seen": g["first_start"], "last seen": g["last_end"],
        "flows": g["supporting_flows"], "alerted flows": g["alerted_flows"],
        "services": ", ".join(f"{k} {v}" for k, v in list(g["services"].items())[:3]),
        "incidents": ", ".join(g["incident_refs"]) or "none"} for g in data["groups"]]),
        hide_index=True, use_container_width=True, height=min(420, 38 + 35 * len(data["groups"])))
    labels = {g["group_id"]: f"{g['source_host']} · {g['primary_deviation']} · {g['occurrences']} occurrence(s)"
              for g in data["groups"]}
    gid = st.selectbox("Expand a group", list(labels), format_func=labels.get, key="finding-group")
    group = next(g for g in data["groups"] if g["group_id"] == gid)
    occurrences = [fetch(f"/api/findings/{fid}", max_refs=50) for fid in group["finding_ids"][:100]]
    st.dataframe(pd.DataFrame([{
        "finding": f["finding_id"], "start": f["time_window"]["start"], "end": f["time_window"]["end"],
        "windows": f["time_window"]["windows"], "flows": f["supporting_flows"],
        "alerted share": f["detection_overlap"]["share"], "peak score": f["anomaly_score"]["peak"],
        "evidence refs": f["evidence_refs_total"]} for f in occurrences]), hide_index=True,
        use_container_width=True, height=min(320, 38 + 35 * len(occurrences)))
    if len(group["finding_ids"]) > 100:
        st.caption(f"First 100 of {len(group['finding_ids']):,} occurrences shown; filter by host to narrow.")
    chosen = st.selectbox("Open one occurrence", [f["finding_id"] for f in occurrences], key="finding-group-open")
    finding_card(next(f for f in occurrences if f["finding_id"] == chosen))
