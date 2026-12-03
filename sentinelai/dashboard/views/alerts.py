"""Page 2: searchable alert table and alert details."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.views.common import fetch, system

DETECTORS = ["All", "hybrid", "rf", "rules", "ids"]
METHOD_NAMES = {"hybrid": "Random Forest + rule", "rf": "Random Forest", "rules": "Rule", "ids": "IDS"}
SEVERITIES = ["All", "Critical", "High", "Medium", "Low", "Not in an incident"]
PAGE_SIZE = 100


def _table(items: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([{
        "Alert": a["message_id"],
        "First seen (UTC)": theme.fmt_ts(a["first_seen"]),
        "Alert type": a["kind"],
        "RF score": a["rf_score"],
        "Detected by": METHOD_NAMES.get(a["detector"], a["detector"]),
        "Source": theme.fmt_ip(a["src_ip"] or a["host_ip"]),
        "Destination": theme.fmt_ip(a["dst_ip"]) + ("" if a["dst_port"] is None else f" : {a['dst_port']}"),
        "Incident": ", ".join(a["incident_ids"]) or "not in an incident",
        "Incident severity": a["incident_severity"] or "-",
    } for a in items])


def render() -> None:
    sys_info = system()
    theme.header("Alerts", "Alert messages written by the Detection Agent (or the AIT IDS loader).")
    theme.demo_banner(sys_info)

    with st.container(border=True):
        c1, c2, c3, c4 = st.columns([2, 2, 1.3, 1.3])
        q = c1.text_input("Search", placeholder="alert ID, summary, signature, host…", key="al-q")
        kind_slot = c2.empty()
        detector = c3.selectbox("Detection method", DETECTORS, key="al-det",
                                format_func=lambda d: METHOD_NAMES.get(d, d))
        severity = c4.selectbox("Incident severity", SEVERITIES, key="al-sev")
        c5, c6, c7 = st.columns([2, 2, 2.6])
        ip = c5.text_input("IP address", placeholder="source, destination or host IP", key="al-ip")
        sort = c6.selectbox("Order", ["Highest RF score first", "Oldest first"], key="al-sort")
        min_score = c7.slider("Minimum RF score", 0.0, 1.0, 0.0, 0.05, key="al-min")

    kind = st.session_state.get("al-kind", "All")
    page = st.session_state.get("al-page", 1)
    data = fetch("/api/alerts", q=q.strip() or None, detector=None if detector == "All" else detector,
                 ip=ip.strip() or None, min_score=min_score or None,
                 kind=None if kind == "All" else kind,
                 severity={"All": None, "Not in an incident": "none"}.get(severity, severity),
                 sort="score" if sort.startswith("Highest") else "time",
                 limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE)
    kinds = ["All"] + list(data["kind_counts"])
    if kind not in kinds:
        kinds.append(kind)
    with kind_slot:
        st.selectbox("Alert type", kinds, key="al-kind",
                     format_func=lambda k: k if k == "All" else f"{k} ({data['kind_counts'].get(k, 0):,})")

    items = data["items"]
    total = data["total"]
    if not items and total and page > 1:     # a filter shrank the results: back to page 1
        st.session_state["al-page"] = 1
        st.rerun()
    st.caption(f"{total} alert(s) match. RF score = Random Forest output between 0 and 1. "
               "It is not a calibrated probability or an accuracy figure. An empty score means the "
               "detector produced no score; it is not a score of zero.")
    if not items:
        theme.empty("No alerts match these filters.")
        return
    pages = max(1, -(-total // PAGE_SIZE))
    if pages > 1:
        st.session_state["al-page"] = min(page, pages)
        p1, p2 = st.columns([1, 5])
        p1.number_input("Page", 1, pages, key="al-page")
        p2.caption(f"Showing {(page - 1) * PAGE_SIZE + 1:,}–{min(page * PAGE_SIZE, total):,} of {total:,}")
    st.dataframe(_table(items), hide_index=True, height=min(460, 38 + 35 * len(items)),
                 column_config={"RF score": st.column_config.ProgressColumn(
                     "RF score", min_value=0.0, max_value=1.0, format="%.2f")})

    theme.section("Alert details")
    ids = [a["message_id"] for a in items]
    if st.session_state.get("alert_id") not in ids:
        st.session_state["alert_id"] = ids[0]
    alert_id = st.selectbox("Alert", ids, key="alert_id")
    alert = fetch(f"/api/alerts/{alert_id}")

    c1, c2 = st.columns([3, 2])
    with c1:
        with st.container(border=True):
            theme.html_block(f"<b>{theme.esc(alert['kind'])}</b><br>"
                             + theme.badge(f"Detected by: {METHOD_NAMES.get(alert['detector'], alert['detector'])}",
                                           "#38BDF8")
                             + theme.badge(f"RF score: {theme.fmt_score(alert['rf_score'])}", "#818CF8"))
            theme.kv([
                ("Summary", alert["summary"]),
                ("First / last seen", f"{theme.fmt_ts(alert['first_seen'])} → {theme.fmt_ts(alert['last_seen'])}"),
                ("Source", f"{theme.fmt_ip(alert['src_ip'])} : {alert['src_port'] if alert['src_port'] is not None else '-'}"),
                ("Destination", f"{theme.fmt_ip(alert['dst_ip'])} : {alert['dst_port'] if alert['dst_port'] is not None else '-'}"),
                ("Host IP", theme.fmt_ip(alert["host_ip"])),
                ("Protocol", "not recorded" if alert["protocol"] is None else str(alert["protocol"])),
                ("Hostname / user", f"{alert['hostname'] or '-'} / {alert['user'] or '-'}"),
                ("IDS source / signature", f"{alert['ids_source'] or '-'} / {alert['signature'] or '-'}"),
                ("Network", alert["network"]),
                ("Producer", alert["producer"]),
            ])
    with c2:
        with st.container(border=True):
            st.markdown("**Rule hits**")
            theme.html_block("".join(theme.chip(r) for r in alert["rule_hits"])
                             or "<span class='sx-muted'>none recorded</span>")
            st.markdown("**Evidence references**")
            theme.html_block("".join(theme.ref_chip(e) for e in alert["evidence"]))
            st.markdown("**Part of incident(s)**")
            if alert["incident_ids"]:
                for inc in alert["incident_ids"]:
                    if st.button(f"Open {inc}", key=f"al-open-{inc}"):
                        nav.go("incidents", incident_id=inc)
            else:
                st.caption("Not linked to any incident (latest versions).")
