"""Page 3: incident investigation (timeline, alerts, assessment, evidence, uncertainty)."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.views.alerts import METHOD_NAMES
from sentinelai.dashboard.views.common import fetch, incident_picker, system

MAX_EVENTS = 300      # above this many alerts the timeline is grouped by alert type
PAGE_SIZE = 100


def _timeline_chart(events: list[dict]) -> alt.Chart:
    df = pd.DataFrame([{
        "time": e["time"], "end": e["last_seen"], "alert": e["alert_id"], "type": e["kind"],
        "summary": e["summary"], "rf_score": theme.fmt_score(e["rf_score"]),
    } for e in events])
    df["time"] = pd.to_datetime(df["time"])
    df["end"] = pd.to_datetime(df["end"])
    return alt.Chart(df).mark_circle(size=150, opacity=1).encode(
        x=alt.X("time:T", title="Time (UTC), alert first seen"),
        y=alt.Y("alert:N", sort=list(df["alert"]), title=None, axis=alt.Axis(labelOverlap=False)),
        color=alt.Color("type:N", scale=alt.Scale(range=theme.CHART_COLORS),
                        legend=alt.Legend(title="Alert type", orient="bottom")),
        tooltip=[alt.Tooltip("alert:N"), alt.Tooltip("time:T", format="%H:%M:%S", title="first seen"),
                 alt.Tooltip("end:T", format="%H:%M:%S", title="last seen"), "type", "rf_score", "summary"],
    ).properties(height=34 * len(df) + 110, width="container")  # includes axis + legend


def _timeline_list(events: list[dict]) -> str:
    items = []
    for e in events:
        links = "".join(
            theme.badge(f"linked to {l['linked_to']} via {l['shared_entity']} · {l['gap_seconds']}s · {l['strength']}",
                        "#38BDF8" if l["strength"] == "strong" else "#FBBF24")
            for l in e["links"]
        )
        where = " → ".join(theme.esc(theme.fmt_ip(v)) for v in (e["src_ip"], e["dst_ip"]) if v) or \
            f"host {theme.esc(theme.fmt_ip(e['host_ip']))}"
        items.append(
            f'<div class="sx-tl-item"><div class="sx-tl-dot"></div>'
            f'<div class="sx-tl-time">{theme.esc(theme.fmt_ts(e["time"]))} · {theme.esc(e["alert_id"])} · '
            f'{theme.esc(e["kind"])} · RF {theme.esc(theme.fmt_score(e["rf_score"]))}</div>'
            f'<div class="sx-tl-text">{theme.esc(e["summary"])} <span class="sx-muted">({where})</span></div>'
            f"<div>{links}</div></div>"
        )
    return f'<div class="sx-tl">{"".join(items)}</div>'


def _activity_by_type(timeline: dict) -> alt.Chart:
    df = pd.DataFrame(timeline["buckets"])
    df["start"] = pd.to_datetime(df["start"])
    minutes = timeline["bucket_minutes"]
    unit = f"{minutes} min" if minutes < 60 else (f"{minutes // 60} h" if minutes < 1440 else f"{minutes // 1440} day")
    return alt.Chart(df).mark_bar().encode(
        x=alt.X("start:T", title=f"Time (UTC), {unit} periods"),
        y=alt.Y("alerts:Q", title="Alerts", stack=True),
        color=alt.Color("kind:N", scale=alt.Scale(range=theme.CHART_COLORS),
                        legend=alt.Legend(title="Alert type", orient="bottom", columns=3, labelLimit=260)),
        tooltip=[alt.Tooltip("start:T", format="%Y-%m-%d %H:%M", title="period start"),
                 alt.Tooltip("kind:N", title="alert type"), "alerts"],
    ).properties(height=300, width="container")


def _story(steps: list[dict]) -> str:
    items = []
    for s in steps:
        span = theme.fmt_ts(s["first_seen"])[11:16] + " → " + theme.fmt_ts(s["last_seen"])[11:16]
        day = theme.fmt_ts(s["first_seen"])[:10]
        score = "" if s["max_rf_score"] is None else f" · highest RF score {s['max_rf_score']:.2f}"
        items.append(
            f'<div class="sx-tl-item"><div class="sx-tl-dot"></div>'
            f'<div class="sx-tl-time">{theme.esc(day)} {theme.esc(span)} UTC · first alert '
            f'{theme.esc(s["first_alert"])}</div>'
            f'<div class="sx-tl-text"><b>{theme.esc(s["kind"])}</b> · {s["alerts"]:,} alert(s){theme.esc(score)}'
            f' <span class="sx-muted">(mostly to {theme.esc(", ".join(s["top_targets"]))})</span></div></div>'
        )
    return f'<div class="sx-tl">{"".join(items)}</div>'


def _refs(refs: list[str], total: int | None) -> str:
    more = (total or len(refs)) - len(refs)
    return "".join(theme.chip(r) for r in refs) + (
        f" <span class='sx-muted'>… and {more:,} more</span>" if more > 0 else "")


def render() -> None:
    sys_info = system()
    theme.header("Incident Investigation",
                 "Incidents built by the Investigation Agent and judged by the Response Agent.")
    theme.demo_banner(sys_info)

    incidents = fetch("/api/incidents")["items"]
    if not incidents:
        theme.empty("No incidents stored yet.")
        return
    c1, c2 = st.columns([3, 1])
    with c1:
        incident_id = incident_picker(incidents)
    summary = next(i for i in incidents if i["incident_id"] == incident_id)
    versions = summary["versions_available"]
    with c2:
        version = st.selectbox("Version", list(reversed(versions)), key=f"ver-{incident_id}",
                               format_func=lambda v: f"v{v} (latest)" if v == versions[-1] else f"v{v}")
    inc = fetch(f"/api/incidents/{incident_id}", version=version, compact="true")
    current = inc["current_assessment"]
    links = inc["link_summary"]

    if not inc["is_latest_version"]:
        theme.banner(f"You are viewing version {version}. The latest version is {inc['latest_version']}; "
                     "severity and recommendations below belong to the latest version.", "info")

    with st.container(border=True):
        theme.html_block(
            f"<span style='font-size:1.3rem;font-weight:700'>{theme.esc(inc['incident_id'])}</span> "
            f"<span class='sx-muted'>version {inc['version']} · {theme.esc(inc['status'])} · "
            f"network {theme.esc(inc['network'])}</span><br>"
            + theme.severity_badge(current["severity"] if current else None)
            + theme.badge(f"Confidence: {inc['confidence']}", "#94A3B8")
            + theme.badge("Possible incident, not confirmed", "#FBBF24")
        )
        st.write("")
        cols = st.columns(4)
        with cols[0]:
            theme.metric("Alerts", f"{inc['alert_count']:,}", f"{inc['missing_alerts_total']} missing", "#818CF8")
        with cols[1]:
            theme.metric("Start (UTC)", theme.fmt_ts(inc["start_time"])[11:19] or "-",
                         theme.fmt_ts(inc["start_time"])[:10], "#38BDF8")
        with cols[2]:
            theme.metric("End (UTC)", theme.fmt_ts(inc["end_time"])[11:19] or "-",
                         theme.fmt_ts(inc["end_time"])[:10], "#38BDF8")
        with cols[3]:
            theme.metric("Alert links", links["total"], f"{links['weak']} weak", "#FBBF24")
        st.write("")
        ents = inc["entities"]
        theme.html_block("<span class='sx-muted'>IPs </span>" + "".join(theme.chip(i) for i in ents.get("ips", []))
                         + "<span class='sx-muted'> Hosts </span>" + "".join(theme.chip(h) for h in ents.get("hosts", []))
                         + ("<span class='sx-muted'> Users </span>" + "".join(theme.chip(u) for u in ents["users"])
                            if ents.get("users") else ""))

    st.write("")
    step = st.radio("Investigation step", ["1 · Timeline", "2 · Related alerts", "3 · Assessment",
                                           "4 · Evidence & uncertainty"], horizontal=True, key="inc-step",
                    label_visibility="collapsed")

    if step.startswith("1"):
        timeline = fetch(f"/api/incidents/{incident_id}/timeline", version=version, max_events=MAX_EVENTS)
        if timeline["grouped"]:
            theme.section(f"Alerts over time ({timeline['events_total']:,} alerts)")
            st.altair_chart(_activity_by_type(timeline))
            theme.section("What happened, in order")
            theme.html_block(_story(timeline["story"]))
        elif timeline["events"]:
            theme.section("Chronological timeline")
            st.altair_chart(_timeline_chart(timeline["events"]))
            theme.html_block(_timeline_list(timeline["events"]))
        else:
            theme.empty("None of this incident's alerts are stored.")

    elif step.startswith("2"):
        theme.section("Related alerts")
        f1, f2, f3 = st.columns([2.4, 1.6, 1])
        kind_slot = f1.empty()
        order = f2.selectbox("Order", ["Highest RF score first", "Oldest first"], key="inc-al-sort")
        kind = st.session_state.get(f"inc-al-kind-{incident_id}", "All")
        page = st.session_state.get(f"inc-al-page-{incident_id}", 1)
        data = fetch(f"/api/incidents/{incident_id}/alerts", version=version, limit=PAGE_SIZE,
                     offset=(page - 1) * PAGE_SIZE, sort="score" if order.startswith("Highest") else "time",
                     kind=None if kind == "All" else kind)
        kinds = ["All"] + list(data["kind_counts"])
        with kind_slot:
            st.selectbox("Alert type", kinds, key=f"inc-al-kind-{incident_id}",
                         format_func=lambda k: k if k == "All" else f"{k} ({data['kind_counts'].get(k, 0):,})")
        total = data["total"]
        pages = max(1, -(-total // PAGE_SIZE))
        if pages > 1:
            st.session_state[f"inc-al-page-{incident_id}"] = min(page, pages)
            f3.number_input("Page", 1, pages, key=f"inc-al-page-{incident_id}")
        alerts = data["items"]
        if alerts:
            st.caption(f"Showing {(page - 1) * PAGE_SIZE + 1:,}–{min(page * PAGE_SIZE, total):,} of {total:,} alert(s). "
                       + " · ".join(f"{METHOD_NAMES.get(d, d)}: {n:,}" for d, n in data["detector_counts"].items()))
            st.dataframe(pd.DataFrame([{
                "Alert": a["message_id"], "First seen (UTC)": theme.fmt_ts(a["first_seen"]),
                "Alert type": a["kind"], "RF score": a["rf_score"],
                "Detected by": METHOD_NAMES.get(a["detector"], a["detector"]),
                "Source": theme.fmt_ip(a["src_ip"] or a["host_ip"]),
                "Destination": theme.fmt_ip(a["dst_ip"]) + ("" if a["dst_port"] is None else f" : {a['dst_port']}"),
                "Rules": ", ".join(a["rule_hits"]) or "none",
            } for a in alerts]), hide_index=True, height=min(460, 38 + 35 * len(alerts)),
                column_config={"RF score": st.column_config.ProgressColumn(
                    "RF score", min_value=0.0, max_value=1.0, format="%.2f")})
            pick = st.selectbox("Open alert details", [a["message_id"] for a in alerts], key="inc-alert-pick")
            if st.button("Open in Alerts page"):
                nav.go("alerts", alert_id=pick, **{"al-q": pick, "al-det": "All", "al-ip": "", "al-kind": "All",
                                                   "al-sev": "All", "al-min": 0.0, "al-page": 1})
        else:
            theme.empty("No stored alerts match.")
        if inc["missing_alerts"]:
            theme.banner(f"{inc['missing_alerts_total']} referenced alert(s) not found in shared memory: "
                         + ", ".join(inc["missing_alerts"]), "error")

    elif step.startswith("3"):
        theme.section("Severity assessment (Response Agent)")
        if current is None:
            theme.empty("No assessment exists for the latest version of this incident.")
        else:
            c1, c2 = st.columns([3, 2])
            with c1:
                with st.container(border=True):
                    theme.html_block(theme.severity_badge(current["severity"])
                                     + theme.badge(f"Policy rule: {current['policy_rule_id']}", "#38BDF8")
                                     + theme.badge(f"Judged version: v{current['incident_version']}", "#94A3B8"))
                    st.markdown("**Why this severity**")
                    for reason in current["severity_reasons"]:
                        theme.html_block(f"<div class='sx-tl-text'>• {theme.esc(reason)}</div>")
                    st.markdown("**Assessment evidence**")
                    theme.html_block(_refs(current["evidence_refs"], current.get("evidence_refs_total")))
            with c2:
                with st.container(border=True):
                    rs = current["review_summary"]
                    st.markdown("**Defensive recommendations (advice only)**")
                    theme.html_block(theme.badge(f"{rs['pending']} pending", "#FBBF24")
                                     + theme.badge(f"{rs['approved']} approved", "#22C55E")
                                     + theme.badge(f"{rs['rejected']} rejected", "#EF4444"))
                    for rec in current["recommendations"]:
                        theme.html_block(f"<div class='sx-rec'><div class='sx-rec-action'>{theme.esc(rec['action'])}"
                                         f"</div><div>{theme.decision_badge(rec['review_decision'])}</div></div>")
                    if current["recommendations"] and st.button("Review these recommendations"):
                        nav.go("reviews", review_assessment=current["message_id"])
        outdated = [a for a in inc["assessments"] if not a["is_current"]]
        if outdated:
            st.caption("Older assessments (for earlier incident versions): "
                       + ", ".join(f"{a['message_id']} (v{a['incident_version']}, {a['severity']})" for a in outdated))

    else:
        c1, c2 = st.columns(2)
        with c1:
            theme.section("Uncertainty and missing information")
            for note in inc["uncertainty"] or ["No uncertainty notes recorded by the Investigation Agent."]:
                theme.html_block(f"<div class='sx-rec'>{theme.esc(note)}</div>")
            for l in inc["weak_links"]:
                theme.html_block(f"<div class='sx-rec'>Weak link: {theme.esc(l['alert_id'])} → "
                                 f"{theme.esc(l['linked_to'])} ({theme.esc(l['shared_entity'])}, "
                                 f"{l['gap_seconds']} s gap)</div>")
            if links["weak"] > len(inc["weak_links"]):
                st.caption(f"… and {links['weak'] - len(inc['weak_links']):,} more weak links.")
            for a in inc["missing_alerts"]:
                theme.html_block(f"<div class='sx-rec'>Missing referenced alert: {theme.esc(a)}</div>")
            unmapped = [t["technique_id"] for t in inc["candidate_techniques"] if t["support"] == "unmapped"]
            if unmapped:
                theme.html_block(f"<div class='sx-rec'>Unmapped techniques: {theme.esc(', '.join(unmapped))}</div>")
        with c2:
            theme.section("Possible benign explanations")
            if inc["benign_explanations"]:
                for b in inc["benign_explanations"]:
                    theme.html_block(f"<div class='sx-rec'><div class='sx-rec-action'>{theme.esc(b['technique_id'])}"
                                     f"</div><div class='sx-rec-reason'>{theme.esc(b['text'])}</div>"
                                     f"<div class='sx-muted'>Source: {theme.esc(b['source'])}</div></div>")
            else:
                theme.empty("The knowledge base lists no benign explanation for this incident's techniques.")
            st.caption("These are documented alternative explanations from the O-1 knowledge base, not observed findings.")
        theme.section("Incident evidence references")
        theme.html_block(_refs(inc["evidence_refs"], inc.get("evidence_refs_total")))
