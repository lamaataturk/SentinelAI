"""Page 1: overview of everything stored in shared memory."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.dashboard import charts, nav, theme
from sentinelai.dashboard.views.common import fetch, system


def _severity_chart(distribution: dict) -> alt.Chart:
    rows = [{"severity": s, "incidents": distribution.get(s, 0)} for s in theme.SEVERITY_ORDER]
    base = alt.Chart(pd.DataFrame(rows)).encode(
        x=alt.X("incidents:Q", axis=charts.value_axis("Incidents (latest version)"),
                scale=alt.Scale(nice=True, padding=12)),
        y=alt.Y("severity:N", sort=theme.SEVERITY_ORDER, title=None, axis=alt.Axis(labelFontSize=13,
                                                                                   labelColor=charts.INK)),
    )
    bars = base.mark_bar(size=charts.BAR_SIZE).encode(
        color=alt.Color("severity:N", legend=None,
                        scale=alt.Scale(domain=theme.SEVERITY_ORDER,
                                        range=[theme.SEVERITY_COLORS[s] for s in theme.SEVERITY_ORDER])),
        tooltip=[alt.Tooltip("severity:N", title="Severity"), alt.Tooltip("incidents:Q", title="Incidents")],
    )
    labels = base.mark_text(align="left", dx=6, fontWeight=600).encode(text="incidents:Q")
    return (bars + labels).properties(height=230, width="container")


def _activity_chart(activity: dict) -> alt.Chart:
    df = pd.DataFrame(activity["items"])
    minutes = activity["bucket_minutes"]
    fmt = "%H:%M" if minutes < 1440 else "%Y-%m-%d"
    df["label"] = pd.to_datetime(df["start"]).dt.strftime(fmt if len(df) < 2 or
                                                         df["start"].str[:10].nunique() == 1 else "%m-%d " + fmt)
    unit = f"{minutes} min" if minutes < 60 else (f"{minutes // 60} h" if minutes < 1440 else f"{minutes // 1440} day")
    return alt.Chart(df).mark_bar(color=charts.SERIES[0]).encode(
        x=alt.X("label:O", sort=list(df["label"]), scale=alt.Scale(paddingInner=0.3),
                axis=charts.time_axis(f"Time (UTC), {unit} buckets by alert first_seen", labelAngle=0,
                                      labelOverlap=True)),
        y=alt.Y("alerts:Q", axis=charts.value_axis("Alerts")),
        tooltip=[alt.Tooltip("start:N", title="Bucket start"), alt.Tooltip("alerts:Q", title="Alerts")],
    ).properties(height=230, width="container")


def _detector_chart(distribution: dict) -> alt.Chart:
    order = [d for d in charts.DETECTOR_ORDER if d in distribution] + \
            [d for d in distribution if d not in charts.DETECTOR_ORDER]
    total = sum(distribution.values())
    df = pd.DataFrame([{
        "detector": charts.DETECTOR_LABELS.get(d, d), "alerts": distribution[d],
        "legend": f"{charts.DETECTOR_LABELS.get(d, d)} · {distribution[d]}",
        "share": distribution[d] / total if total else 0, "rank": i,
    } for i, d in enumerate(order)])
    # colour follows the detector, not its position in this dataset
    colors = [charts.DETECTOR_COLORS.get(d, charts.SERIES[4 + i % 4]) for i, d in enumerate(order)]
    arc = alt.Chart(df).mark_arc(innerRadius=62, outerRadius=94, stroke=charts.SURFACE, strokeWidth=2).encode(
        theta=alt.Theta("alerts:Q", stack=True),
        order=alt.Order("rank:Q"),
        color=alt.Color("legend:N", sort=list(df["legend"]), scale=alt.Scale(domain=list(df["legend"]), range=colors),
                        legend=alt.Legend(title=None, orient="right", labelFontSize=13, labelColor=charts.INK)),
        tooltip=[alt.Tooltip("detector:N", title="Detection method"), alt.Tooltip("alerts:Q", title="Alerts"),
                 alt.Tooltip("share:Q", title="Share", format=".0%")],
    )
    center = pd.DataFrame([{"v": str(total), "t": "alerts"}])
    value = alt.Chart(center).mark_text(fontSize=28, fontWeight=700, color=charts.INK, dy=-6).encode(text="v:N")
    caption = alt.Chart(center).mark_text(fontSize=12, color=charts.INK_2, dy=16).encode(text="t:N")
    return (arc + value + caption).properties(height=292, width="container")


def _stage_chart(stage_support: dict) -> alt.Chart:
    rows = []
    levels = ("strong", "weak", "unmapped")
    for stage, counts in stage_support.items():
        for n, support in enumerate(levels):
            rows.append({"stage": stage.replace("_", " ").title(), "support": support,
                         "incidents": counts.get(support, 0), "level": n})
    order = [s.replace("_", " ").title() for s in stage_support]
    return alt.Chart(pd.DataFrame(rows)).mark_bar(size=charts.BAR_SIZE, cornerRadiusEnd=0, stroke=charts.SURFACE,
                                                  strokeWidth=2).encode(
        y=alt.Y("stage:N", sort=order, title=None, axis=alt.Axis(labelOverlap=False, labelLimit=220)),
        x=alt.X("incidents:Q", axis=charts.value_axis("Incidents with this stage hypothesis")),
        color=alt.Color("support:N", scale=alt.Scale(domain=list(levels),
                                                     range=[theme.SUPPORT_COLORS[k] for k in levels]),
                        legend=alt.Legend(title=None, orient="top", direction="horizontal", offset=12)),
        order=alt.Order("level:Q"),
        tooltip=[alt.Tooltip("stage:N", title="Stage"), alt.Tooltip("support:N", title="Support"),
                 alt.Tooltip("incidents:Q", title="Incidents")],
    ).properties(height=250, width="container")


def _incident_row(item: dict) -> None:
    review = item["review_summary"] or {}
    with theme.row(item["incident_id"], item["severity"]):
        c1, c2, c3 = st.columns([5, 3, 1.7], vertical_alignment="center")
        with c1:
            theme.html_block(
                f"<div class='sx-row-title'><span class='sx-row-id'>{theme.esc(item['incident_id'])}</span>"
                f"<span class='sx-row-ver'>v{item['version']}</span></div>"
                f"<div class='sx-row-time'>{theme.esc(theme.fmt_ts(item['start_time']))} → "
                f"{theme.esc(theme.fmt_ts(item['end_time']))}</div>"
                + theme.severity_badge(item["severity"])
                + theme.badge(f"Confidence: {item['confidence']}", theme.ACCENT["slate"])
                + theme.badge(f"{item['alert_count']} alert(s)", theme.ACCENT["violet"])
            )
        with c2:
            techniques = "".join(theme.chip(t) for t in item["technique_ids"]) or \
                "<span class='sx-muted'>no candidate technique</span>"
            status = str(review.get("status", "not assessed")).replace("_", " ")
            theme.html_block("<div class='sx-row-label'>Candidate techniques</div>" + techniques
                             + f"<div class='sx-muted' style='margin-top:.2rem'>Review: {theme.esc(status)}</div>")
        with c3:
            if st.button("Investigate", key=f"ov-inv-{item['incident_id']}", icon=":material/arrow_forward:",
                         width="stretch"):
                nav.go("incidents", incident_id=item["incident_id"])


def render() -> None:
    sys_info = system()
    theme.header("Security Operations Overview",
                 "Everything below is counted from the messages in shared memory at the time of loading.",
                 eyebrow="Command center")
    theme.demo_banner(sys_info)
    for warning in sys_info.get("warnings", []):
        theme.banner(warning, "info")

    stats = fetch("/api/stats")
    validation = fetch("/api/validation")

    cols = st.columns(5)
    with cols[0]:
        theme.metric("Alerts", stats["total_alerts"], "stored Alert messages", theme.ACCENT["blue"], "alert")
    with cols[1]:
        theme.metric("Incidents", stats["total_incidents"],
                     f"{stats['incident_versions']} versions in total", theme.ACCENT["violet"], "layers")
    with cols[2]:
        theme.metric("High / Critical", stats["high_or_critical_incidents"],
                     "current assessments", theme.CRITICAL, "shield")
    with cols[3]:
        theme.metric("Pending reviews", stats["recommendations_pending"],
                     f"{stats['recommendations_approved']} approved · {stats['recommendations_rejected']} rejected",
                     theme.ACCENT["amber"], "check")
    with cols[4]:
        theme.metric("Reports", stats["reports_generated"],
                     f"of {stats['report_requests']} report request(s)", theme.ACCENT["teal"], "file")

    if stats["total_alerts"] == 0 and stats["total_incidents"] == 0:
        st.write("")
        theme.empty("Shared memory is empty. For the demo run: python scripts/init_demo.py")
        return

    st.write("")
    left, right = st.columns([1, 1])
    with left, theme.card("severity"):
        theme.section("Severity distribution")
        charts.show(_severity_chart(stats["severity_distribution"]))
    with right, theme.card("activity"):
        theme.section("Alert activity over time")
        if stats["alert_activity"]["items"]:
            charts.show(_activity_chart(stats["alert_activity"]))
        else:
            theme.empty("No alerts stored.")

    left, right = st.columns([1, 1])
    with left, theme.card("detectors"):
        theme.section("Detection method")
        if stats["detector_distribution"]:
            charts.show(_detector_chart(stats["detector_distribution"]))
        else:
            theme.empty("No alerts stored.")
    with right, theme.card("stages"):
        theme.section("Kill Chain stage hypotheses (latest incident versions)")
        charts.show(_stage_chart(stats["stage_support"]))
        st.caption("Hypotheses from the Investigation Agent, not confirmed stages.")

    theme.section("Incidents")
    incidents = fetch("/api/incidents")["items"]
    if not incidents:
        theme.empty("No incidents stored yet.")
    for item in incidents:
        _incident_row(item)

    theme.section("System status")
    c1, c2 = st.columns(2)
    with c1, theme.card("system"):
        theme.kv([
            ("Mode", sys_info["mode"]),
            ("Data source", sys_info["data_source"]),
            ("Database", f"{sys_info['database']} ({sys_info['messages_stored']} messages)"),
            ("Initialised", theme.fmt_ts(sys_info.get("initialised_at")) or "-"),
            ("Authentication", sys_info["authentication"]),
        ])
    with c2, theme.card("validation"):
        theme.kv([
            ("Evidence validation", theme.badge("passed", theme.GOOD) if validation["valid"]
             else theme.badge(f"{len(validation['errors'])} problem(s)", theme.CRITICAL)),
            ("Messages checked", theme.esc(validation["messages_checked"])),
            ("Flow references", theme.esc("checked against " + str(validation["flow_ids_available"]) + " flow IDs"
                                          if validation["flow_references_checked"] else "not checked")),
            ("Rule definitions", "not independently verified"),
            ("Automatic actions", "none: recommendations are advice only"),
        ], raw=True)
