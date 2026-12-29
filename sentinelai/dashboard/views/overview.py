"""Page 1: what this run contains, how the agents processed it, and where to look first."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.views.common import fetch, system

METHODS = {"rf": "Random Forest", "rules": "rules", "hybrid": "both", "ids": "IDS", "context": "host context"}



def _file_name(path) -> str:
    """Only the file name: run summaries can hold absolute paths of the machine that made them."""
    if not path:
        return "Not available"
    return str(path).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]

def _severity_chart(distribution: dict) -> alt.Chart:
    rows = [{"severity": s, "incidents": distribution.get(s, 0)} for s in theme.SEVERITY_ORDER]
    return alt.Chart(pd.DataFrame(rows)).mark_bar(cornerRadiusEnd=2, height=16).encode(
        x=alt.X("incidents:Q", title="Incidents (latest version)", axis=alt.Axis(tickMinStep=1, grid=False)),
        y=alt.Y("severity:N", sort=theme.SEVERITY_ORDER, title=None, axis=alt.Axis(labelOverlap=False)),
        color=alt.Color("severity:N", legend=None,
                        scale=alt.Scale(domain=theme.SEVERITY_ORDER,
                                        range=[theme.SEVERITY_COLORS[s] for s in theme.SEVERITY_ORDER])),
        tooltip=["severity", "incidents"],
    ).properties(height=190, width="container")


def _activity_chart(activity: dict) -> alt.Chart:
    df = pd.DataFrame(activity["items"])
    df["start"] = pd.to_datetime(df["start"], format="ISO8601")
    minutes = activity["bucket_minutes"]
    unit = f"{minutes} min" if minutes < 60 else (f"{minutes // 60} h" if minutes < 1440 else f"{minutes // 1440} day")
    return alt.Chart(df).mark_bar(color=theme.CHART_COLORS[1]).encode(
        x=theme.utc_axis("start:T", f"Time (UTC), {unit} periods"),
        y=alt.Y("alerts:Q", title="Alerts", axis=alt.Axis(tickMinStep=1)),
        tooltip=[alt.Tooltip("utcyearmonthdatehoursminutes(start):T", title="period start (UTC)",
                             format="%Y-%m-%d %H:%M"), "alerts"],
    ).properties(height=170, width="container")


def validation_note(validation: dict) -> str:
    return "evidence check passed" if validation["valid"] else f"{len(validation['errors'])} evidence problem(s)"


AGENT_MESSAGES = [("Detection Agent", ("Alert",)), ("Investigation Agent", ("IncidentUpdate",)),
                  ("Response Agent", ("Assessment", "ContainmentAction")), ("Reporting Agent", ("ReportRequest",))]


def _decisions_and_agents(run: dict) -> None:
    """Pending analyst decisions and what each agent has written (stored message counts only)."""
    left, right = st.columns([3, 2])
    with left:
        theme.section("Pending decisions")
        pending = fetch("/api/reviews/pending")
        containment = fetch("/api/containment")["items"]
        waiting = [i for i in containment if i["status"] == "waiting for confirmation"]
        theme.html_block(theme.badge(f"{pending['total']} recommendation(s) to review", "#EAB308")
                         + theme.badge(f"{len(waiting)} simulated action(s) to confirm", "#FBBF24")
                         + theme.badge(f"{sum(i['status'] == 'active' for i in containment)} active simulated action(s)",
                                       "#F87171"))
        for rec in pending["items"][:4]:
            theme.html_block(f"<div class='sx-tl-text'>• <b>{theme.esc(rec['action'])}</b> "
                             f"<span class='sx-muted'>{theme.esc(rec['incident_id'])} · {theme.esc(rec['severity'])}"
                             f"</span></div>")
        for item in waiting[:3]:
            theme.html_block(f"<div class='sx-tl-text'>• confirm <b>{theme.esc(item['action'])}</b> on "
                             f"{theme.esc(item['target']['value'])} <span class='sx-muted'>{theme.esc(item['incident_id'])}"
                             f"</span></div>")
        if pending["total"] or waiting:
            st.button("Open approvals", key="ov-approvals", on_click=nav.go, args=("approvals",))
    with right:
        theme.section("Agent status")
        live = fetch("/api/live", limit=1)
        counts = live.get("counts") or {}
        status = live.get("status") or {}
        rows = [(name, ", ".join(f"{counts.get(t, 0):,} {t}" for t in types)) for name, types in AGENT_MESSAGES]
        rows.append(("Live replay", f"{status['state']} · {status.get('flows_processed', 0):,} of "
                     f"{status.get('flows_total', 0):,} flows · network {status.get('network')}"
                     if status else "no live replay recorded in this database"))
        rows.append(("Last agent message", theme.fmt_ts(run.get("last_message_at")) or "Not available"))
        theme.kv(rows)


def render() -> None:
    sys_info = system()
    theme.header("Security Operations Overview",
                 "What this run contains, how each agent processed it, and which incidents to open first.")
    theme.demo_banner(sys_info)
    for warning in sys_info.get("warnings", []):
        theme.banner(warning, "info")
    run = fetch("/api/run")

    stats = fetch("/api/stats")
    validation = fetch("/api/validation")
    if stats["total_alerts"] == 0 and stats["total_incidents"] == 0:
        theme.empty("Shared memory is empty.")
        return

    theme.section("How SentinelAI processed this data")
    detectors = stats["detector_distribution"]
    severity = stats["severity_distribution"]
    orchestrator = run.get("orchestrator") or {}
    theme.flow([
        ("1 · Flows", "Feature pipeline", f"{run['flows_processed']:,}" if run.get("flows_processed") else "Not available",
         "network flows scored" if run.get("flows_processed") else "no run summary for this database", "#94A3B8"),
        ("2 · Detection Agent", "Alerts", f"{stats['total_alerts']:,}", " · ".join(
            f"{METHODS.get(k, k)} {v:,}" for k, v in sorted(detectors.items(), key=lambda kv: -kv[1])), "#22D3EE"),
        ("3 · Investigation Agent", "Incidents", f"{stats['total_incidents']:,}",
         f"{stats['alerts_in_incidents']:,} alerts grouped · {stats['alerts_not_in_incidents']:,} routine background",
         "#3B82F6"),
        ("4 · Response Agent", "Assessments", f"{stats['total_assessments']:,}", " · ".join(
            f"{s} {severity.get(s, 0)}" for s in ("Critical", "High", "Medium", "Low") if severity.get(s)),
         theme.SEVERITY_COLORS["High"] if stats["high_or_critical_incidents"] else "#94A3B8"),
        ("5 · Reporting Agent", "Reports", f"{stats['reports_generated']:,}", validation_note(validation),
         "#22C55E" if validation["valid"] else "#EF4444"),
        ("6 · Analyst", "Pending decisions", f"{stats['recommendations_pending']:,}",
         f"{stats['recommendations_approved']} approved · {stats['recommendations_rejected']} rejected", "#EAB308"),
    ])
    if orchestrator and "alerts_processed" not in orchestrator:      # live streaming run: dispatcher counts
        st.caption("Live dispatcher: " + ", ".join(f"{v:,} {k}" for k, v in orchestrator.items() if isinstance(v, int))
                   + f" · {run.get('orchestrator_errors') or 0} errors · agents exchange messages only through "
                     "shared memory.")
    elif orchestrator:
        st.caption(f"Orchestrator: {orchestrator.get('alerts_processed', 0):,} alerts, "
                   f"{orchestrator.get('incidents_processed', 0):,} incident updates and "
                   f"{orchestrator.get('assessments_processed', 0):,} assessments dispatched · "
                   f"{run.get('orchestrator_errors', 0)} errors · agents exchange messages only through shared memory.")

    _decisions_and_agents(run)

    left, right = st.columns([3, 2])
    with left:
        theme.section("Incidents to open first")
        incidents = fetch("/api/incidents")["items"]
        order = {s: i for i, s in enumerate(theme.SEVERITY_ORDER)}
        ranked = sorted(incidents, key=lambda i: (order.get(i["severity"] or "Unassessed", 9),
                                                  -len(i["technique_ids"]), -i["alert_count"]))
        for item in ranked[:8]:
            c1, c2 = st.columns([5, 1.6])
            with c1:
                techniques = "".join(theme.chip(t) for t in item["technique_ids"]) or \
                    "<span class='sx-muted'>no technique mapped</span>"
                stages = f"{len(item['stages'])} stage(s)" if item["stages"] else "no stage hypothesis"
                theme.html_block(
                    f"<b>{theme.esc(item['incident_id'])}</b> "
                    f"<span class='sx-muted'>v{item['version']} · {theme.esc(theme.fmt_ts(item['start_time']))} → "
                    f"{theme.esc(theme.fmt_ts(item['end_time'])[11:])}</span><br>"
                    + theme.severity_badge(item["severity"])
                    + theme.badge(f"{item['alert_count']:,} alerts", "#3B82F6")
                    + theme.badge(stages, "#94A3B8") + techniques)
            with c2:
                if st.button("Investigate", key=f"ov-inv-{item['incident_id']}"):
                    nav.go("incidents", incident_id=item["incident_id"])
        if len(ranked) > 8:
            st.caption(f"{len(ranked) - 8} more incident(s) on the Incident Investigation page.")
        if not ranked:
            theme.empty("No incidents stored yet.")
    with right:
        theme.section("Severity")
        st.altair_chart(_severity_chart(severity))
        if not any(severity.get(s) for s in ("Medium", "High", "Critical")):
            st.caption("All incidents are Low: detector evidence alone is weak under the severity policy. "
                       "Medium or higher needs evidence an analyst has reviewed.")
        theme.section("Alert activity")
        if stats["alert_activity"]["items"]:
            st.altair_chart(_activity_chart(stats["alert_activity"]))
        else:
            theme.empty("No alerts stored.")

    theme.section("Most recent alerts")
    recent = fetch("/api/alerts", sort="recent", limit=5)["items"]
    for a in recent:
        theme.html_block(
            f"<div class='sx-tl-text'><span class='sx-tl-time'>{theme.esc(theme.fmt_ts(a['first_seen']))}</span> "
            f"&nbsp;<b>{theme.esc(a['kind'])}</b> <span class='sx-muted'>{theme.esc(a['src_ip'] or a['host_ip'] or '')} → "
            f"{theme.esc(a['dst_ip'] or '')} · RF {theme.esc(theme.fmt_score(a['rf_score']))} · "
            f"{theme.esc(', '.join(a['incident_ids']) or 'not in an incident')}</span></div>")

    theme.section("Platform status")
    c1, c2 = st.columns(2)
    with c1:
        timing = run.get("pipeline_timing_seconds") or {}
        theme.kv([
            ("Mode", sys_info["mode"]),
            ("Database", f"{sys_info['database']} ({sys_info['messages_stored']:,} messages)"),
            ("Pipeline time", " · ".join(f"{k.replace('_s', '').replace('_', ' ')} {v} s"
                                         for k, v in timing.items()) or "Not available"),
            ("Authentication", sys_info["authentication"]),
        ])
    with c2:
        theme.kv([
            ("Evidence validation", theme.badge("passed", "#22C55E") if validation["valid"]
             else theme.badge(f"{len(validation['errors'])} problem(s)", "#EF4444")),
            ("Messages checked", theme.esc(f"{validation['messages_checked']:,}")),
            ("Flow references", theme.esc("checked against " + f"{validation['flow_ids_available']:,}" + " flow IDs"
                                          if validation["flow_references_checked"] else "not checked")),
            ("Rule definitions", "not independently verified"),
            ("Automatic actions", theme.esc(fetch("/api/containment")["note"]
                                            + " Undo or approve each action on the Response & Control page.")),
        ], raw=True)
