"""Page 1: what this run contains, how the agents processed it, and where to look first."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.views.common import fetch, system

METHODS = {"rf": "Random Forest", "rules": "rules", "hybrid": "both", "ids": "IDS", "context": "host context"}



def _severity_chart(distribution: dict) -> alt.Chart:
    rows = [{"severity": s, "incidents": distribution.get(s, 0)} for s in theme.SEVERITY_ORDER]
    return alt.Chart(pd.DataFrame(rows)).mark_bar(cornerRadiusEnd=2, height=16).encode(
        x=alt.X("incidents:Q", title="Incidents (latest version)", axis=alt.Axis(tickMinStep=1, grid=False)),
        y=alt.Y("severity:N", sort=theme.SEVERITY_ORDER, title=None, axis=alt.Axis(labelOverlap=False)),
        color=alt.Color("severity:N", legend=None,
                        scale=alt.Scale(domain=theme.SEVERITY_ORDER,
                                        range=[theme.SEVERITY_COLORS[s] for s in theme.SEVERITY_ORDER])),
        tooltip=["severity:N", "incidents:Q"],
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
                             format="%Y-%m-%d %H:%M"), "alerts:Q"],
    ).properties(height=170, width="container")


def validation_note(validation: dict) -> str:
    return "evidence check passed" if validation["valid"] else f"{len(validation['errors'])} evidence problem(s)"


AGENT_MESSAGES = [("Detection Agent", ("Alert",)), ("Investigation Agent", ("IncidentUpdate",)),
                  ("Response Agent", ("Assessment", "ContainmentAction")), ("Reporting Agent", ("ReportRequest",))]


def _agents(stats: dict, run: dict, validation: dict) -> None:
    """The four agents and what each one has produced, from stored messages only."""
    severity = stats["severity_distribution"]
    theme.flow([
        ("Capture", "Flows", f"{run['flows_processed']:,}" if run.get("flows_processed") is not None else "Not recorded",
         run["source"]["label"], "#94A3B8"),
        ("Detection Agent", "Alerts", f"{stats['total_alerts']:,}", " · ".join(
            f"{METHODS.get(k, k)} {v:,}" for k, v in sorted(stats["detector_distribution"].items(), key=lambda kv: -kv[1])),
         "#22D3EE"),
        ("Investigation Agent", "Incidents", f"{stats['total_incidents']:,}",
         f"{stats['alerts_in_incidents']:,} alerts grouped, {stats['incident_versions']:,} versions", "#3B82F6"),
        ("Response Agent", "Assessments", f"{stats['total_assessments']:,}", " · ".join(
            f"{s} {severity.get(s, 0)}" for s in ("Critical", "High", "Medium", "Low") if severity.get(s)),
         theme.SEVERITY_COLORS["High"] if stats["high_or_critical_incidents"] else "#94A3B8"),
        ("Reporting Agent", "Reports", f"{stats['reports_generated']:,}", validation_note(validation),
         "#22C55E" if validation["valid"] else "#EF4444"),
    ])


def _incidents() -> None:
    theme.section("Incidents to open first")
    order = {s: i for i, s in enumerate(theme.SEVERITY_ORDER)}
    ranked = sorted(fetch("/api/incidents")["items"], key=lambda i: (order.get(i["severity"] or "Unassessed", 9),
                                                                     -len(i["technique_ids"]), -i["alert_count"]))
    if not ranked:
        theme.empty("No incidents. Related alerts will be grouped here.")
    for item in ranked[:5]:
        c1, c2 = st.columns([5, 1.6])
        with c1:
            theme.html_block(
                f"<b>{theme.esc(item['incident_id'])}</b> <span class='sx-muted'>{theme.esc(theme.fmt_ts(item['start_time']))}"
                f"</span><br>" + theme.severity_badge(item["severity"])
                + theme.badge(f"{item['alert_count']:,} alerts", "#3B82F6")
                + ("".join(theme.chip(t) for t in item["technique_ids"]) or "<span class='sx-muted'>no technique mapped</span>"))
        with c2:
            if st.button("Investigate", key=f"ov-inv-{item['incident_id']}"):
                nav.go("incidents", incident_id=item["incident_id"])
    if len(ranked) > 5:
        st.caption(f"{len(ranked) - 5} more under Incidents.")


def _waiting(containment: dict) -> None:
    theme.section("Waiting for you")
    pending = fetch("/api/reviews/pending")["total"]
    held = sum(i["status"] == "waiting for confirmation" for i in containment["items"])
    if not pending and not held:
        theme.empty("Nothing needs a decision.")
        return
    theme.html_block(f"<div class='sx-tl-text'>{pending} recommendation{'' if pending == 1 else 's'} to review, "
                     f"{held} action{'' if held == 1 else 's'} to confirm</div>")
    st.button("Open approvals", key="ov-approvals", on_click=nav.go, args=("approvals",))


def render() -> None:
    sys_info = system()
    run, stats, validation = fetch("/api/run"), fetch("/api/stats"), fetch("/api/validation")
    containment = fetch("/api/containment")
    theme.header("Overview", f"Session {run['networks'][0]}" if run["mode"] == "live" and run["networks"] else "")
    theme.run_state(containment["run_state"])
    for warning in sys_info.get("warnings", []):
        theme.banner(warning, "info")
    if stats["total_alerts"] == 0 and stats["total_incidents"] == 0:
        flows = run.get("flows_processed")
        theme.empty(f"{flows:,} flows were processed and none raised an alert." if flows else
                    "Nothing has been captured yet. Open the Live Monitor to start a session." if run["mode"] == "live" else
                    "The demo data is not loaded. Run: python scripts/init_demo.py")
        return
    _agents(stats, run, validation)
    real = [b for b in containment["blocks"] if b["real"]]
    if real:
        b = real[0]
        theme.banner(f"{b['ip']}: {b['status_text']}. " + b["steps"][-1]["text"], {
            "installed": "error", "failed": "warn", "unconfirmed": "warn"}.get(b["status"], "info"))
    left, right = st.columns([3, 2])
    with left:
        _incidents()
    with right:
        _waiting(containment)
        theme.section("Alert activity")
        if stats["alert_activity"]["items"]:
            st.altair_chart(_activity_chart(stats["alert_activity"]))
        else:
            theme.empty("No alerts stored.")
    with st.expander("Severity and platform details"):
        severity = stats["severity_distribution"]
        st.altair_chart(_severity_chart(severity))
        if not any(severity.get(s) for s in ("Medium", "High", "Critical")):
            st.caption("All incidents are Low: detector evidence alone is weak under the severity policy. "
                       "Medium or higher needs evidence an analyst has reviewed.")
        orchestrator = run.get("orchestrator") or {}
        theme.kv([
            ("Database", theme.esc(f"{sys_info['database']} ({sys_info['messages_stored']:,} messages)")),
            ("Last agent message", theme.esc(theme.fmt_ts(run.get("last_message_at")) or "Not recorded")),
            ("Agent errors", theme.esc("Not recorded" if run.get("orchestrator_errors") is None else run["orchestrator_errors"])),
            ("Messages routed", theme.esc(", ".join(f"{v:,} {k.replace('_', ' ')}" for k, v in orchestrator.items()
                                                    if isinstance(v, int)) or "Not recorded")),
            ("Evidence validation", theme.badge("passed", "#22C55E") if validation["valid"]
             else theme.badge(f"{len(validation['errors'])} problem(s)", "#EF4444")),
            ("Flow references", theme.esc(f"checked against {validation['flow_ids_available']:,} stored flows"
                                          if validation["flow_references_checked"] else "not checked: no flows stored")),
            ("Automatic actions", theme.esc(containment["note"])),
            ("Access", theme.esc(sys_info["authentication"])),
        ], raw=True)
