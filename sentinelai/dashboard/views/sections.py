"""The five dashboard sections. Each one reuses the existing views as tabs (only the chosen tab is
computed) and shares the same layout in Demo and Live mode; only the API behind them changes."""
from __future__ import annotations

import streamlit as st

from sentinelai.dashboard import theme
from sentinelai.dashboard.views import (alerts, containment, findings, incidents, live, overview, rules,
                                        timing)
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import client, current_mode, fetch, system, tabs


def _demo_reset_panel() -> None:
    """Demo Mode only: rebuild the demo database from the fixtures, for repeating the presentation."""
    with st.expander("Reset Demo Mode to its original demonstration state"):
        st.caption("Restores the original demonstration data: every undo, approval, review and generated "
                   "report made in Demo Mode is removed. The Live and Lab databases are not touched.")
        confirm = st.checkbox("I want to reset the demo data", key="demo-reset-confirm")
        if st.button("Reset Demo Mode", key="demo-reset-go", disabled=not confirm):
            try:
                status, body = client().post("/api/demo/reset", {}, timeout=120)
                st.session_state["demo-reset-flash"] = ("success", f"Demo Mode reset: {body['added']} demo "
                                                        f"messages loaded, {len(body['reports'])} reports generated.")
            except ApiError as exc:
                st.session_state["demo-reset-flash"] = ("error", f"Reset failed: {exc.detail}")
            st.rerun()


def overview_section() -> None:
    overview.render()
    if current_mode() == "demo":
        if flash := st.session_state.pop("demo-reset-flash", None):
            (st.success if flash[0] == "success" else st.error)(flash[1])
        _demo_reset_panel()


def detection_section() -> None:
    sys_info = system()
    theme.header("Detection", "What the Detection Agent flagged, the live feed, and behaviour no alert explains.")
    theme.demo_banner(sys_info)
    tab = tabs("tab-detection", ["Activity", "Alerts", "Live feed", "Behavioural findings (LOF)"])
    if tab == "Activity":
        alerts._activity(fetch("/api/stats"), fetch("/api/detection"))
    elif tab == "Alerts":
        alerts._alerts()
    elif tab == "Live feed":
        live.render(embedded=True)
    else:
        findings.render(embedded=True)


def incidents_section() -> None:
    sys_info = system()
    theme.header("Incidents", "One incident at a time, through every agent: detection, investigation, response, "
                              "reporting and human review.")
    theme.demo_banner(sys_info)
    incidents.render(embedded=True)


def response_section() -> None:
    sys_info = system()
    theme.header("Response & Control",
                 "Containment on the SIMULATED enforcement layer: approve or undo each action. No real firewall, "
                 "host or network is changed.")
    theme.demo_banner(sys_info)
    tab = tabs("tab-response", ["Containment actions", "Approvals", "Mock firewall & blocklist", "Audit history"])
    if tab == "Approvals":
        containment.approvals()
    elif tab == "Mock firewall & blocklist":
        st.caption(fetch("/api/containment")["note"])
        containment.enforcement(fetch("/api/containment"))
    elif tab == "Audit history":
        containment.audit_history()
    else:
        containment.render(embedded=True, show_enforcement=False)


def system_section() -> None:
    sys_info = system()
    theme.header("System & Performance", "Adaptive detection rules, stage timings and how well each agent performs.")
    theme.demo_banner(sys_info)
    tab = tabs("tab-system", ["Adaptive rules", "Timing", "Agent performance"])
    if tab == "Adaptive rules":
        rules.render(embedded=True)
    elif tab == "Timing":
        timing.render(embedded=True)
    else:
        _performance(sys_info)


def _performance(sys_info: dict) -> None:
    run = fetch("/api/run")
    orchestrator = run.get("orchestrator") or {}
    theme.section("Orchestrator and pipeline")
    timing_s = run.get("pipeline_timing_seconds") or {}
    theme.kv([
        ("Messages stored", f"{sys_info['messages_stored']:,}"),
        ("Dispatched by the orchestrator" if run.get("summary_available") else "Dispatched by the live dispatcher",
         ", ".join(f"{k.replace('_', ' ')} {v:,}" for k, v in orchestrator.items()
                                                    if isinstance(v, int)) or "Not available"),
        ("Orchestrator errors", str(run.get("orchestrator_errors")) if run.get("orchestrator_errors") is not None
         else "Not available"),
        ("Pipeline time", " · ".join(f"{k.replace('_s', '').replace('_', ' ')} {v} s" for k, v in timing_s.items())
         or "Not available"),
    ])
    theme.section("Detection Agent evaluation (ground truth)")
    alerts._evaluation()
