"""The dashboard sections. Each one reuses the existing views as tabs (only the chosen tab is
computed) and shares the same layout in Demo and Live mode; only the API behind them changes."""
from __future__ import annotations

import streamlit as st
import streamlit.components.v1 as components

from sentinelai.dashboard import theme
from sentinelai.dashboard.views import (alerts, assistant, containment, findings, incidents, live, overview, reports,
                                        rules, timing)
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import can, client, current_mode, fetch, system, tabs


def _demo_reset_panel() -> None:
    """Demo Mode only: rebuild the demo database from the fixtures, for repeating the presentation."""
    if not can("analyst"):
        return
    with st.expander("Reset Demo Mode to its original demonstration state"):
        st.caption("Restores the original demonstration data: every undo, approval, review and generated "
                   "report made in Demo Mode is removed. Live data is not touched.")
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


def _frame(path: str) -> None:
    """A page of the selected API in a frame. Its updates never run this script again."""
    theme.html_block("<style>.block-container{padding:1.2rem .4rem 0 !important;max-width:none !important}</style>")
    with st.container(key="monitor-frame"):
        components.iframe(f"{client().base_url}{path}", height=860, scrolling=True)


def monitor_section() -> None:
    _frame("/monitor")


def history_section() -> None:
    _frame("/monitor?view=history")


def account_section() -> None:
    """Profile, people and roles, audit history and the Supabase connection (sentinelai/web/account.html)."""
    _frame("/account")


def incidents_section() -> None:
    theme.header("Incidents", "Related alerts grouped into one evolving incident, and the evidence behind it.")
    tab = tabs("tab-incidents", ["Incidents", "Alerts", "Detection activity", "Behavioural findings"])
    if tab == "Alerts":
        alerts._alerts()
    elif tab == "Detection activity":
        alerts._activity(fetch("/api/stats"), fetch("/api/detection"))
    elif tab == "Behavioural findings":
        findings.render(embedded=True)
    else:
        incidents.render(embedded=True)


def response_section() -> None:
    data = fetch("/api/containment")
    theme.header("Response Center", "What the Response Agent did, and what is waiting for you.")
    theme.run_state(data["run_state"])
    tab = tabs("tab-response", ["Containment actions", "Approvals", "Firewall & blocklist", "Audit history"])
    if tab == "Approvals":
        containment.approvals()
    elif tab == "Firewall & blocklist":
        st.caption(data["note"])
        containment.enforcement(data)
    elif tab == "Audit history":
        containment.audit_history()
    else:
        containment.render(embedded=True, show_enforcement=False)


def reports_section() -> None:
    theme.header("Reports", "Written by the Reporting Agent. Every statement cites stored evidence.")
    reports.render(embedded=True)


def system_section() -> None:
    sys_info = system()
    theme.header("System", "Timings, detection rules and how well each agent performs.")
    tab = tabs("tab-system", ["Model evaluation", "Agent performance", "Timing", "Adaptive rules", "Raw feed"])
    if tab == "Model evaluation":
        alerts.held_out()
    elif tab == "Adaptive rules":
        rules.render(embedded=True)
    elif tab == "Timing":
        timing.render(embedded=True)
    elif tab == "Raw feed":
        live.render(embedded=True)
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
    theme.section("AI analyst assistant")
    status, error = assistant.assistant_status()
    if error or not status["installed"]:
        theme.kv([("Status", error or "Not installed (optional): python -m pip install -r requirements-rag.txt")])
    else:
        theme.kv([("Answers", f"Written answers by {status['model']}, checked against the evidence" if status["llm_configured"] else
                   "Evidence extracts. Written answers are optional and need a language model key."),
                  ("Turn on written answers", "Configured" if status["llm_configured"] else
                   "Put GROQ_API_KEY=your-key in the file .env in the project folder and restart. The file is never committed.")])
    if sys_info.get("is_demo_data"):
        with st.expander("How an evaluation is computed, on the 32 invented demo flows"):
            alerts._evaluation()
