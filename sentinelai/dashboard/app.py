"""SentinelAI analyst dashboard (Streamlit).

    python -m streamlit run sentinelai/dashboard/app.py

The dashboard only talks to the FastAPI backend (SENTINELAI_API_URL,
default http://127.0.0.1:8000). Start the API first.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:  # `streamlit run` puts only this folder on sys.path
    sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

from sentinelai.dashboard import nav, theme  # noqa: E402
from sentinelai.dashboard.client import ApiClient, ApiError  # noqa: E402
from sentinelai.dashboard.views import (alerts, frameworks, incidents, overview, reports,  # noqa: E402
                                        reviews)
from sentinelai.platform.config import Settings  # noqa: E402

st.set_page_config(page_title="SentinelAI · SOC Dashboard", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")
theme.apply()

if "api_client" not in st.session_state:
    st.session_state["api_client"] = ApiClient(Settings.from_env().api_url)
api = st.session_state["api_client"]

pages = {
    "overview": st.Page(overview.render, title="Overview", icon=":material/space_dashboard:", default=True),
    "alerts": st.Page(alerts.render, title="Alerts", icon=":material/notifications_active:", url_path="alerts"),
    "incidents": st.Page(incidents.render, title="Incident Investigation", icon=":material/manage_search:",
                         url_path="incidents"),
    "frameworks": st.Page(frameworks.render, title="ATT&CK & Kill Chain", icon=":material/account_tree:",
                          url_path="frameworks"),
    "reports": st.Page(reports.render, title="Incident Reports", icon=":material/description:", url_path="reports"),
    "reviews": st.Page(reviews.render, title="Human Review", icon=":material/fact_check:", url_path="reviews"),
}
nav.PAGES.update(pages)

st.logo(str(Path(__file__).with_name("assets") / "logo.svg"), size="large")

navigation = st.navigation(list(pages.values()), position="sidebar")

with st.sidebar:
    try:
        health = api.get("/api/health")
        source = health["data_source"]
        source_label = {"fixtures": "Demo fixtures (synthetic)", "agents": "Agent output",
                        "uninitialised": "Not initialised"}.get(source, source)
        status_rows = [
            (theme.dot(theme.GOOD, live=True), "API online"),
            (theme.dot(theme.ACCENT["sky"]), f"Mode: {health['mode']}"),
            (theme.dot(theme.WARNING if source == "fixtures" else theme.ACCENT["slate"]), source_label),
        ]
    except ApiError:
        status_rows = [(theme.dot(theme.CRITICAL), "API offline")]
    theme.html_block(
        '<div class="sx-side-card"><div class="sx-side-title">System status</div>'
        + "".join(f'<div class="sx-side-row">{d}<span>{theme.esc(label)}</span></div>' for d, label in status_rows)
        + "</div>"
        f'<div class="sx-side-note">API <code>{theme.esc(api.base_url)}</code><br>'
        "Advice only: approving a recommendation records a decision and executes nothing.<br>"
        "No authentication (local prototype).</div>"
    )
    if st.button("Refresh data", icon=":material/refresh:"):
        st.rerun()

navigation.run()
