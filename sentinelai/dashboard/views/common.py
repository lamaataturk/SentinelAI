"""Helpers shared by every page."""
from __future__ import annotations

import streamlit as st

from sentinelai.dashboard import session, theme
from sentinelai.dashboard.client import ApiClient, ApiError
from sentinelai.platform.auth import allowed

MODE_KEY = "_g_mode"          # "demo" or "live"; set by app.py (absent when a view runs on its own)


def client() -> ApiClient:
    return st.session_state["api_client"]


def current_mode() -> str | None:
    return st.session_state.get(MODE_KEY)


def fetch(path: str, **params):
    """GET from the API; on failure show a clear message and stop this page."""
    try:
        return client().get(path, **params)
    except ApiError as exc:
        mode = current_mode()
        if exc.status == 401:
            st.rerun()                    # the session ended: app.py shows the sign-in page
        elif exc.status is None:
            theme.banner(f"Backend not reachable{f' ({mode} API)' if mode else ''}. {exc.detail}"
                         + (" Start both APIs with: python scripts/run_platform.py" if mode else ""), "error")
        elif exc.status == 404:
            theme.banner(f"Not found: {exc.detail}", "error")
        else:
            theme.banner(f"API error {exc.status}: {exc.detail}", "error")
        st.stop()


def system() -> dict:
    return fetch("/api/system")


def _restore(key: str, options: list) -> None:
    """Widgets that are not drawn in a run lose their state; keep the last choice per key."""
    keep = f"_keep_{key}"
    if st.session_state.get(key) not in options:
        st.session_state[key] = st.session_state.get(keep) if st.session_state.get(keep) in options else options[0]


def tabs(key: str, options: list[str], format_func=None, label: str = "View") -> str:
    """Horizontal tab bar (a radio, so only the chosen tab is computed); remembers the choice."""
    _restore(key, options)
    choice = st.radio(label, options, horizontal=True, key=key, label_visibility="collapsed",
                      format_func=format_func or str)
    st.session_state[f"_keep_{key}"] = choice
    return choice


def incident_picker(incidents: list[dict], key: str = "incident_id", label: str = "Incident") -> str | None:
    if not incidents:
        return None
    # Runs with triage: order the queue by triage priority (P1 first), keeping the API's
    # severity order inside each priority. Runs without triage keep the API order.
    if any(i.get("triage_priority") for i in incidents):
        incidents = sorted(incidents, key=lambda i: i.get("triage_priority") or 2)
    ids = [i["incident_id"] for i in incidents]
    labels = {i["incident_id"]: f"{i['incident_id']} · {i['severity'] or 'Unassessed'} · "
                                + (f"P{i['triage_priority']} · " if i.get("triage_priority") else "")
                                + f"{i['alert_count']} alert(s) · v{i['version']}" for i in incidents}
    _restore(key, ids)
    value = st.selectbox(label, ids, key=key, format_func=labels.get)
    st.session_state[f"_keep_{key}"] = value
    return value


def can(role: str) -> bool:
    """Whether the signed-in person may do this. Only decides what a page offers: the API checks every request."""
    return allowed(session.role(), role)


def may_contain() -> bool:
    """Undo or confirm an action: in Live Mode that can change the real firewall."""
    return can("administrator" if current_mode() == "live" else "analyst")


def analyst_input(key: str) -> str:
    """The signed-in administrator: the API records that name, whatever a page sends. A name box is shown only
    when a view runs without the login (tests)."""
    if name := session.user():
        st.caption(f"Decisions are recorded as {name}." if can("analyst") else "Your role can read this page, not change it.")
        return name
    if key not in st.session_state and st.session_state.get("_keep_analyst"):
        st.session_state[key] = st.session_state["_keep_analyst"]
    name = st.text_input("Analyst name (self-reported, not authenticated)", key=key, max_chars=100)
    if name:
        st.session_state["_keep_analyst"] = name
    return name
