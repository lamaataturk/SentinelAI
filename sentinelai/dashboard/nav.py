"""Navigation between the dashboard sections (and their tabs) with pre-selected items.

Pages and views call ``go(name, **state)`` with a historical page name ("alerts", "reports",
"reviews" ...). The name is mapped to its section and tab, the request is stored, and the
section is opened. ``apply_pending`` runs at the top of the next script run, before any widget
exists, so setting widget keys (selected incident, tab) never raises a Streamlit
"cannot be modified after the widget is instantiated" error, also when go() is called from a
button inside the page that owns the widget.
"""
from __future__ import annotations

import streamlit as st

PAGES: dict = {}          # section key -> st.Page (filled by app.py)
PENDING = "_nav_pending"

# historical page name -> (section, widget state that selects the right tab)
ALIASES: dict[str, tuple[str, dict]] = {
    "overview": ("overview", {}),
    "activity": ("incidents", {"tab-incidents": "Detection activity"}),
    "alerts": ("incidents", {"tab-incidents": "Alerts"}),
    "live": ("monitor", {}),
    "findings": ("incidents", {"tab-incidents": "Behavioural findings"}),
    "incidents": ("incidents", {"tab-incidents": "Incidents"}),
    "frameworks": ("incidents", {"tab-incidents": "Incidents", "inc-step": "Investigation", "inc-inv": "ATT&CK & Kill Chain"}),
    "reports": ("incidents", {"tab-incidents": "Incidents", "inc-step": "Report"}),
    "reviews": ("incidents", {"tab-incidents": "Incidents", "inc-step": "Human Review"}),
    "assistant": ("incidents", {"tab-incidents": "Incidents", "inc-step": "Ask SentinelAI"}),
    "containment": ("response", {"tab-response": "Containment actions"}),
    "approvals": ("response", {"tab-response": "Approvals"}),
    "audit": ("response", {"tab-response": "Audit history"}),
    "rules": ("system", {"tab-system": "Adaptive rules"}),
    "timing": ("system", {"tab-system": "Timing"}),
    "performance": ("system", {"tab-system": "Agent performance"}),
}


def go(page: str, **state) -> None:
    """Open a section/tab with pre-selected items. Works in a widget callback or after a button."""
    section, tab_state = ALIASES.get(page, (page, {}))
    st.session_state[PENDING] = {"section": section, "state": {**tab_state, **state}}
    target = PAGES.get(section)
    if target is not None:
        st.switch_page(target)


def apply_pending(current_section: str | None) -> None:
    """Apply a stored go() request. Call at the top of the run, before any widget is created."""
    pending = st.session_state.get(PENDING)
    if not pending:
        return
    target = PAGES.get(pending["section"])
    if target is not None and current_section is not None and pending["section"] != current_section:
        st.switch_page(target)          # applied on the next run, on the target section
    st.session_state.pop(PENDING, None)
    for key, value in pending["state"].items():
        st.session_state[key] = value
        st.session_state[f"_keep_{key}"] = value
