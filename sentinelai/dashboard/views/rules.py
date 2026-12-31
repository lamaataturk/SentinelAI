"""Adaptive rules: current thresholds, their versioned history, safety events, analyst
feedback on alerts (confirm / reject) and the reset to the tuned thresholds."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.dashboard import theme
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import analyst_input, can, client, fetch, system

RULE_FEATURE = {"R-MANY-PORTS-5MIN": "win5_distinct_dst_ports", "R-DNS-VOLUME-HIGH": "win5_dns_count",
                "R-DNS-LARGE-QUERY": "win5_dns_avg_bytes"}


def _feedback_form() -> None:
    theme.section("Analyst feedback on an alert")
    st.caption("A rejected alert counts as a false positive for the rules that fired on it; a confirmed alert "
               "as a true positive (the rule will not rise above the value that caught it). The Detection Agent "
               "reads feedback at its next threshold update. The Random Forest is never retrained.")
    with st.form("rules-feedback", clear_on_submit=True):
        c1, c2, c3 = st.columns([2, 1, 2])
        alert_id = c1.text_input("Alert ID", placeholder="alert-…", max_chars=140)
        verdict = c2.radio("Verdict", ["rejected", "confirmed"], horizontal=False,
                           format_func={"rejected": "Reject (false positive)",
                                        "confirmed": "Confirm (true positive)"}.get)
        with c3:
            analyst = analyst_input("rules-analyst")
        comment = st.text_input("Comment (optional)", max_chars=2000)
        if st.form_submit_button("Record feedback", type="primary", disabled=not can("analyst")):
            try:
                _, row = client().post(f"/api/alerts/{alert_id.strip()}/feedback",
                                       {"verdict": verdict, "analyst": analyst, "comment": comment})
                st.session_state["rules-flash"] = ("success", f"Recorded: {row['verdict']} for {row['alert_id']}. "
                                                   f"{row['uses']}.")
            except ApiError as exc:
                st.session_state["rules-flash"] = ("error", f"Not recorded: {exc.detail}")
            st.rerun()


def render(embedded: bool = False) -> None:
    sys_info = system()
    if not embedded:
        theme.header("Adaptive Rules",
                     "The three rule thresholds follow this network's clean traffic and the analyst's feedback, "
                     "inside hard bounds and step limits. Every change is a version; each alert records the "
                     "version that fired.")
        theme.demo_banner(sys_info)
    if flash := st.session_state.pop("rules-flash", None):
        (st.success if flash[0] == "success" else st.error)(flash[1])
    data = fetch("/api/rules")
    if not data["networks"]:
        theme.empty("No threshold versions in this database. They are written by the streaming Detection Agent "
                    "(scripts/run_live.py).")
        _feedback_form()
        return
    # One network per database (the run's network): its thresholds are shown directly, without a picker.
    net = data["networks"][0]
    network = net["network"]
    st.caption(f"Network: {network}")

    theme.section(f"Current thresholds · version {net['version']}")
    cols = st.columns(3)
    for col, (rule, value) in zip(cols, net["thresholds"].items()):
        bounds = data["bounds"].get(rule, {})
        start = net["initial"].get(rule)
        with col:
            theme.metric(rule, f"{value:g}",
                         f"{RULE_FEATURE.get(rule, '')} ≥ threshold · tuned start {start:g} · "
                         f"bounds [{bounds.get('min', '?'):g}, {bounds.get('max', '?'):g}]",
                         "#38BDF8" if value == start else "#FBBF24")

    with st.form("rules-reset"):
        c1, c2 = st.columns([3, 1])
        with c1:
            analyst = analyst_input("rules-reset-analyst")
        if c2.form_submit_button("Reset to the tuned thresholds", disabled=not can("administrator")):
            try:
                _, body = client().post("/api/rules/reset", {"network": network, "analyst": analyst})
                st.session_state["rules-flash"] = ("success", f"Reset: version {body['version']} restores the tuned "
                                                   "thresholds. A running replay picks it up within a second.")
            except ApiError as exc:
                st.session_state["rules-flash"] = ("error", f"Reset failed: {exc.detail}")
            st.rerun()

    history = fetch("/api/rules/history", network=network, limit=2000)
    items = pd.DataFrame(history["items"])
    if not items.empty:
        plot = items.copy()
        # Data time when the change records one; the initial version has none, so it falls back to
        # the wall-clock time the rule set was written. The axis says which one it shows.
        event_based = plot["event_time"].notna().all()
        theme.section("Threshold over time (" + ("event time of each change" if event_based else
                      "event time of each change; wall-clock time where a change has none") + ")")
        plot["when"] = pd.to_datetime(plot["event_time"].fillna(plot["changed_at"]), format="ISO8601", utc=True)
        chart = alt.Chart(plot).mark_line(point=True, interpolate="step-after").encode(
            x=theme.utc_axis("when:T", "Event time (UTC)" if event_based else "Event or recorded time (UTC)"), y=alt.Y("new_value:Q", title="Threshold"),
            color=alt.Color("rule_id:N", title="Rule"),
            tooltip=["version:Q", "rule_id:N", "old_value:Q", "new_value:Q", "source:N", "reason:N"])
        st.altair_chart(chart.facet(row=alt.Row("rule_id:N", title=None)).resolve_scale(y="independent"),
                        use_container_width=True)
        theme.section("Versioned change log")
        st.dataframe(items[["version", "rule_id", "old_value", "new_value", "source", "reason", "event_time",
                            "changed_at"]], hide_index=True, use_container_width=True)
    if history["events"]:
        theme.section("Safety events")
        st.dataframe(pd.DataFrame(history["events"])[["at", "rule_id", "kind", "detail", "event_time"]],
                     hide_index=True, use_container_width=True)
    _feedback_form()
    if history["feedback"]:
        st.dataframe(pd.DataFrame(history["feedback"])[["created_at", "alert_id", "verdict", "analyst", "comment"]],
                     hide_index=True, use_container_width=True)
