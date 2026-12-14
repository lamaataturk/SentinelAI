"""Containment: what the Response Agent did on the SIMULATED enforcement layer, with undo
and confirmation by the analyst, the mock firewall and blocklist, and the incident report."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import client, fetch, system

STATUS_COLORS = {"active": "#F87171", "waiting for confirmation": "#FBBF24", "undone": "#94A3B8"}


def _decide(action_id: str, decision: str, analyst: str, comment: str) -> None:
    try:
        _, message = client().post(f"/api/containment/{action_id}/{decision}", {"analyst": analyst, "comment": comment})
        st.session_state["ct-flash"] = ("success", f"{message['reason']} Recorded as {message['message_id']}; "
                                        "only the simulated tables changed.")
    except ApiError as exc:
        st.session_state["ct-flash"] = ("error", f"Not done: {exc.detail}")


def _action(item: dict, analyst: str) -> None:
    target = item["target"]["value"] or "no target"
    with st.container(border=True):
        c1, c2 = st.columns([4, 1.4])
        with c1:
            theme.html_block(
                f"<b>{theme.esc(item['action'])}</b> on <b>{theme.esc(target)}</b> "
                f"<span class='sx-muted'>· {theme.esc(item['incident_id'])} · {theme.esc(item['catalogue_rule'])}</span>"
                f"<div class='sx-rec-reason'>{theme.esc(item['reason'])}</div>"
                + "".join(theme.chip(r) for r in item["evidence_refs"][:8]))
        with c2:
            theme.html_block(theme.badge(item["status"], STATUS_COLORS.get(item["status"], "#64748B"))
                             + theme.severity_badge(item["severity"])
                             + f"<div class='sx-muted'>{theme.esc(theme.fmt_ts(item['last_at']))}</div>")
        with st.expander("History and how to undo"):
            for h in item["history"]:
                who = h["producer"] if not h["analyst"] else f"analyst {h['analyst']}"
                st.markdown(f"- {theme.fmt_ts(h['created_at'])} · **{h['operation']}** by {who}: {h['reason']} "
                            f"(`{h['message_id']}`)")
            st.caption(item["undo"])
        key = item["action_id"]
        if item["status"] == "undone":
            return
        comment = st.text_input("Comment (optional)", key=f"ct-comment-{key}", max_chars=2000)
        b1, b2, _ = st.columns([1, 1, 4])
        if item["status"] == "waiting for confirmation":
            if b1.button("Confirm", key=f"ct-approve-{key}", type="primary"):
                _decide(key, "approve", analyst, comment)
                st.rerun()
            if b2.button("Decline", key=f"ct-decline-{key}"):
                _decide(key, "undo", analyst, comment)
                st.rerun()
        elif b1.button("Undo", key=f"ct-undo-{key}"):
            _decide(key, "undo", analyst, comment)
            st.rerun()


def render() -> None:
    sys_info = system()
    theme.header("Containment",
                 "After rating severity, the Response Agent acts on a SIMULATED enforcement layer (tables in the "
                 "shared-memory file): no real firewall, host or network is changed. Every action can be undone; "
                 "isolating a critical asset waits for your confirmation.")
    theme.demo_banner(sys_info)
    if flash := st.session_state.pop("ct-flash", None):
        (st.success if flash[0] == "success" else st.error)(flash[1])
    data = fetch("/api/containment")
    items = data["items"]
    counts = {s: sum(i["status"] == s for i in items) for s in STATUS_COLORS}
    c = st.columns(4)
    with c[0]:
        theme.metric("Actions", len(items), "simulated")
    with c[1]:
        theme.metric("Active", counts["active"], "in force on the simulated layer", STATUS_COLORS["active"])
    with c[2]:
        theme.metric("Waiting for you", counts["waiting for confirmation"], "critical asset",
                     STATUS_COLORS["waiting for confirmation"])
    with c[3]:
        theme.metric("Undone", counts["undone"], "by an analyst", STATUS_COLORS["undone"])
    if not items:
        theme.empty("No containment actions in this database. Run the live pipeline (scripts/run_live.py) or the "
                    "Response Agent with a ContainmentEngine.")
        return
    analyst = st.text_input("Analyst name (self-reported, not authenticated)", key="ct-analyst", max_chars=100)
    incidents = sorted({i["incident_id"] for i in items})
    pick = st.selectbox("Incident", ["All incidents"] + incidents, key="ct-incident")
    shown = [i for i in items if pick == "All incidents" or i["incident_id"] == pick]
    order = {"waiting for confirmation": 0, "active": 1, "undone": 2}
    for item in sorted(shown, key=lambda i: (order.get(i["status"], 3), i["incident_id"], i["first_at"])):
        _action(item, analyst)

    left, right = st.columns(2)
    with left:
        theme.section("Mock firewall (active simulated rules)")
        if data["firewall_rules"]:
            st.dataframe(pd.DataFrame(data["firewall_rules"])[["rule_kind", "rule_text", "action_id", "created_at"]],
                         hide_index=True, use_container_width=True)
        else:
            theme.empty("No active rules.")
    with right:
        theme.section("Mock blocklist")
        if data["blocklist"]:
            st.dataframe(pd.DataFrame(data["blocklist"])[["ip", "action_id", "added_at"]], hide_index=True,
                         use_container_width=True)
        else:
            theme.empty("Empty.")
        if data["notifications"]:
            theme.section("Simulated pages")
            for n in data["notifications"]:
                st.markdown(f"- {theme.fmt_ts(n['at'])}: {n['text']}")

    if pick != "All incidents":
        theme.section(f"Containment report · {pick}")
        report = fetch(f"/api/incidents/{pick}/containment")["report"]
        if report:
            st.markdown(report)
            st.download_button("Download the containment report", report, file_name=f"containment-{pick}.md")
        if st.button("Open the incident", key="ct-open"):
            nav.go("incidents", incident_id=pick)
