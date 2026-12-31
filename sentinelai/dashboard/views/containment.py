"""Containment: what the Response Agent did on the SIMULATED enforcement layer, with undo
and confirmation by the analyst, the mock firewall and blocklist, and the incident report."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import analyst_input, can, client, fetch, may_contain, system

STATUS_COLORS = {"active": "#F87171", "waiting for confirmation": "#FBBF24", "undone": "#94A3B8", "ended": "#60A5FA", "failed": "#EF4444"}
STATUS_TEXT = {"ended": "no longer in force", "failed": "failed, not enforced"}


def _decide(action_id: str, decision: str, analyst: str, comment: str) -> None:
    if not (analyst or "").strip():
        st.session_state["ct-flash"] = ("error", "Not done: enter your analyst name first, so the audit "
                                        "history records who made this decision.")
        return
    try:
        _, message = client().post(f"/api/containment/{action_id}/{decision}", {"analyst": analyst, "comment": comment})
        st.session_state["ct-flash"] = ("success", f"{message['reason']} Recorded as {message['message_id']}; "
                                        "see the entry below.")
    except ApiError as exc:
        st.session_state["ct-flash"] = ("error", f"Not done: {exc.detail}")


STEP_WORDS = {"done": "✓", "failed": "✕", "waiting": "…", "simulated": "simulated", "verified": "✓ verified",
              "not_measured": "not measured", "not_effective": "✕ not effective"}


def _lifecycle(block: dict) -> None:
    """Decision, request, firewall, verification and removal, each only from its own record."""
    with st.expander(f"Response steps: {block['status_text']}", expanded=block["real"]):
        for s in block["steps"]:
            theme.html_block(f"<div class='sx-tl-text'><b>{theme.esc(s['label'])}</b> {theme.esc(STEP_WORDS[s['state']])} "
                             f"<span class='sx-tl-time'>{theme.esc(theme.fmt_ts(s['at']))}</span></div>"
                             f"<div class='sx-muted'>{theme.esc(s['text'])}</div>")


def _action(item: dict, analyst: str, block: dict | None = None) -> None:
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
            theme.html_block(theme.badge(STATUS_TEXT.get(item["status"], item["status"]), STATUS_COLORS.get(item["status"], "#64748B"))
                             + theme.severity_badge(item["severity"])
                             + f"<div class='sx-muted'>{theme.esc(theme.fmt_ts(item['last_at']))}</div>")
        if block:
            _lifecycle(block)
        with st.expander("History and how to undo"):
            for h in item["history"]:
                who = h["producer"] if not h["analyst"] else f"analyst {h['analyst']}"
                st.markdown(f"- {theme.fmt_ts(h['created_at'])} · **{h['operation']}** by {who}: {h['reason']} "
                            f"(`{h['message_id']}`)")
            st.caption(item["undo"])
        key = item["action_id"]
        if item["status"] in ("undone", "ended", "failed") or not may_contain():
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


def _review_form(incident_id: str, analyst: str) -> None:
    """Low -> higher: confirm a technique with the log you checked (sentinelai/platform/review_escalation.py)."""
    if not can("analyst"):
        return
    theme.section(f"Raise the severity with reviewed evidence · {incident_id}")
    try:
        options = client().get(f"/api/incidents/{incident_id}/review-options")
    except ApiError as exc:
        theme.empty(f"Not available for this incident: {exc.detail}")
        return
    theme.html_block(theme.severity_badge(options["severity"])
                     + theme.badge(f"Policy: {options['policy_rule_id'] or 'not assessed'}", "#38BDF8")
                     + theme.badge(f"version {options['version']}", "#94A3B8"))
    st.caption("Detector alerts alone only give weak support, so incidents stay Low. Check the real log behind an "
               "alert first; then name that log here. The technique becomes strong, the Investigation Agent writes a "
               "new version, the unchanged policy re-rates it (one strong technique: Medium; three linked stages with "
               "strong Actions on Objectives: High) and containment escalates on the simulated layer.")
    if not options["live_agent_incident"]:
        theme.empty("This incident is demonstration data, not written by the live Investigation Agent, so it cannot be "
                    "re-investigated.")
        return
    proposed = [t for t in options["techniques"] if t["alerts"]]
    if not proposed:
        theme.empty("No technique of this incident cites an alert yet.")
        return
    with st.form(f"ct-review-{incident_id}", clear_on_submit=False):
        c1, c2 = st.columns(2)
        proposed.sort(key=lambda t: (not t["can_become_strong"], t["technique_id"]))
        names = {t["technique_id"]: f"{t['technique_id']} {t['name'] or ''} · now {t['support']}"
                                    + (f" · stage {t['stage']}" if t["stage"] else "")
                                    + ("" if t["can_become_strong"] else " · stays weak: source not declared external")
                 for t in proposed}
        technique = c1.selectbox("Technique you confirmed", list(names), format_func=names.get)
        chosen = next(t for t in proposed if t["technique_id"] == technique)
        alert = c2.selectbox(f"Alert you checked ({chosen['alerts_total']} cite it; first 20 shown)", chosen["alerts"])
        evidence = st.text_input("Log you checked (raw_log reference)", max_chars=300,
                                 placeholder="raw_log:dns-server/query.log#2022-01-18T13:05")
        stage = st.text_input("Second, independent log for the Kill Chain stage (optional)", max_chars=300,
                              placeholder="raw_log:egress-proxy/access.log#2022-01-18T13:05")
        if st.form_submit_button("Confirm evidence and re-rate", type="primary"):
            try:
                _, body = client().post(f"/api/incidents/{incident_id}/evidence",
                                        {"alert_id": alert, "technique_id": technique, "evidence_ref": evidence,
                                         "stage_evidence_ref": stage or None, "analyst": analyst})
                applied = body.get("applied")
                if applied:
                    sev = ", ".join(f"{a['incident_id']} v{a['version']}: {a['severity']} ({a['policy_rule_id']})"
                                    for a in applied["assessments"]) or "no new assessment"
                    acts = ", ".join(applied["containment"]) or "no new containment action"
                    note = (body.get("result") or {}).get("note") or ""
                    st.session_state["ct-flash"] = ("success" if not note else "warning",
                                                    f"Evidence recorded. New rating: {sev}. Containment: {acts}. {note}")
                else:
                    st.session_state["ct-flash"] = ("success", "Evidence recorded. " + body.get("note", ""))
            except ApiError as exc:
                st.session_state["ct-flash"] = ("error", f"Not recorded: {exc.detail}")
            st.rerun()


def _blocks(data: dict) -> dict:
    return {b["action_id"]: b for b in data.get("blocks", [])}


def _flash() -> None:
    if flash := st.session_state.pop("ct-flash", None):
        {"success": st.success, "warning": st.warning}.get(flash[0], st.error)(flash[1])


def _metrics(items: list[dict]) -> None:
    counts = {s: sum(i["status"] == s for i in items) for s in STATUS_COLORS}
    c = st.columns(4)
    with c[0]:
        theme.metric("Actions", len(items), "by the Response Agent")
    with c[1]:
        theme.metric("Active", counts["active"], "in force now", STATUS_COLORS["active"])
    with c[2]:
        theme.metric("Waiting for you", counts["waiting for confirmation"], "needs approval",
                     STATUS_COLORS["waiting for confirmation"])
    with c[3]:
        theme.metric("Over", counts["undone"] + counts["ended"] + counts["failed"],
                     f"{counts['undone']} undone, {counts['ended']} ended with the capture", STATUS_COLORS["undone"])


def _ordered(items: list[dict]) -> list[dict]:
    order = {"waiting for confirmation": 0, "active": 1, "failed": 2, "ended": 3, "undone": 4}
    return sorted(items, key=lambda i: (order.get(i["status"], 3), i["action"] in ("log_only", "raise_monitoring"),
                                       i["incident_id"], i["first_at"]))


def enforcement(data: dict) -> None:
    """The mock firewall, blocklist and simulated pages, and the real lab rules of a live capture if there are any."""
    lab = data["lab_firewall"]
    if lab["events"]:
        theme.section("Real firewall on the capture laptop")
        theme.banner(f"Blocked now: {', '.join(lab['blocked'])}" if lab["blocked"] else "No real rule is active now.",
                     "error" if lab["blocked"] else "info")
        st.dataframe(pd.DataFrame(lab["events"][::-1]), hide_index=True, use_container_width=True)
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


def _incident_view(incident_id: str) -> None:
    """One incident's containment inside the incident workspace: actions with approve / undo,
    its simulated rules, the reviewed-evidence form and the containment report."""
    _flash()
    data = fetch(f"/api/incidents/{incident_id}/containment")
    items = data["items"]
    analyst = analyst_input("ct-analyst")
    if not items:
        theme.empty("The Response Agent took no containment action for this incident.")
    else:
        for item in _ordered(items):
            _action(item, analyst, _blocks(data).get(item["action_id"]))
        enforcement(data)
    _review_form(incident_id, analyst)
    if data.get("report"):
        with st.expander(f"Containment report · {incident_id}"):
            st.markdown(data["report"])
        st.download_button("Download the containment report", data["report"], file_name=f"containment-{incident_id}.md",
                           key=f"ct-report-dl-{incident_id}")


def approvals() -> None:
    """Everything waiting for an analyst: simulated actions to confirm and recommendations to review."""
    _flash()
    data = fetch("/api/containment")
    waiting = [i for i in data["items"] if i["status"] == "waiting for confirmation"]
    theme.section(f"Containment waiting for confirmation ({len(waiting)})")
    if waiting:
        analyst = analyst_input("ct-analyst-approvals")
        for item in _ordered(waiting):
            _action(item, analyst)
    else:
        theme.empty("No action is waiting for confirmation.")
    pending = fetch("/api/reviews/pending")["items"]
    theme.section(f"Recommendations waiting for a human decision ({len(pending)})")
    if not pending:
        theme.empty("No recommendation is waiting for review.")
        return
    for n, rec in enumerate(pending):
        c1, c2 = st.columns([6, 1.3])
        with c1:
            theme.html_block(f"<b>{theme.esc(rec['action'])}</b> <span class='sx-muted'>· {theme.esc(rec['incident_id'])} "
                             f"v{rec['incident_version']} · {theme.esc(rec['recommendation_ref'])}</span><br>"
                             + theme.severity_badge(rec["severity"])
                             + f"<span class='sx-muted'>{theme.esc(rec.get('reason') or '')}</span>")
        with c2:
            st.button("Review", key=f"ap-review-{n}", on_click=nav.go, args=("reviews",),
                      kwargs={"incident_id": rec["incident_id"], "review_assessment": rec["assessment_id"]})


def audit_history() -> None:
    """Containment history (every apply / revert / confirm), review decisions and the message-log hash chain."""
    audit = fetch("/api/audit")
    color = "#22C55E" if audit.get("status") == "intact" else "#EF4444"
    theme.html_block(theme.badge(f"Message log hash chain: {audit.get('status')}", color)
                     + theme.badge(f"{audit.get('chained', 0):,} of {audit.get('messages', 0):,} messages chained",
                                   "#94A3B8"))
    for problem in audit.get("problems", [])[:20]:
        st.caption("⚠ " + str(problem))
    data = fetch("/api/containment")
    rows = [{"time (UTC)": theme.fmt_ts(h["created_at"]), "operation": h["operation"], "action": i["action"],
             "target": i["target"]["value"], "incident": i["incident_id"],
             "by": h["producer"] if not h["analyst"] else f"analyst {h['analyst']}", "reason": h["reason"],
             "message": h["message_id"]} for i in data["items"] for h in i["history"]]
    theme.section(f"Containment history ({len(rows)} entries)")
    if rows:
        st.dataframe(pd.DataFrame(sorted(rows, key=lambda r: r["time (UTC)"], reverse=True)), hide_index=True,
                     use_container_width=True)
    else:
        theme.empty("No containment history in this database.")
    history = fetch("/api/reviews")["items"]
    theme.section(f"Human review decisions ({len(history)})")
    if history:
        st.dataframe(pd.DataFrame([{"Reviewed at (UTC)": theme.fmt_ts(r["reviewed_at"]), "Decision": r["decision"],
                                    "Action": r["recommendation_action"], "Incident": f"{r['incident_id']} v{r['incident_version']}",
                                    "Analyst": r["analyst"] or "-", "Comment": r["comment"] or "-"}
                                   for r in reversed(history)]), hide_index=True, use_container_width=True)
    else:
        theme.empty("No decisions recorded yet.")


def render(incident_id: str | None = None, embedded: bool = False, show_enforcement: bool = True) -> None:
    """All containment actions (Response Center), or one incident's (incident workspace)."""
    sys_info = system()
    if not embedded:
        theme.header("Containment",
                     "After rating severity, the Response Agent acts on a SIMULATED enforcement layer (tables in the "
                     "shared-memory file). Only a live capture started with --respond firewall also blocks the lab "
                     "address on its own laptop. Every action can be undone; isolating a critical asset waits for "
                     "your confirmation.")
        theme.demo_banner(sys_info)
    if incident_id:
        _incident_view(incident_id)
        return
    _flash()
    data = fetch("/api/containment")
    items = data["items"]
    _metrics(items)
    if not items:
        theme.empty("The Response Agent has not acted in this session.")
        return
    analyst = analyst_input("ct-analyst")
    incidents = sorted({i["incident_id"] for i in items})
    pick = st.selectbox("Incident", ["All incidents"] + incidents, key="ct-incident")
    shown = [i for i in items if pick == "All incidents" or i["incident_id"] == pick]
    for item in _ordered(shown):
        _action(item, analyst, _blocks(data).get(item["action_id"]))

    if show_enforcement:
        enforcement(data)

    if pick != "All incidents":
        _review_form(pick, analyst)
        theme.section(f"Containment report · {pick}")
        report = fetch(f"/api/incidents/{pick}/containment")["report"]
        if report:
            st.markdown(report)
            st.download_button("Download the containment report", report, file_name=f"containment-{pick}.md")
        if st.button("Open the incident", key="ct-open"):
            nav.go("incidents", incident_id=pick)
