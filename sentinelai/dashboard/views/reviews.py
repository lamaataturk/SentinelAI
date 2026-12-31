"""Page 6: human review of Response Agent recommendations (approve / reject, persisted)."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import analyst_input, can, client, fetch, system


def _submit(assessment: dict, rec: dict, decision: str, comment: str, analyst: str) -> None:
    if not (analyst or "").strip():
        st.session_state["rv-flash"] = ("error", "Decision not recorded: enter your analyst name first, so the "
                                        "audit log records who decided.")
        return
    payload = {
        "assessment_id": assessment["message_id"],
        "recommendation_index": rec["index"],
        "incident_version": assessment["incident_version"],
        "decision": decision,
        "comment": comment,
        "analyst": analyst,
    }
    try:
        status, review = client().post("/api/reviews", payload)
    except ApiError as exc:
        st.session_state["rv-flash"] = ("error", f"Decision not recorded: {exc.detail}")
        return
    if status == 201:
        msg = (f"Recorded: {decision} for {review['recommendation_ref']} at {theme.fmt_ts(review['reviewed_at'])}. "
               "No action was executed.")
    else:
        msg = f"This decision was already recorded for {review['recommendation_ref']}; nothing changed."
    st.session_state["rv-flash"] = ("success", msg)


def _recommendation(assessment: dict, rec: dict, analyst: str) -> None:
    key = f"{assessment['message_id']}-{rec['index']}"
    with st.container(border=True):
        c1, c2 = st.columns([4, 1.4])
        with c1:
            theme.html_block(
                f"<div class='sx-rec-action'>{rec['index'] + 1}. {theme.esc(rec['action'])}</div>"
                f"<div class='sx-rec-reason'>Justification: {theme.esc(rec['reason'])}</div>"
                + (theme.chip(rec["technique_id"]) if rec.get("technique_id") else "")
                + theme.chip(rec["recommendation_ref"])
            )
        with c2:
            decided = bool(rec["review"])
            theme.html_block(theme.decision_badge(rec["review_decision"])
                             + ("" if decided else theme.badge("Needs human approval", "#94A3B8")))
            if decided:
                r = rec["review"]
                theme.html_block(f"<div class='sx-muted'>{theme.esc(theme.fmt_ts(r['reviewed_at']))}"
                                 f"{' · ' + theme.esc(r['analyst']) if r['analyst'] else ''}</div>"
                                 + (f"<div class='sx-muted'>“{theme.esc(r['comment'])}”</div>" if r.get("comment") else ""))
        with st.form(f"rv-form-{key}", clear_on_submit=True, border=False):
            comment = st.text_area("Analyst comment (optional)", key=f"rv-comment-{key}", height=70,
                                   max_chars=2000, placeholder="Why you approve or reject this advice")
            b1, b2, _ = st.columns([1.3, 1.3, 3.4])
            decision = (rec["review"] or {}).get("decision")
            approve = b1.form_submit_button("Change to approve" if decision == "rejected" else "Approve",
                                            type="primary", disabled=decision == "approved" or not can("analyst"))
            reject = b2.form_submit_button("Change to reject" if decision == "approved" else "Reject",
                                           disabled=decision == "rejected" or not can("analyst"))
        if approve or reject:
            _submit(assessment, rec, "approved" if approve else "rejected", comment, analyst)
            st.rerun()


def render(incident_id: str | None = None, embedded: bool = False) -> None:
    """All assessments, or (incident_id given) one incident's review inside the incident workspace."""
    sys_info = system()
    if not embedded:
        theme.header("Human Review",
                     "Approve or reject each defensive recommendation. A decision is only recorded; "
                     "SentinelAI never carries out an action.")
        theme.demo_banner(sys_info)
    if flash := st.session_state.pop("rv-flash", None):
        (st.success if flash[0] == "success" else st.error)(flash[1])

    c1, c2 = st.columns([2, 3])
    with c1:
        analyst = analyst_input("rv-analyst")
    assessments = [a for a in fetch("/api/assessments", current_only="true", max_refs=30)["items"] if a["recommendations"]
                   and (incident_id is None or a["incident_id"] == incident_id)]
    if not assessments:
        theme.empty("No current assessment has recommendations to review.")
    else:
        order = {s: i for i, s in enumerate(theme.SEVERITY_ORDER)}
        assessments.sort(key=lambda a: (order.get(a["severity"], 9), a["incident_id"]))
        ids = [a["message_id"] for a in assessments]
        if st.session_state.get("review_assessment") not in ids:
            st.session_state["review_assessment"] = ids[0]
        with c2:
            pick = st.selectbox(
                "Assessment", ids, key="review_assessment",
                format_func=lambda i: next(f"{a['incident_id']} · {a['severity']} · {i} · "
                                           f"{a['review_summary']['pending']} pending"
                                           for a in assessments if a["message_id"] == i))
        a = next(x for x in assessments if x["message_id"] == pick)

        with st.container(border=True):
            rs = a["review_summary"]
            theme.html_block(
                f"<b>{theme.esc(a['incident_id'])}</b> <span class='sx-muted'>· incident version "
                f"{a['incident_version']} (latest) · assessment {theme.esc(a['message_id'])}</span><br>"
                + theme.severity_badge(a["severity"])
                + theme.badge(f"Policy: {a['policy_rule_id']}", "#38BDF8")
                + theme.badge(f"{rs['pending']} pending · {rs['approved']} approved · {rs['rejected']} rejected",
                              "#FBBF24")
            )
            theme.html_block("<div class='sx-muted' style='margin-top:.35rem'>Severity reasons: "
                             + theme.esc(" · ".join(a["severity_reasons"])) + "</div>"
                             + "<div style='margin-top:.35rem'>"
                             + "".join(theme.chip(r) for r in a["evidence_refs"])
                             + (f" <span class='sx-muted'>… and {a['evidence_refs_total'] - len(a['evidence_refs']):,} more</span>"
                                if a["evidence_refs_total"] > len(a["evidence_refs"]) else "") + "</div>")

            if not incident_id and st.button("Open the incident behind these recommendations", key="rv-open-inc"):
                nav.go("incidents", incident_id=a["incident_id"])

        for rec in a["recommendations"]:
            _recommendation(a, rec, analyst)

    theme.section("Decision history (audit log)")
    history = fetch("/api/reviews", incident_id=incident_id)["items"]
    if not history:
        theme.empty("No decisions recorded yet.")
        return
    st.dataframe(pd.DataFrame([{
        "Reviewed at (UTC)": theme.fmt_ts(r["reviewed_at"]),
        "Decision": r["decision"],
        "Recommendation": r["recommendation_ref"],
        "Action": r["recommendation_action"],
        "Incident": f"{r['incident_id']} v{r['incident_version']}",
        "Applies to latest version": "yes" if r["applies_to_latest_version"] else "no (outdated)",
        "Analyst": r["analyst"] or "-",
        "Comment": r["comment"] or "-",
        "Replaces": r["supersedes"] or "-",
        "Review ID": r["review_id"],
    } for r in reversed(history)]), hide_index=True)
