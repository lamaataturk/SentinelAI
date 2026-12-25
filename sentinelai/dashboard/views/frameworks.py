"""Page 4: MITRE ATT&CK candidate techniques and Cyber Kill Chain stage hypotheses."""
from __future__ import annotations

import streamlit as st

from sentinelai.dashboard import theme
from sentinelai.dashboard.views.common import fetch, incident_picker, system


MAX_EVIDENCE = 30    # references listed per technique or stage; every reference is still checked


def _more(item: dict) -> str:
    """'… and N more (all checked: resolved 51,000)' when a list was shortened."""
    more = item.get("evidence_total", len(item["evidence"])) - len(item["evidence"])
    if more <= 0:
        return ""
    status = ", ".join(f"{k.replace('_', ' ')} {v:,}" for k, v in item.get("evidence_status", {}).items())
    return f" <span class='sx-muted'>… and {more:,} more (all checked: {theme.esc(status)})</span>"


def _attack_link(url) -> str:
    """Link to the technique's ATT&CK page. Only https addresses are shown."""
    if not isinstance(url, str) or not url.startswith("https://"):
        return ""
    return (f" <a href='{theme.esc(url)}' target='_blank' rel='noopener noreferrer' "
            "style='font-size:.75rem'>ATT&amp;CK page ↗</a>")


def _kill_chain(stages: list[dict]) -> str:
    cells = []
    for s in stages:
        color = theme.SUPPORT_COLORS.get(s["support"], "#1E293B")
        filled = s["support"] in ("strong", "weak")
        background = f"{color}22" if filled else "rgba(17,26,46,.6)"
        border = f"{color}" if filled else "#22314F"
        label = {"strong": "Strongly supported", "weak": "Weakly supported",
                 "unmapped": "Unknown (unmapped)", "no_hypothesis": "Not observed"}[s["support"]]
        if s["support"] == "strong" and s.get("reviewed_evidence"):
            label = "Strong · analyst-reviewed evidence"
        cells.append(
            f"<div class='sx-kc-stage' style='background:{background};border-color:{border}'>"
            f"<div class='sx-kc-order'>Stage {theme.esc(s['order'] or '')}</div>"
            f"<div class='sx-kc-name'>{theme.esc(s['name'])}</div>"
            f"<div style='color:{color if filled else '#64748B'};font-size:.74rem;font-weight:600'>"
            f"{theme.esc(label)}</div>"
            f"<div class='sx-muted' style='font-size:.7rem;margin-top:.25rem'>"
            f"{s.get('evidence_total', len(s['evidence'])):,} evidence ref(s)</div></div>"
        )
    return f"<div class='sx-kc'>{''.join(cells)}</div>"


def render(incident_id: str | None = None, embedded: bool = False) -> None:
    """Whole page, or (incident_id given) the frameworks view of that incident inside the incident workspace."""
    sys_info = system()
    if not embedded:
        theme.header("MITRE ATT&CK & Cyber Kill Chain",
                     "Possible techniques and attack stages, with the evidence behind each one.")
        theme.demo_banner(sys_info)

    if incident_id is None:
        incidents = fetch("/api/incidents")["items"]
        if not incidents:
            theme.empty("No incidents stored yet.")
            return
        incident_id = incident_picker(incidents)
    fw = fetch(f"/api/incidents/{incident_id}/frameworks", max_evidence=MAX_EVIDENCE)
    st.caption("Nothing on this page is confirmed. Only an analyst can confirm a finding after "
               "reviewing the evidence.")

    theme.section(f"Cyber Kill Chain · {incident_id} v{fw['version']}")
    theme.html_block(_kill_chain(fw["kill_chain"]))
    missing = [s["name"] for s in fw["kill_chain"] if s["support"] in ("no_hypothesis", "unmapped")]
    if missing:
        st.caption("Stages without a supported hypothesis: " + ", ".join(missing)
                   + ". No hypothesis means no evidence was mapped to the stage. It does not show the stage "
                     "did not happen.")
    with st.expander("Evidence for each stage"):
        for s in fw["kill_chain"]:
            if not s["evidence"]:
                continue
            theme.html_block(f"<b>{theme.esc(s['name'])}</b> {theme.support_badge(s['support'])}<br>"
                             + "".join(theme.ref_chip(e) for e in s["evidence"]) + _more(s))

    theme.section("Candidate ATT&CK techniques")
    if not fw["techniques"]:
        theme.empty("The Investigation Agent recorded no candidate technique for this incident.")
    strong = [t for t in fw["techniques"] if t["support"] == "strong"]
    weak = [t for t in fw["techniques"] if t["support"] != "strong"]
    for group, title in ((strong, "Strong support"), (weak, "Weak support or unmapped")):
        if not group:
            continue
        st.markdown(f"**{title}**")
        cols = st.columns(2)
        for n, t in enumerate(group):
            with cols[n % 2]:
                with st.container(border=True):
                    link = _attack_link(t.get("reference_url"))
                    stages = ", ".join(s.replace("_", " ").title() for s in t["possible_stages"]) or "none listed"
                    theme.html_block(
                        f"<div class='sx-rec-action'>Possible {theme.esc(t['technique_id'])} · "
                        f"{theme.esc(t['name'])}{link}</div>"
                        + theme.support_badge(t["support"])
                        + (theme.badge("analyst-reviewed evidence", theme.SUPPORT_COLORS["reviewed"])
                           if t.get("reviewed_evidence") else "")
                        + theme.badge(f"{t.get('evidence_total', len(t['evidence'])):,} evidence reference(s)",
                                      "#475569")
                        + "".join(theme.badge(f"Tactic: {x}", "#818CF8") for x in t["tactics"])
                        + f"<div class='sx-muted' style='margin:.3rem 0'>Kill Chain stages this technique may "
                          f"point to (O-1 knowledge base): {theme.esc(stages)}</div>"
                        + "".join(theme.ref_chip(e) for e in t["evidence"]) + _more(t)
                        + ("" if t["in_knowledge_base"] else
                           "<div class='sx-muted'>Not in the O-1 knowledge base.</div>")
                    )
    st.caption(fw["note"])

    theme.section("Evidence status legend")
    theme.html_block("".join(theme.badge(label, color) for color, label in theme.REF_STATUS.values()))
