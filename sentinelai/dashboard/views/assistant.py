"""AI Analyst Assistant (RAG): a floating button on every page and a tab of each incident.

Questions go to the API of the selected mode only (POST /api/assistant/ask), so a Demo answer
can only cite demo fixtures and a Live answer only the live database. Every answer cites the
passages it rests on; claims are checked in code by the API and failed claims are withheld.
Without a language model the API returns the most relevant cited evidence instead.
"""
from __future__ import annotations

import streamlit as st

from sentinelai.dashboard import theme
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import client, current_mode

CLAIM_LABELS = {"observed_fact": ("Observed fact", "#E2E8F0"), "model_estimate": ("Model estimate", "#A78BFA"),
                "hypothesis": ("Hypothesis to check", "#EAB308"), "reference": ("ATT&CK / playbook reference", "#22D3EE")}
STATUS_TEXT = {"answered": ("Answered from stored evidence", "#22C55E"),
               "insufficient_evidence": ("Not in the evidence", "#94A3B8"),
               "llm_unavailable": ("No language model: evidence extracts", "#EAB308"),
               "refused": ("Question refused", "#EF4444")}
HISTORY = 5
ASK_TIMEOUT_S = 300


def assistant_status() -> tuple[dict | None, str | None]:
    """(status, error message)."""
    try:
        return client().get("/api/assistant/status"), None
    except ApiError as exc:
        return None, f"The assistant is not available: {exc.detail}"


def ask(question: str, incident_id: str | None) -> tuple[dict | None, str | None]:
    """(answer, error). Errors carry the API's reason (e.g. the evidence index could not be built)."""
    payload = {"question": question}
    if incident_id:
        payload["incident_id"] = incident_id
    try:
        # The first question after an API start may build the evidence index (embedding model on CPU).
        _, result = client().post("/api/assistant/ask", payload, timeout=ASK_TIMEOUT_S)
        return result, None
    except ApiError as exc:
        if exc.status is None:
            if "Timeout" in exc.detail:
                return None, ("The assistant did not answer in time: the API is probably still building the evidence "
                              "index. Ask again in a minute.")
            return None, f"The assistant could not answer: the API is not reachable ({exc.detail})"
        return None, f"The assistant could not answer: {exc.detail}"


def _plain(text: str) -> str:
    """Escaped passage text; Markdown backticks are dropped (inside them escaped < > would show as &lt; &gt;)."""
    return theme.esc((text or "").replace("`", ""))


def render_result(result: dict, compact: bool = False) -> None:
    label, color = STATUS_TEXT.get(result["status"], (result["status"], "#94A3B8"))
    with st.container(border=True):
        badges = theme.badge(label, color)
        if not compact:
            badges += theme.badge(f"Model: {result['model']}", "#3B82F6")
            retrieval = result.get("retrieval") or {}
            badges += theme.badge(f"Retrieval: {retrieval.get('embeddings', 'unknown')} + evidence graph", "#94A3B8")
        theme.html_block(badges)
        st.markdown(result["answer"])
        for claim in result["claims"]:
            text, ccolor = CLAIM_LABELS.get(claim["kind"], (claim["kind"], "#94A3B8"))
            if claim["citations"] and all(c["doc_id"].startswith("project:") for c in claim["citations"]):
                text, ccolor = "Project documentation", "#94A3B8"
            theme.html_block(theme.badge(text, ccolor) + f"<span class='sx-tl-text'>{_plain(claim['text'])}</span> "
                             + "".join(theme.chip(f"{c['label']} · {c['doc_id']}") for c in claim["citations"]))
        for warning in result["warnings"]:
            st.caption("⚠ " + warning)
        if result["rejected_claims"]:
            with st.expander(f"{len(result['rejected_claims'])} claim(s) withheld by the verifier"):
                for r in result["rejected_claims"]:
                    theme.html_block(f"<div class='sx-tl-text'>• {theme.esc(r['text'])}<br>"
                                     f"<span class='sx-muted'>{theme.esc(r['reason'])}</span></div>")
    with st.expander(f"Retrieved evidence ({len(result['sources'])} passages)"):
        for src in result["sources"]:
            how = " + ".join(src["via"])
            path = (" · path: " + " → ".join(src["graph_path"])) if src["graph_path"] else ""
            theme.html_block(f"<b>{src['label']}</b> {theme.badge(src['kind'], '#94A3B8')}"
                             f"<span class='sx-muted'>via {theme.esc(how)}{theme.esc(path)}</span>"
                             + (theme.badge("instruction-like text removed", "#EF4444") if src["screened"] else "")
                             + f"<div class='sx-tl-text'>{_plain(src['text'] if not compact else src['text'][:500])}</div>"
                             + "".join(theme.chip(r) for r in src["refs"][:5]))


def _side_ask(mode: str, incident_id: str | None, scope_name: str) -> None:
    """Button callback: ask, keep the answer in this mode's history, clear the question box."""
    question = (st.session_state.get(f"side-ask-q-{mode}") or "").strip()
    if not question:
        return
    result, error = ask(question, incident_id)
    history = st.session_state.setdefault(f"_g_chat_{mode}", [])
    history.insert(0, {"question": question, "scope": scope_name, "result": result, "error": error})
    del history[HISTORY:]
    st.session_state[f"side-ask-q-{mode}"] = ""


EXAMPLES = ("What happened in this session?", "Why is the severity what it is?", "What should I check next?",
            "How does the Response Agent decide to block?")


def _install_note() -> None:
    theme.banner("The chatbot's packages are not installed in the Python that runs SentinelAI. Close SentinelAI, start "
                 "Start-SentinelAI.bat again and answer Y when it offers to install the chatbot.", "info")


def page() -> None:
    """The assistant as a page of its own, like a chat. Same questions, checks and history as the floating panel."""
    mode = current_mode() or "demo"
    key = f"_g_chat_{mode}"
    theme.header("Ask SentinelAI", "Answers come from the stored evidence of this mode and name their sources. "
                                   "The assistant cannot change anything.")
    status, error = assistant_status()
    if error:
        theme.banner(error, "error")
        return
    if not status["installed"]:
        _install_note()
        return
    if not status["llm_configured"]:
        st.caption("No language model is connected, so you get the most relevant evidence instead of written answers. "
                   "To change that, put a free GROQ_API_KEY from console.groq.com into the file .env and restart.")
    incident, about = st.session_state.get("_keep_incident_id"), None
    if incident:
        about = st.radio("About", ["general", "incident"], horizontal=True, key=f"ask-scope-{mode}", format_func={
            "general": "Everything in this session", "incident": f"Selected incident ({incident})"}.get)
    history = st.session_state.setdefault(key, [])
    question = st.chat_input("Ask about alerts, incidents, blocks or how SentinelAI works", max_chars=500)
    if not history and not question:
        for i, text in enumerate(EXAMPLES):
            if st.button(text, key=f"ask-example-{i}"):
                question = text
    if question:
        with st.chat_message("user", avatar=":material/person:"):
            st.markdown(_plain(question))
        with st.spinner("Searching the evidence" if status["index_built"] else
                        "Preparing the evidence index. The first question can take a minute"):
            result, problem = ask(question, incident if about == "incident" else None)
        history.insert(0, {"question": question, "scope": about or "general", "result": result, "error": problem})
        del history[HISTORY:]
        st.rerun()
    for item in reversed(history):                       # the newest answer is next to the question box
        with st.chat_message("user", avatar=":material/person:"):
            st.markdown(_plain(item["question"]))
        with st.chat_message("assistant", avatar=":material/shield:"):
            if item["error"]:
                theme.banner(item["error"], "error")
            else:
                render_result(item["result"])
    if history and st.button("Clear answers", key=f"ask-clear-{mode}"):
        st.session_state[key] = []
        st.rerun()


def floating_panel() -> None:
    """The assistant as a round button in the bottom-right corner; the panel opens above it."""
    with st.container(key="assistant-fab"):
        with st.popover("Ask SentinelAI", icon=":material/forum:"):
            _panel()


def _panel() -> None:
    mode = current_mode() or "demo"
    history_key = f"_g_chat_{mode}"            # one history per mode: never mixed
    theme.html_block('<div class="sx-side-title">AI Analyst Assistant</div>'
                     '<div class="sx-side-note">Answers cite stored evidence. It cannot change anything.</div>')
    status, error = assistant_status()
    if error:
        st.caption(error)
        return
    if not status["installed"]:
        _install_note()
        return
    if not status["llm_configured"]:
        st.caption("Shows the most relevant evidence. How to turn on written answers is on the Ask SentinelAI page.")
    incident = st.session_state.get("_keep_incident_id")
    scopes = (["incident", "general"] if incident else ["general"])
    names = {"incident": f"Selected incident ({incident})", "general": "Everything in this session"}
    scope = st.radio("About", scopes, format_func=names.get, key=f"side-ask-scope-{mode}")
    st.text_area("Question", max_chars=500, height=80, key=f"side-ask-q-{mode}",
                 placeholder="Why is the severity what it is?")
    st.button("Ask", key=f"side-ask-go-{mode}", type="primary", use_container_width=True,
              on_click=_side_ask, args=(mode, incident if scope == "incident" else None, names[scope]))
    if not status["index_built"] and not st.session_state.get(history_key):
        st.caption("The first question prepares the evidence index and can take a minute.")
    for item in st.session_state.get(history_key, []):
        theme.html_block(f"<div class='sx-chat-q'>Q: {theme.esc(item['question'])}</div>"
                         f"<div class='sx-side-note'>{theme.esc(item['scope'])}</div>")
        if item["error"]:
            theme.banner(item["error"], "error")
        else:
            render_result(item["result"], compact=True)
    if st.session_state.get(history_key) and st.button("Clear answers", key=f"side-ask-clear-{mode}"):
        st.session_state[history_key] = []
        st.rerun()
