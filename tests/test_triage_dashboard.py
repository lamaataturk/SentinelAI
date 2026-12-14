"""The dashboard renders triage and host-context explanations from a real agent run (API over HTTP)."""
from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from streamlit.testing.v1 import AppTest

from sentinelai.investigation.triage import IncidentTriage
from sentinelai.platform.api import create_app
from sentinelai.platform.config import Settings
from sentinelai.platform.metadata import set_meta
from sentinelai.platform.orchestrator import Orchestrator
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.response.response_agent import ResponseAgent

FIX = Path(__file__).resolve().parents[1] / "fixtures"
CONFIG = {"calibrated_on": ["test"], "curves": {"with_rule": {"x": [0, 1], "y": [0.0, 1.0]},
                                                "without_rule": {"x": [0, 1], "y": [0.0, 0.5]}}}


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def triaged_api(tmp_path, monkeypatch):
    db = tmp_path / "run.db"
    memory = SharedMemory(str(db))
    alerts = json.loads((FIX / "alerts.json").read_text())
    alerts[0] = dict(alerts[0], context={"score": 0.81, "threshold": 0.35, "model": "sentinelai-context-1.0:test",
                                         "factors": [{"feature": "host_prior_suspicious_15m",
                                                      "description": "suspicious-scored flows from this host",
                                                      "value": 12.0, "effect": 0.31}]})
    memory.write_many(alerts)
    memory.write_many(json.loads((FIX / "incident_updates.json").read_text()))
    set_meta(db, "data_source", "agents")
    Orchestrator(memory, None, ResponseAgent(triage=IncidentTriage(CONFIG), risk=True), None).run_once()
    port = _port()
    settings = Settings(mode="live", db_path=db, reports_dir=tmp_path / "r", flows_csv=None)
    server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    url = f"http://127.0.0.1:{port}"
    monkeypatch.setenv("SENTINELAI_API_URL", url)
    yield url, alerts[0]["message_id"]
    server.should_exit = True
    thread.join(timeout=5)


def _script(page: str, url: str, alert_id: str):
    import streamlit as st

    from sentinelai.dashboard import theme
    from sentinelai.dashboard.client import ApiClient
    from sentinelai.dashboard.views import alerts, incidents

    theme.apply()
    st.session_state["api_client"] = ApiClient(url)
    if page == "alert":
        alerts.alert_detail(alert_id)
    else:
        incidents.render()


def _render(page, url, alert_id, step=None) -> str:
    at = AppTest.from_function(_script, args=(page, url, alert_id), default_timeout=30)
    at.run()
    if step:
        at.radio(key="inc-step").set_value(step).run()
    assert not at.exception, [e.value for e in at.exception]
    return " ".join(m.value for m in at.markdown) + " ".join(c.value for c in at.caption) + " ".join(
        str(s.options) for s in at.selectbox)


def test_incident_page_shows_triage_without_changing_severity(triaged_api):
    url, alert_id = triaged_api
    text = _render("incidents", url, alert_id, step="Assessment")
    assert "Triage priority P" in text and "does not change the severity" in text
    assert "· P" in text                       # the incident picker shows the queue priority
    assert "Evidence confidence:" in text and "never as low risk" in text


def test_alert_detail_explains_the_context_score(triaged_api):
    url, alert_id = triaged_api
    text = _render("alert", url, alert_id)
    assert "Host context (second stage)" in text and "Context score: 0.81" in text
    assert "suspicious-scored flows from this host" in text


def test_ask_sentinelai_view_answers_with_cited_evidence(triaged_api, monkeypatch, tmp_path):
    pytest.importorskip("langchain_chroma")
    monkeypatch.setenv("SENTINELAI_EMBEDDINGS", "tfidf")
    monkeypatch.setenv("SENTINELAI_ASSISTANT_INDEX", str(tmp_path / "index"))
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    url, alert_id = triaged_api
    at = AppTest.from_function(_script, args=("incidents", url, alert_id), default_timeout=60)
    at.run()
    at.radio(key="inc-step").set_value("Ask SentinelAI").run()
    at.text_input[0].input("Which hosts are involved?").run()
    next(b for b in at.button if b.key.startswith("ask-go-")).click().run()
    assert not at.exception, [e.value for e in at.exception]
    text = " ".join(m.value for m in at.markdown) + " ".join(c.value for c in at.caption)
    assert "No language model: evidence extracts" in text and "Retrieved evidence" in " ".join(e.label for e in at.expander)
