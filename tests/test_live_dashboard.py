"""Dashboard pages for the live features (Live Feed, Containment, Adaptive Rules, Timing),
rendered with Streamlit's AppTest against a running API on a temporary demo database."""
import json
import socket
import sqlite3
import threading
import time
from contextlib import closing

import pytest
import requests
import uvicorn
from streamlit.testing.v1 import AppTest

from sentinelai.detection.adaptive import ThresholdStore
from sentinelai.platform.api import create_app
from sentinelai.platform.metadata import set_meta
from sentinelai.response.lab_firewall import SCHEMA


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def live_api(demo_settings, monkeypatch):
    store = ThresholdStore(demo_settings.db_path)
    store.initialize("fixture-net", {"R-MANY-PORTS-5MIN": 10, "R-DNS-VOLUME-HIGH": 1000,
                                     "R-DNS-LARGE-QUERY": 450}, "tuned")
    store.write_version("fixture-net", [{"rule_id": "R-DNS-LARGE-QUERY", "old": 450.0, "new": 405.0,
                                         "source": "baseline", "reason": "baseline test"}], "2026-01-10T09:00:00.000Z")
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(demo_settings), host="127.0.0.1", port=port,
                                           log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    url = f"http://127.0.0.1:{port}"
    monkeypatch.setenv("SENTINELAI_API_URL", url)
    yield url
    server.should_exit = True
    thread.join(timeout=5)


def _page_script(page: str, url: str):
    import streamlit as st

    from sentinelai.dashboard import theme
    from sentinelai.dashboard.client import ApiClient
    from sentinelai.dashboard.views import containment, live, overview, rules, timing

    theme.apply()
    st.session_state["api_client"] = ApiClient(url)
    {"live": live, "containment": containment, "rules": rules, "timing": timing, "overview": overview}[page].render()


def _page(page, url) -> AppTest:
    at = AppTest.from_function(_page_script, args=(page, url), default_timeout=30)
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def _text(at) -> str:
    return " ".join(m.value for m in at.markdown) + " ".join(c.value for c in at.caption)


@pytest.mark.parametrize("page, expected", [
    ("live", ["Live Feed", "not packet capture", "No live replay has written", "IncidentUpdate"]),
    ("containment", ["Containment", "SIMULATED", "block_ip", "203.0.113.66", "undone", "Mock firewall"]),
    ("rules", ["Adaptive Rules", "version 2", "R-DNS-LARGE-QUERY", "Versioned change log"]),
    ("timing", ["Timing", "No stage timings in this database"]),
])
def test_live_pages_render(live_api, page, expected):
    text = _text(_page(page, live_api))
    for snippet in expected:
        assert snippet in text, f"{page}: {snippet!r} missing"


def test_live_feed_does_not_call_a_real_capture_a_replay(live_api, demo_settings):
    status = {"state": "running", "network": "lab", "speed": 1.0, "source_kind": "capture", "flows_total": 31,
              "flows_processed": 31, "alerts_written": 21, "threshold_changes": 0, "replay_clock": None,
              "first_event": None, "last_event": None, "flows_per_s": 2.0, "max_replay_lag_s": 0.4,
              "dispatcher_errors": 0, "updated_at": "2026-12-25T13:00:00Z", "note": "Real packets from interface x."}
    set_meta(demo_settings.db_path, "live_status", json.dumps(status))
    text = _text(_page("live", live_api))
    assert "Capture running" in text and "**31** flows captured" in text
    assert "Real packets from interface x." in text and "not packet capture" not in text
    assert "Longest wait for a flow" in text and "replayed" not in text


def test_live_feed_lists_the_newest_alerts(live_api):
    at = _page("live", live_api)
    table = at.dataframe[0].value
    assert table["alert_id"].iloc[0] == "alert-0011" and len(table) == 11


def test_overview_says_when_the_real_firewall_was_changed(live_api, demo_settings):
    text = _text(_page("overview", live_api))
    assert "no real firewall, host or network is changed" in text
    with closing(sqlite3.connect(demo_settings.db_path)) as conn, conn:
        conn.execute(SCHEMA)
        conn.execute("INSERT INTO lab_firewall (ip, event, detail, at) VALUES (?, ?, ?, ?)",
                     ("192.168.1.4", "blocked", "test", "2026-12-29T12:33:57.000Z"))
    text = _text(_page("overview", live_api))
    assert "copied to the capture laptop's own firewall" in text.replace("&#x27;", "'")
    assert "no real firewall, host or network is changed" not in text


def test_activity_tab_opens_before_the_first_alert():
    def script():
        from sentinelai.dashboard.views import alerts
        alerts._activity({"alert_activity": {"items": []}},
                         {"score_histogram": [], "top_sources": [], "top_targets": []})
    at = AppTest.from_function(script, default_timeout=30).run()
    assert not at.exception, [e.value for e in at.exception]
    assert _text(at).count("No alerts yet.") == 2


def test_undo_without_an_analyst_name_is_refused(live_api):
    at = _page("containment", live_api)
    undo = next(b for b in at.button if b.label == "Undo" and "ct-undo-" in b.key)
    action_id = undo.key.replace("ct-undo-", "")
    undo.click().run()
    assert not at.exception
    items = requests.get(f"{live_api}/api/containment", timeout=5).json()["items"]
    assert next(i for i in items if i["action_id"] == action_id)["status"] != "undone"


def test_undo_button_reverts_on_the_simulated_layer(live_api):
    at = _page("containment", live_api)
    at.text_input(key="ct-analyst").input("test analyst").run()
    undo = next(b for b in at.button if b.label == "Undo" and "ct-undo-" in b.key)
    action_id = undo.key.replace("ct-undo-", "")
    undo.click().run()
    assert not at.exception
    items = requests.get(f"{live_api}/api/containment", timeout=5).json()["items"]
    state = next(i for i in items if i["action_id"] == action_id)
    assert state["status"] == "undone"
    assert state["history"][-1]["analyst"] == "test analyst"


def test_reset_button_restores_the_tuned_thresholds(live_api):
    at = _page("rules", live_api)
    reset = next(b for b in at.button if "Reset to the tuned" in b.label)
    reset.click().run()
    assert not at.exception
    body = requests.get(f"{live_api}/api/rules", timeout=5).json()["networks"][0]
    assert body["version"] == 3 and body["thresholds"]["R-DNS-LARGE-QUERY"] == 450.0


def test_review_form_explains_fixture_incidents_cannot_be_re_rated(live_api):
    at = _page("containment", live_api)
    at.selectbox(key="ct-incident").set_value("inc-0001").run()
    assert not at.exception
    text = _text(at)
    assert "Raise the severity with reviewed evidence" in text and "cannot be re-investigated" in text


def test_evaluation_shows_fusion_training_results_and_roc():
    def script():
        from sentinelai.dashboard.views.alerts import _fusion_and_curves

        scores = {"precision": 0.5, "recall": 0.5, "f1": 0.5, "f2": 0.5, "f1_weighted": 0.5, "false_positive_rate": 0.1,
                  "tp": 1, "fp": 1, "fn": 1, "tn": 9}
        _fusion_and_curves({
            "train_validation_test": [{"model": "deployed", "split": "test (unseen)", "network": "ALL TEST", **scores}],
            "roc_points": [{"model": "Random Forest", "scope": "ALL TEST", "fpr": x, "tpr": x} for x in (0.0, 1.0)],
            "auc": [{"model": "Random Forest", "scope": "ALL TEST", "roc_auc": 0.9786}],
            "fusion_selection": [{"method": "OR", "russellmitchell": 0.3, "shaw": 0.6, "santos": 0.4, "mean_f1": 0.4,
                                  "mean_precision": 0.4, "mean_recall": 0.6}],
            "fusion_test": [{"method": "OR", "network": "ALL TEST", **scores}]})
        _fusion_and_curves({})                      # nothing evaluated yet: nothing shown, no error

    at = AppTest.from_function(script, default_timeout=30)
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    assert len(at.dataframe) == 3 and "area under the curve 0.979" in _text(at)


@pytest.mark.parametrize("rows", [[], None, [{"ip": None, "alerts": 3}, {"alerts": 1}, {"ip": "10.0.0.1", "alerts": "x"}, "bad"],
                                  [{"ip": "10.0.0.1", "alerts": 2}]])
def test_hosts_chart_has_explicit_types_for_empty_and_broken_rows(rows):
    """Altair raised "Unable to determine data type for the field ip" on an empty live session."""
    from sentinelai.dashboard.views.alerts import _hosts_chart, _score_chart
    spec = _hosts_chart(rows, "Alerts").to_dict()
    assert {t["field"]: t["type"] for t in spec["encoding"]["tooltip"]} == {"ip": "nominal", "alerts": "quantitative"}
    assert _score_chart([]).to_dict()


def test_a_flow_rate_of_zero_is_shown_as_zero(live_api, demo_settings):
    status = {"state": "running", "network": "lab", "speed": 1.0, "source_kind": "capture", "flows_total": 0,
              "flows_processed": 0, "alerts_written": 0, "flows_per_s": 0.0, "updated_at": "2026-12-25T13:00:00Z", "note": ""}
    set_meta(demo_settings.db_path, "live_status", json.dumps(status))
    at = _page("live", live_api)
    metric = next(m.value for m in at.markdown if "Flows per second" in m.value)
    assert "not available" not in metric


def test_one_page_run_asks_for_the_same_data_once(live_api, monkeypatch):
    from sentinelai.dashboard.client import ApiClient
    client, calls = ApiClient(live_api), []
    original = client._call
    monkeypatch.setattr(client, "_call", lambda m, p, **k: calls.append((m, p)) or original(m, p, **k))
    first = client.get("/api/system")
    first["mode"] = "changed by a view"
    assert client.get("/api/system")["mode"] == "demo" and len(calls) == 1
    client.get("/api/system", fresh=True)
    assert len(calls) == 2
