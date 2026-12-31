"""Live Monitor read model, sessions, capture control and evidence, with real agents on synthetic packets.
Nothing here opens a network card or a firewall: packets are a list and the rules are a fake."""
import json
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]

import capture_helper  # noqa: E402
from sentinelai.detection.stream import StreamingDetectionAgent  # noqa: E402
from sentinelai.investigation import InvestigationAgent  # noqa: E402
from sentinelai.platform import monitor  # noqa: E402
from sentinelai.platform.api import create_app  # noqa: E402
from sentinelai.platform.auth import AuthStore  # noqa: E402
from sentinelai.platform.capture_control import ControlError, ControlStore, SingleInstance, check_start  # noqa: E402
from sentinelai.platform.config import Settings  # noqa: E402
from sentinelai.platform.explain import explain_incident  # noqa: E402
from sentinelai.platform.live import EventDispatcher  # noqa: E402
from sentinelai.platform.live_store import LiveFlowStore, query_flows  # noqa: E402
from sentinelai.platform.metadata import set_meta  # noqa: E402
from sentinelai.platform.service import PlatformService  # noqa: E402
from sentinelai.platform.sessions import LiveService, SessionRegistry, capture_state  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.platform.timing import TimedMemory, TimingStore  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.response.containment import ContainmentEngine, LiveBlock, analyst_decision  # noqa: E402
from sentinelai.response.enforcement import SimulatedEnforcement  # noqa: E402
from sentinelai.response.lab_firewall import LabFirewall, firewall_state, record_removed  # noqa: E402
from sentinelai.response.response_agent import ResponseAgent  # noqa: E402
from sentinelai.streaming.capture import CaptureSource, Packet, write_rules_only_bundle  # noqa: E402
from sentinelai.streaming.pipeline import LivePipeline  # noqa: E402
from test_lab_firewall import FakeRules  # noqa: E402

A, B = "192.168.43.10", "192.168.43.20"
IFACES = [{"name": "Wi-Fi", "ip": B, "description": ""}]


def dns(t, i, size=500, answered=True):
    query = [Packet(t, A, B, 40_000 + i, 53, "UDP", size)]
    return query + ([Packet(t + .01, B, A, 53, 40_000 + i, "UDP", size)] if answered else [])


def capture(runs, name="s1", packets=None, *, respond="firewall", state=None, approve=True):
    """One finished session, written by the same agents as run_capture.py. Its DNS evidence is weak, so the block is
    only proposed; approve=True lets the administrator approve it."""
    out = runs / name
    out.mkdir(parents=True)
    db = out / "sentinelai_live.db"
    base = SharedMemory(str(db)).initialize()
    set_meta(db, "data_source", "agents")
    timing = TimingStore(db)
    memory = TimedMemory(base, timing)
    source = CaptureSource(name, packets=packets if packets is not None else
                           [p for i in range(12) for p in dns(time.time() - 60 + i * .5, i)])
    live = LiveBlock(frozenset({A}), 5, real_firewall=respond == "firewall", model=False)
    dispatcher = EventDispatcher(memory, InvestigationAgent(), ResponseAgent(
        containment=ContainmentEngine(SimulatedEnforcement(db), live_block=live if respond != "watch" else None)),
        ReportingAgent(out / "reports", flow_ids=source.flow_ids), timing=timing)
    LivePipeline(source, StreamingDetectionAgent(write_rules_only_bundle(out / "rules.joblib"), memory, adaptive=False,
                                                 timing=timing), dispatcher, network=name, speed=1.0,
                 flow_store=LiveFlowStore(db), context={"interface": "Wi-Fi", "monitored_ip": B, "respond": respond}).run()
    assert dispatcher.errors == []
    for held in [m for m in base.read("ContainmentAction") if m["operation"] == "hold"] if approve else []:
        analyst_decision(base, SimulatedEnforcement(db), held["action_id"], "approve", analyst="lab.admin")
    if state:
        put_status(db, state=state, heartbeat=time.time())
    return db


def put_status(db, **changes):
    from sentinelai.platform.sessions import live_status
    set_meta(db, "live_status", json.dumps({**live_status(db), **changes}))


def service(db):
    return PlatformService(Settings.for_mode("live", db_path=db, reports_dir=db.parent / "reports"))


def install(db, rules=None):
    firewall = LabFirewall(db, {A}, rules or FakeRules(), say=lambda *a, **k: None)
    firewall.sync()
    return firewall


# ---------------------------------------------------------------------- evidence
def test_every_captured_flow_is_stored_scored_and_can_be_opened(tmp_path):
    db = capture(tmp_path, packets=[p for i in range(3) for p in dns(time.time() - 9 + i, i, 60)])      # no alert at all
    s = service(db)
    flows = query_flows(db)
    assert len(flows) == 3 and all(f["scored_at"] and f["flagged"] is False and f["answered"] for f in flows)
    assert s.flow_ids == {f["flow_id"] for f in flows}
    with TestClient(create_app(s.settings)) as client:
        body = client.get(f"/api/flows/{flows[1]['flow_id']}")
        assert body.status_code == 200 and body.json()["dst_port"] == 53
        assert client.get("/api/flows/f-s1-live-19990101T000000-0000001").status_code == 404      # nothing is invented
        assert client.get("/api/system").json()["warnings"] == []


def test_an_older_session_uses_the_flow_file_saved_next_to_it(tmp_path):
    folder = tmp_path / "old"
    folder.mkdir()
    db = folder / "sentinelai_live.db"
    SharedMemory(str(db)).initialize()
    (folder / "features_old.csv").write_text(
        "flow_id,network,start_ms,end_ms,src_ip,dst_ip,src_port,dst_port,bytes,packets,protocol_name\n"
        f"f-old-live-x-0000001,old,1000.0,1500.0,{A},{B},5,53,500,1,UDP\nbroken,line\n")
    s = service(db)
    assert s.flow_ids == {"f-old-live-x-0000001"}
    assert s.insights.flow("f-old-live-x-0000001")["rf_score"] is None        # a score nobody stored stays unknown


def test_flow_storage_problems_never_stop_the_capture(tmp_path):
    class Broken:
        def add(self, *_):
            raise OSError("disk")
        scored = add
    db = tmp_path / "x.db"
    memory = SharedMemory(str(db)).initialize()
    source = CaptureSource("n", packets=dns(time.time(), 1))
    detector = StreamingDetectionAgent(write_rules_only_bundle(tmp_path / "r.joblib"), memory, adaptive=False)
    pipeline = LivePipeline(source, detector, EventDispatcher(memory, None, None, None), flow_store=Broken())
    assert pipeline.run()["flows_processed"] == 1 and pipeline.flow_store_errors == 2


# ---------------------------------------------------------------------- the picture
def test_the_block_lifecycle_never_claims_more_than_was_recorded(tmp_path):
    s = service(capture(tmp_path, state="running"))
    db = s.settings.db_path
    [b] = monitor.blocks(s)
    assert b["status"] == "requested" and [x["state"] for x in b["steps"]] == ["done", "done", "waiting"]
    assert monitor.snapshot(s)["stats"]["blocked_real"] == 0
    rules = FakeRules()
    rules.code = 1
    failing = install(db, rules)
    [b] = monitor.blocks(s)
    assert b["status"] == "failed" and monitor.snapshot(s)["stats"]["blocked_real"] == 0
    rules.code = 0
    failing.sync()
    [b] = monitor.blocks(s)
    assert b["status"] == "installed" and b["install_s"] >= 0 and b["initiated_by"] == "response_agent"
    assert next(x for x in b["steps"] if x["key"] == "verified")["state"] == "not_measured"
    analyst_decision(s.memory, SimulatedEnforcement(db), b["action_id"], "undo", "lab.admin")
    failing.sync()
    [b] = monitor.blocks(s)
    assert b["status"] == "removed" and b["undone_by"] == "lab.admin" and not b["can_undo"]


def test_a_simulated_block_is_never_shown_as_real(tmp_path):
    snap = monitor.snapshot(service(capture(tmp_path, respond="block")))
    assert snap["enforcement"]["kind"] == "simulated"
    assert snap["blocks"][0]["status"] == "simulated" and not snap["blocks"][0]["real"]
    assert snap["stats"]["blocked_real"] == 0 and snap["stats"]["blocked_simulated"] == 1


def test_a_capture_that_dies_with_a_rule_says_the_removal_is_not_confirmed(tmp_path):
    s = service(capture(tmp_path, state="running"))
    install(s.settings.db_path)
    put_status(s.settings.db_path, heartbeat=time.time() - 60)
    snap = monitor.snapshot(s)
    assert snap["capture"] == "disconnected" and snap["blocks"][0]["status"] == "unconfirmed"
    record_removed(s.settings.db_path, "the capture helper removed it")
    assert monitor.blocks(s)[0]["status"] == "removed" and firewall_state(s.settings.db_path)["blocked"] == []


@pytest.mark.parametrize("replies, expected", [(0, "verified"), (2, "not_effective")])
def test_enforcement_is_verified_only_from_unanswered_traffic(tmp_path, replies, expected):
    s = service(capture(tmp_path, state="running"))
    db = s.settings.db_path
    install(db)
    start = (time.time() + 2) * 1000
    after = [{"flow_id": f"f-s1-live-after-{i}", "network": "s1", "start_ms": start + i, "end_ms": start + i, "src_ip": A,
              "dst_ip": B, "src_port": i, "dst_port": 53, "bytes": 500, "packets": 1, "protocol_name": "UDP"} for i in range(5)]
    LiveFlowStore(db).add(after, {f["flow_id"]: n < replies for n, f in enumerate(after)})
    assert next(x for x in monitor.blocks(s)[0]["steps"] if x["key"] == "verified")["state"] == expected


def test_alerts_become_one_incident_and_events_are_sent_once(tmp_path):
    s = service(capture(tmp_path))
    first = monitor.snapshot(s, session="s1")
    assert first["stats"]["alerts"] == 11 and first["stats"]["incidents"] == 1 and first["initial"]
    assert first["agents"]["detection"]["evidence"][0].startswith("flow:")
    assert monitor.snapshot(s, first["cursor"], session="s1")["events"] == []
    install(s.settings.db_path)
    more = monitor.snapshot(s, first["cursor"], session="s1")
    assert [e["kind"] for e in more["events"]] == ["firewall"] and not more["initial"]
    assert monitor.snapshot(s, "other|1|1|1|1", session="s1")["initial"]          # another session starts over
    ids = [e["id"] for e in monitor.recording(s)["events"]]
    assert len(ids) == len(set(ids)) and {i[0] for i in ids} >= {"f", "m", "w"}


def test_timings_and_rates_come_from_the_records(tmp_path):
    snap = monitor.snapshot(service(capture(tmp_path)))
    assert snap["timings"]["scoring_to_alert"]["n"] == 11 and snap["timings"]["alert_to_decision"]["median"] >= 0
    assert snap["timings"]["decision_to_firewall"] is None                       # no rule was installed, so no time
    assert snap["stats"]["flow_rate"]["value"] == pytest.approx(12 / 5.5, abs=.02) and snap["stats"]["packets"] == 24
    assert monitor.flow_rate({"flows_per_s_now": 0.0}, [], "running")["value"] == 0.0      # zero is a value, not "unavailable"


def test_empty_and_quiet_sessions(tmp_path):
    empty = monitor.snapshot(service(tmp_path / "none" / "sentinelai_live.db"))
    assert empty["capture"] == "none" and empty["stats"]["alerts"] == 0 and empty["devices"] == [] and empty["events"] == []
    quiet = monitor.snapshot(service(capture(tmp_path, packets=[], state="running")))
    assert quiet["capture"] == "running" and quiet["stats"]["flows"] == 0 and quiet["blocks"] == []


def test_a_recorded_agent_error_is_shown_on_that_agent(tmp_path):
    db = capture(tmp_path)
    put_status(db, dispatcher_errors=1, dispatcher_last_error={"message_type": "ReportRequest", "error": "OSError: disk full"})
    agents = monitor.snapshot(service(db))["agents"]
    assert agents["reporting"]["error"] == "OSError: disk full" and agents["detection"]["error"] is None


def test_the_explanation_says_why_a_block_was_only_proposed(tmp_path):
    s = service(capture(tmp_path))
    install(s.settings.db_path)
    data = {x["key"]: x for x in explain_incident(s, s.list_incidents()["items"][0]["incident_id"])["sections"]}
    assert data["severity"]["answer"].startswith("The Response Agent rated it Low")
    assert "only proposed to the administrator" in data["response"]["answer"]
    assert "hypothesis with weak evidence" in data["technique"]["answer"]
    assert "no trained model" not in data["forest"]["answer"] or not data["forest"]["facts"]
    assert data["approval"]["answer"].startswith("Yes") and "real inbound rule" in data["changed"]["answer"]


def test_demo_data_is_labelled_synthetic(api):
    snap = api.get("/api/live/snapshot").json()
    assert snap["demonstration"] and snap["source"]["kind"] == "demo" and snap["enforcement"]["kind"] == "simulated"
    assert api.get("/api/capture").json()["available"] is False
    assert api.post("/api/capture/start", json={"interface": "Wi-Fi"}).status_code == 404
    assert api.post("/api/live/sessions/select", json={"name": "s1"}).status_code == 404
    for item in api.get("/api/incidents").json()["items"]:
        assert api.get(f"/api/incidents/{item['incident_id']}/explain").status_code == 200


# ---------------------------------------------------------------------- sessions
def live_settings(runs):
    return Settings.for_mode("live", db_path=runs / "none.db", runs_dir=runs)


def test_sessions_are_listed_opened_and_a_new_capture_is_followed(tmp_path):
    capture(tmp_path, "old")
    s = LiveService(live_settings(tmp_path), PlatformService)
    assert s.session_name == "old" and s.stats()["total_alerts"] == 11
    capture(tmp_path, "new", packets=dns(time.time(), 1, 60), state="running")
    s._last_look = 0
    s.refresh()
    assert s.session_name == "new" and s.stats()["total_alerts"] == 0             # nothing of the old run is mixed in
    s.select("old")
    s._last_look = 0
    s.refresh()
    assert s.session_name == "old" and s.pinned                                  # opened on purpose: it stays open
    assert s.select(None) == "new"
    for bad in ("../old", "a/b", "", "x" * 50):
        with pytest.raises((ValueError, LookupError)):
            s.select(bad)


def test_a_silent_capture_is_disconnected_not_running():
    now = 1000.0
    assert capture_state({"state": "running", "heartbeat": 999.0}, now) == "running"
    assert capture_state({"state": "running", "heartbeat": 990.0}, now) == "disconnected"
    assert capture_state({"state": "finished", "heartbeat": 1.0}, now) == "stopped" and capture_state(None) == "none"


# ---------------------------------------------------------------------- capture control
class Child:
    def __init__(self, session, iface, respond, only, rules_only, block_after, runs):
        self.session, self.iface, self.respond, self.only, self.started = session, iface, respond, only, 1.0
        self.process = type("P", (), {"returncode": None, "poll": lambda p: p.returncode})()

    def stop(self):
        self.process.returncode = 0

    def error(self):
        return "RuntimeError: no Npcap"


@pytest.fixture
def helper(tmp_path):
    cleared = []
    h = capture_helper.Helper(ControlStore(tmp_path / "control"), A, "firewall", runs=tmp_path / "runs", spawn=Child,
                              list_interfaces=lambda: IFACES, clear_rules=lambda: cleared.append(1), elevated=True)
    h.cleared = cleared
    h.tick()
    return h


def test_start_and_stop_through_the_helper(helper):
    store = helper.store
    store.request_start("lab.admin", "Wi-Fi", "talk", None, helper.registry)
    with pytest.raises(ControlError):                                            # one request at a time
        store.request_start("lab.admin", "Wi-Fi", "talk2", None, helper.registry)
    helper.tick()
    assert store.helper()["running"]["session"] == "talk" and helper.child.only == A and helper.child.respond == "firewall"
    with pytest.raises(ControlError) as twice:                                   # and one capture at a time
        store.request_start("lab.admin", "Wi-Fi", "talk2", None, helper.registry)
    assert twice.value.status == 409
    store.request_stop("lab.admin")
    helper.tick()
    helper.tick()
    assert store.helper()["running"] is None and store.last_request()["status"] == "done"


@pytest.mark.parametrize("iface, session, respond", [("Wi-Fi & calc.exe", "ok", "watch"), ("eth9", "ok", "watch"),
                                                     ("Wi-Fi", "../x", "watch"), ("Wi-Fi", "a b", "watch"),
                                                     ("Wi-Fi", "ok", "everything")])
def test_only_listed_choices_are_accepted(helper, iface, session, respond):
    with pytest.raises(ControlError):
        check_start(helper.state(), iface, session, respond)


def test_the_dashboard_cannot_raise_the_response_level_or_name_a_device(helper):
    helper.max_respond = "watch"
    helper.tick()
    with pytest.raises(ControlError) as refused:
        helper.store.request_start("x", "Wi-Fi", "s", "firewall", helper.registry)
    assert refused.value.status == 403
    # even a request written straight into the file is checked again, and has no field for an address
    helper.store._add("start", "x", "Wi-Fi", "s", "firewall")
    helper.tick()
    assert helper.child is None and helper.store.last_request()["status"] == "refused"


def test_a_crashed_capture_is_reported_and_its_rule_removed(helper):
    helper.store.request_start("lab.admin", "Wi-Fi", "talk", None, helper.registry)
    helper.tick()
    helper.child.process.returncode = 1
    helper.tick()
    state = helper.store.helper()
    assert helper.cleared == [1] and state["running"] is None and "no Npcap" in state["last_error"]


def test_no_helper_means_no_start_and_old_requests_are_not_run(tmp_path):
    store = ControlStore(tmp_path)
    with pytest.raises(ControlError) as offline:
        store.request_start("x", "Wi-Fi", "s", None, SessionRegistry(tmp_path))
    assert offline.value.status == 409 and "Start-Capture-Helper" in str(offline.value)
    store._add("start", "x", "Wi-Fi", "s", "watch")
    import sqlite3
    with sqlite3.connect(store.path) as conn:
        conn.execute("UPDATE requests SET requested_at = requested_at - 60")
    assert store.waiting() == [] and store.last_request()["status"] == "expired"


def test_only_one_capture_process_at_a_time(tmp_path):
    first, second = SingleInstance("capture", tmp_path), SingleInstance("capture", tmp_path)
    assert first.acquire() and not second.acquire()
    first.release()
    assert second.acquire()
    second.release()


def test_the_helper_command_is_a_fixed_list_without_a_shell(tmp_path, monkeypatch):
    seen = {}

    class Popen:
        stdout, stdin, returncode = [], None, None

        def __init__(self, args, **kwargs):
            seen.update(args=args, **kwargs)
    monkeypatch.setattr(capture_helper.subprocess, "Popen", Popen)
    capture_helper.CaptureChild("s", "Wi-Fi", "firewall", A, False, 5, tmp_path)
    assert isinstance(seen["args"], list) and not seen.get("shell") and seen["args"][1].endswith("run_capture.py")
    assert seen["args"][seen["args"].index("--only") + 1] == A


# ---------------------------------------------------------------------- over HTTP
def test_stream_sends_a_new_event_within_a_second(tmp_path):
    """The real server and a real connection: how long from a stored record to the browser's side."""
    import socket
    import threading

    import requests
    import uvicorn

    runs = tmp_path / "runs"
    db = capture(runs, state="running")
    AuthStore(tmp_path / "auth.db").set_password("lab.admin", "a-long-test-passphrase")
    token = AuthStore(tmp_path / "auth.db").login("lab.admin", "a-long-test-passphrase")["token"]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    app = create_app(replace(live_settings(runs), auth_db=tmp_path / "auth.db"))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", timeout_graceful_shutdown=1))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(.02)
    got = []

    def listen():
        with requests.get(f"http://127.0.0.1:{port}/api/live/stream", stream=True, timeout=10,
                          headers={"Authorization": f"Bearer {token}"}) as r:
            for line in r.iter_lines(chunk_size=1):
                if line.startswith(b"data: ") and b"cursor" in line:
                    got.append((time.time(), json.loads(line[6:])))
                    if any(e["kind"] == "firewall" for e in got[-1][1]["events"]):
                        return
    reader = threading.Thread(target=listen, daemon=True)
    reader.start()
    try:
        deadline = time.time() + 8
        while not got and time.time() < deadline:
            time.sleep(.02)
        time.sleep(.4)
        install(db)
        stored = time.time()
        reader.join(timeout=5)
        assert not reader.is_alive() and got[-1][0] - stored < 1.0
        assert got[0][1]["session"] == "s1" and got[-1][1]["blocks"][0]["status"] == "installed"
    finally:
        server.should_exit = True
        thread.join(timeout=5)


# ---------------------------------------------------------------------- live now, history, the device question
@pytest.mark.parametrize("answer", [True, False])
def test_another_device_is_used_only_after_a_yes_on_this_computer(tmp_path, answer):
    asked = []
    h = capture_helper.Helper(ControlStore(tmp_path / "control"), "", "firewall", runs=tmp_path / "runs", spawn=Child,
                              list_interfaces=lambda: IFACES, clear_rules=lambda: None, elevated=True, gateway="192.168.43.1",
                              confirm=lambda ip, who, respond: asked.append((ip, who, respond)) or answer)
    h.tick()
    with pytest.raises(ControlError):                                            # nothing confirmed yet, so no capture
        h.store.request_start("lab.admin", "Wi-Fi", "talk", None, h.registry)
    for wrong in ("8.8.8.8", B, "127.0.0.1", "169.254.1.1", "0.0.0.0/0", "x"):
        with pytest.raises(ControlError):
            h.store.request_device("lab.admin", wrong)
    h.store.request_device("lab.admin", "192.168.43.1")                          # the router: refused by the helper itself
    h.tick()
    assert asked == [] and h.only == ""
    h.store.request_device("lab.admin", A)
    h.tick()
    for _ in range(100):
        if h.asking is None:
            break
        time.sleep(.02)
    assert asked == [(A, "lab.admin", "firewall")] and h.only == (A if answer else "")


def test_the_page_cannot_open_anything_but_the_helper(tmp_path, monkeypatch):
    import sys as system

    from sentinelai.platform import web
    started = []
    monkeypatch.setattr(web.subprocess, "Popen", lambda argv, **k: started.append((argv, k)))
    monkeypatch.setenv("SENTINELAI_CONTROL_DIR", str(tmp_path / "control"))
    (tmp_path / "runs").mkdir()
    with TestClient(create_app(live_settings(tmp_path / "runs"))) as client:
        monkeypatch.setattr(web.sys, "platform", "linux")
        assert client.post("/api/capture/helper").status_code == 409 and started == []
        monkeypatch.setattr(web.sys, "platform", "win32")
        assert client.post("/api/capture/helper", json={"path": "calc.exe"}).status_code == 202
    argv, options = started[0]
    assert argv == [system.executable, str(web.HELPER), "--elevate"] and not options.get("shell")


def test_a_live_session_without_attacks_shows_its_traffic_and_no_threat(tmp_path):
    db = capture(tmp_path, packets=[p for i in range(3) for p in dns(time.time() - 3 + i, i, 60)], state="running")
    shot = monitor.snapshot(service(db), None)
    assert shot["stats"]["flows"] == 3 and shot["stats"]["alerts"] == shot["stats"]["threats_active"] == 0
    assert shot["incidents"] == [] and shot["blocks"] == []
    assert {d["level"] for d in shot["devices"]} <= {"normal", "inactive"}
    assert shot["agents"]["capture"]["count"] == 3 and shot["agents"]["reporting"]["count"] == 0


def test_device_colours_follow_the_records(tmp_path):
    db = capture(tmp_path, state="running")
    install(db)
    level = lambda: next(d for d in monitor.snapshot(service(db), None)["devices"] if d["ip"] == A)["level"]  # noqa: E731
    assert level() == "contained"
    other = capture(tmp_path, "watching", respond="watch", state="running")
    device = next(d for d in monitor.snapshot(service(other), None)["devices"] if d["ip"] == A)
    assert device["level"] in ("suspicious", "threat") and not device["held"]


def test_history_keeps_every_session_and_live_now_follows_the_running_one(tmp_path):
    before = capture(tmp_path, "monday")
    evidence = before.read_bytes()
    with TestClient(create_app(live_settings(tmp_path))) as client:
        assert [a["session"] for a in client.get("/api/live/history").json()["attacks"]] == ["monday"]
        capture(tmp_path, "tuesday", packets=[p for i in range(2) for p in dns(time.time() - 2 + i, i, 60)], state="running")
        time.sleep(1.1)
        history = client.get("/api/live/history").json()
        assert {s["session"] for s in history["sessions"]} == {"monday", "tuesday"}
        attack = history["attacks"][0]
        assert attack["session"] == "monday" and not attack["live"] and attack["severity"] and attack["detection_s"] is not None
        assert client.get("/api/live/snapshot").json()["session"] == "tuesday"
        assert client.get("/api/live/snapshot?session=monday").json()["stats"]["alerts"] > 0
        assert client.get("/api/incidents?session=monday").json()["total"] == 1
        assert client.get("/api/incidents").json()["total"] == 0                 # the past never leaks into live
        assert client.get("/api/live/snapshot?session=../monday").status_code == 422
        assert client.get("/api/live/snapshot?session=nothing").status_code == 404
        client.post("/api/live/sessions/select", json={"name": "monday"})
        assert client.get("/api/live/snapshot").json()["session"] == "monday"      # the chosen session of the other pages
    assert before.read_bytes() == evidence


def test_readiness_says_what_is_missing(tmp_path):
    from sentinelai.platform.capture_control import readiness
    registry = SessionRegistry(tmp_path)
    offline = readiness({"online": False}, registry)
    assert not offline[0]["ok"] and not any(c["ok"] for c in offline if c["name"] in ("Network", "Device to watch", "Real firewall"))
    ready = readiness({"online": True, "interfaces": IFACES, "target": A, "max_respond": "block", "rules_only": False}, registry)
    assert all(c["ok"] for c in ready if c["required"]) and not next(c for c in ready if c["name"] == "Real firewall")["ok"]


# ---------------------------------------------------------------------- audit of 31 Dec 2026
def test_a_removed_or_ended_block_is_never_listed_as_active(tmp_path):
    db = capture(tmp_path, state="running")
    firewall = install(db)
    s = service(db)
    with TestClient(create_app(s.settings)) as client:
        block = lambda: next(i for i in client.get("/api/containment").json()["items"] if i["action"] == "block_ip")  # noqa: E731
        assert block()["status"] == "active" and client.get("/api/containment").json()["blocklist"]
        firewall.stop()                                       # the capture ends and removes its rule
        put_status(db, state="finished")
        data = client.get("/api/containment").json()
        assert {i["status"] for i in data["items"]} == {"ended"}
        assert data["blocklist"] == [] and data["firewall_rules"] == [] and data["lab_firewall"]["blocked"] == []
        refused = client.post(f"/api/containment/{block()['action_id']}/undo", json={"analyst": "x", "comment": ""})
        assert refused.status_code == 409 and "ended" in refused.json()["detail"]
        report = client.get(f"/api/incidents/{block()['incident_id']}/containment").json()["report"]
        assert "now **active**" not in report and "ended with the capture" in report


def test_a_proposed_block_waits_and_blocks_nothing(tmp_path):
    db = capture(tmp_path, state="running", approve=False)
    install(db)
    s = service(db)
    snap = monitor.snapshot(s, None)
    [block] = snap["blocks"]
    assert (block["status"], block["applied"], block["waiting"], block["installed_at"]) == ("waiting", False, True, None)
    assert snap["stats"]["blocked_real"] == snap["stats"]["blocked_simulated"] == snap["stats"]["blocked_ever"] == 0
    device = next(d for d in snap["devices"] if d["ip"] == A)
    assert device["level"] == "suspicious" and not device["held"] and "approval" in device["state_text"]
    assert snap["incidents"][0]["evidence"]["level"] == "suspicious" and "Not a confirmed attack" in snap["incidents"][0]["evidence"]["text"]
    with TestClient(create_app(s.settings)) as client:
        assert client.post(f"/api/containment/{block['action_id']}/approve", json={"analyst": "x", "comment": ""}).status_code in (200, 201)
    install(db)
    [block] = monitor.snapshot(s, None)["blocks"]
    assert block["status"] == "installed" and block["applied"] and not block["waiting"]


def test_a_proposal_nobody_decided_ends_with_the_capture(tmp_path):
    db = capture(tmp_path, approve=False)                    # the capture is over
    [block] = monitor.snapshot(service(db), None)["blocks"]
    assert block["status"] == "expired" and not block["waiting"]
    with TestClient(create_app(service(db).settings)) as client:
        assert client.post(f"/api/containment/{block['action_id']}/approve", json={"analyst": "x", "comment": ""}).status_code == 409
