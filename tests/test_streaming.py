"""Real-time replay: streaming features equal the batch build, per-flow scoring equals the
batch Detection Agent, the replay clock, and the event-driven dispatch through all agents."""
import pandas as pd
import pytest

import ait_testdata as T
from sentinelai.contracts.features import WINDOW_FEATURES
from sentinelai.contracts.messages import validate_bundle
from sentinelai.data.features import compute_features, read_network_zip
from sentinelai.detection.agent import DetectionAgent
from sentinelai.detection.stream import StreamingDetectionAgent
from sentinelai.investigation import InvestigationAgent
from sentinelai.platform.live import EventDispatcher
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.response.containment import ContainmentEngine
from sentinelai.response.enforcement import SimulatedEnforcement
from sentinelai.response.response_agent import ResponseAgent
from sentinelai.streaming.pipeline import LivePipeline
from sentinelai.streaming.replay import FlowReplayer, flows_from_feature_table, load_network_flows
from sentinelai.streaming.synthetic import synthetic_flows, train_synthetic_bundle

COLUMNS = ["duration_s", "bytes", "packets", "bytes_per_packet", "dst_port", "protocol", *WINDOW_FEATURES]


@pytest.fixture(scope="module")
def model(tmp_path_factory):
    return train_synthetic_bundle(tmp_path_factory.mktemp("model") / "m.joblib", trees=15)


def stream_rows(flows, model, tmp_path, **kwargs):
    memory = SharedMemory(str(tmp_path / "s.db"))
    agent = StreamingDetectionAgent(model, memory, **kwargs)
    rows, alerts = [], []
    for batch in FlowReplayer(flows, speed=None, max_batch=1).batches():
        result = agent.process([e.flow for e in batch])
        rows += result.rows
        alerts += result.alerts
    return pd.DataFrame(rows).set_index("flow_id"), alerts, memory


@pytest.mark.parametrize("seed", [0, 1])
def test_streaming_window_features_equal_the_batch_build(model, tmp_path, seed):
    flows = pd.concat([T.random_flows(n=1200, seed=seed, network="neta"),
                       T.random_flows(n=800, seed=seed + 5, network="netb")], ignore_index=True)
    batch = compute_features(flows).set_index("flow_id")
    live, _, _ = stream_rows(flows, model, tmp_path)
    assert len(live) == len(batch) and set(live.index) == set(batch.index)
    pd.testing.assert_frame_equal(live.loc[batch.index, COLUMNS], batch[COLUMNS], check_dtype=False)


def test_streaming_equals_batch_with_many_ties_and_a_large_window_of_dns(model, tmp_path):
    flows = synthetic_flows(hours=2.5, clients=12, seed=3)
    batch = compute_features(flows).set_index("flow_id")
    live, _, _ = stream_rows(flows, model, tmp_path)
    pd.testing.assert_frame_equal(live.loc[batch.index, COLUMNS], batch[COLUMNS], check_dtype=False)


def test_per_flow_alerts_equal_the_batch_detection_agent(model, tmp_path):
    """Same flows, fixed thresholds: the streaming agent raises exactly the batch agent's alerts."""
    flows = synthetic_flows(hours=3.0, clients=12, seed=5)
    table = compute_features(flows)
    batch_mem = SharedMemory(str(tmp_path / "b.db"))
    batch_alerts = DetectionAgent(model, batch_mem).run(table)
    _, live_alerts, live_mem = stream_rows(flows, model, tmp_path, adaptive=False)
    key = lambda a: (a["message_id"], a["detector"], tuple(a["rule_hits"]), a["src_ip"], a["dst_ip"],
                     a["first_seen"], a["last_seen"], a["evidence_refs"][0])
    assert sorted(map(key, live_alerts)) == sorted(map(key, batch_alerts))
    scores = {a["message_id"]: a["rf_score"] for a in batch_alerts}
    assert all(abs(a["rf_score"] - scores[a["message_id"]]) < 1e-9 for a in live_alerts)
    assert all(a["rules"]["version"] == 1 and a["rules"]["adaptive"] is False for a in live_alerts)
    assert validate_bundle(live_mem.read(), set(flows["flow_id"])) == []


def test_alerts_record_the_rule_version_in_force(model, tmp_path):
    flows = synthetic_flows(hours=4.0, clients=20, seed=9)
    from sentinelai.detection.adaptive import WIDE_BOUNDS, AdaptivePolicy
    _, alerts, memory = stream_rows(flows, model, tmp_path, adaptive=True, policy=AdaptivePolicy(bounds=WIDE_BOUNDS))
    from sentinelai.detection.adaptive import ThresholdStore
    store = ThresholdStore(memory.db_path)
    assert store.latest_version("synth") > 1
    for alert in alerts:
        block = alert["rules"]
        assert block["adaptive"] is True and block["set_id"] == f"synth/v{block['version']}"
        assert block["thresholds"] == store.thresholds_at("synth", block["version"])
        for rule in alert["rule_hits"]:     # the rule fired under the thresholds it records
            feature = {"R-MANY-PORTS-5MIN": "win5_distinct_dst_ports", "R-DNS-VOLUME-HIGH": "win5_dns_count",
                       "R-DNS-LARGE-QUERY": "win5_dns_avg_bytes"}[rule]
            assert block["values"][feature] >= block["thresholds"][rule]


def test_feature_file_round_trip(model, tmp_path):
    flows = T.random_flows(n=600, seed=4, network="neta")
    table = compute_features(flows)
    back = flows_from_feature_table(table)
    live, _, _ = stream_rows(back, model, tmp_path)
    pd.testing.assert_frame_equal(live.loc[table["flow_id"], COLUMNS].reset_index(drop=True),
                                  table[COLUMNS].reset_index(drop=True), check_dtype=False)


def test_archive_source_reads_like_the_batch_build(tmp_path):
    t = T.T0
    zip_dir = tmp_path / "raw" / "ait" / "downloads"
    zip_dir.mkdir(parents=True)
    T.make_zip(zip_dir / "neta_netflows.zip",
               tcp=[T.tcp_row("10.0.0.1", "10.0.0.7", 80 + i, t + i * 1000, 5, "HTTP") for i in range(5)],
               nocomplete=[T.tcp_row("10.0.0.2", "10.0.0.7", 22, t + 500, 3, "service_scan")],
               udp=[T.udp_row("10.0.0.3", "10.0.0.53", 53, t + 200, 1, "DNS")])
    flows, source = load_network_flows("neta", tmp_path)
    assert source.startswith("archive")
    expected = read_network_zip(zip_dir / "neta_netflows.zip", "neta")
    assert sorted(flows["flow_id"]) == sorted(expected["flow_id"])
    with pytest.raises(FileNotFoundError):
        load_network_flows("missing", tmp_path)


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, s):
        self.sleeps.append(s)
        self.now += s


def test_replayer_keeps_event_order_and_the_speed_up():
    flows = T.random_flows(n=300, seed=2, network="neta")
    fake = FakeClock()
    replayer = FlowReplayer(flows, speed=60.0, clock=fake.clock, sleep=fake.sleep)
    events = [e for batch in replayer.batches() for e in batch]
    assert len(events) == len(flows)
    assert [e.event_ts for e in events] == sorted(e.event_ts for e in events)
    first = events[0]
    for e in events:
        assert e.scheduled_wall == pytest.approx(1000.0 + (e.event_ts - first.event_ts) / 60.0)
        assert e.emitted_wall >= e.scheduled_wall                      # never early
        assert e.flow["start_ms"] / 1000.0 == e.event_ts
    span = events[-1].event_ts - first.event_ts
    assert fake.now - 1000.0 == pytest.approx(span / 60.0, abs=0.3)   # x60: the span in 1/60 of the time


def test_replayer_window_and_limits():
    flows = T.random_flows(n=300, seed=2, network="neta")
    ordered = flows.sort_values(["start_ms", "flow_id"])
    cut = pd.to_datetime(ordered["start_ms"].iloc[100], unit="ms", utc=True)
    r = FlowReplayer(flows, speed=None, start=cut)
    assert len(r) == int((flows["start_ms"] >= ordered["start_ms"].iloc[100]).sum())
    assert len(FlowReplayer(flows, speed=None, max_flows=7)) == 7
    with pytest.raises(ValueError):
        FlowReplayer(flows, speed=0)


def test_event_driven_pipeline_reaches_every_agent(model, tmp_path):
    flows = synthetic_flows(hours=4.0, clients=15, seed=11)
    memory = SharedMemory(str(tmp_path / "live.db"))
    detector = StreamingDetectionAgent(model, memory)
    enforcement = SimulatedEnforcement(memory.db_path)
    dispatcher = EventDispatcher(memory, InvestigationAgent(),
                                 ResponseAgent(containment=ContainmentEngine(enforcement)),
                                 ReportingAgent(tmp_path / "reports", flow_ids=set(flows["flow_id"])),
                                 report_interval_s=0.0)
    immediate = []

    def on_batch(batch, result):     # an alert is in shared memory as soon as its flow was scored
        immediate.extend(memory.get(a["message_id"]) is not None for a in result.alerts)

    status = LivePipeline(FlowReplayer(flows, speed=None), detector, dispatcher, network="synth",
                          on_batch=on_batch).run()
    assert status["state"] == "finished" and status["flows_processed"] == len(flows)
    assert immediate and all(immediate)
    kinds = {m["message_type"] for m in memory.read()}
    assert kinds == {"Alert", "IncidentUpdate", "Assessment", "ContainmentAction", "ReportRequest"}
    assert dispatcher.errors == [] and dispatcher.counts["reports_written"] >= 1
    latest = {}
    for u in memory.read("IncidentUpdate"):
        latest[u["incident_id"]] = max(latest.get(u["incident_id"], 0), u["version"])
    assessed = {(a["incident_id"], a["incident_version"]) for a in memory.read("Assessment")}
    assert all((i, v) in assessed for i, v in latest.items())          # every latest version was assessed
    assert validate_bundle(memory.read(), set(flows["flow_id"])) == []
    assert (tmp_path / "reports").glob("repreq-*.md")


def test_dispatcher_reads_only_new_messages_and_skips_outdated_reports(tmp_path):
    import json
    from pathlib import Path
    fix = Path(__file__).resolve().parents[1] / "fixtures"
    memory = SharedMemory(str(tmp_path / "d.db"))
    for name in ("alerts.json", "incident_updates.json"):
        for m in json.loads((fix / name).read_text()):
            memory.write(m)
    seen = []

    class Recorder:
        def run(self, message, mem):
            seen.append(message["message_id"])

    dispatcher = EventDispatcher(memory, Recorder(), ResponseAgent(), None, report_interval_s=0.0)
    dispatcher.drain()
    first = list(seen)
    assert len(first) == 11
    dispatcher.drain()
    assert seen == first                         # nothing new, nothing re-routed
    # assessments were written for the latest version of each incident only
    assert sorted((a["incident_id"], a["incident_version"]) for a in memory.read("Assessment")) == [
        ("inc-0001", 2), ("inc-0002", 1), ("inc-0003", 1), ("inc-0004", 1)]


def test_dispatcher_retries_a_failing_message_then_gives_up(tmp_path):
    import json
    from pathlib import Path
    fix = Path(__file__).resolve().parents[1] / "fixtures"
    memory = SharedMemory(str(tmp_path / "e.db"))
    memory.write(json.loads((fix / "alerts.json").read_text())[0])

    class Broken:
        calls = 0

        def run(self, message, mem):
            Broken.calls += 1
            raise RuntimeError("boom")

    dispatcher = EventDispatcher(memory, Broken(), None, None, max_attempts=3)
    for _ in range(5):
        dispatcher.drain()
    assert Broken.calls == 3 and dispatcher.counts["given_up"] == 1
    assert len(dispatcher.errors) == 3 and dispatcher.errors[0]["error"] == "RuntimeError: boom"
