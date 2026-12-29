"""Live capture: packets become AIT-style flow records, in start order, and reach the agents."""
import argparse
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import lab_traffic
import run_capture
from sentinelai.contracts.messages import validate_bundle
from sentinelai.data.features import FlowFeatureExtractor
from sentinelai.detection.stream import StreamingDetectionAgent
from sentinelai.investigation import InvestigationAgent
from sentinelai.platform.live import EventDispatcher
from sentinelai.platform.metadata import get_meta
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.reporting.reporting_agent import ReportingAgent
from sentinelai.response.containment import ContainmentEngine
from sentinelai.response.enforcement import SimulatedEnforcement
from sentinelai.response.response_agent import ResponseAgent
from sentinelai.streaming.capture import (ACK, FIN, RST, SYN, CaptureSource, FlowAssembler, Packet,
                                          write_rules_only_bundle)
from sentinelai.streaming.pipeline import LivePipeline
from sentinelai.streaming.replay import FLOW_COLUMNS

T0 = 1_798_000_000.0
A, B = "192.168.43.10", "192.168.43.20"


def tcp(t, src, dst, sport, dport, flags, payload=0):
    return Packet(T0 + t, src, dst, sport, dport, "TCP", payload, flags)


def udp(t, src, dst, sport, dport, payload):
    return Packet(T0 + t, src, dst, sport, dport, "UDP", payload)


def probe(t, port, sport=None):
    """A connection attempt to a closed port: SYN, then a reset."""
    sport = sport or 50_000 + port
    return [tcp(t, A, B, sport, port, SYN), tcp(t + 0.001, B, A, port, sport, RST | ACK)]


def dns(t, i, size):
    return [udp(t, A, B, 40_000 + i, 53, size), udp(t + 0.01, B, A, 53, 40_000 + i, size)]


def assemble(packets, **kwargs):
    a = FlowAssembler("lab", "r", **kwargs)
    out = []
    for p in packets:
        out += a.due(p.ts)
        a.add(p)
    return a, out + a.due(packets[-1].ts, flush=True)


def test_a_closed_port_probe_looks_like_an_ait_scan_record():
    """AIT service scans: median 2 packets and 0 bytes, because bytes counts payload only."""
    _, (flow,) = assemble(probe(0, 22))
    assert set(flow) == set(FLOW_COLUMNS)
    assert (flow["src_ip"], flow["dst_ip"], flow["dst_port"]) == (A, B, 22)
    assert (flow["packets"], flow["bytes"], flow["protocol_name"]) == (2, 0, "TCP")


def test_both_directions_are_one_flow_and_the_client_is_the_source():
    _, (flow,) = assemble([
        tcp(0, A, B, 5000, 80, SYN), tcp(0.01, B, A, 80, 5000, SYN | ACK), tcp(0.02, A, B, 5000, 80, ACK),
        tcp(0.03, A, B, 5000, 80, ACK, 100), tcp(0.04, B, A, 80, 5000, ACK, 900),
        tcp(0.05, B, A, 80, 5000, FIN | ACK), tcp(0.06, A, B, 5000, 80, FIN | ACK), tcp(0.07, B, A, 80, 5000, ACK)])
    assert (flow["src_ip"], flow["src_port"], flow["dst_port"]) == (A, 5000, 80)
    assert (flow["bytes"], flow["packets"]) == (1000, 8)
    assert flow["end_ms"] - flow["start_ms"] == pytest.approx(70, abs=0.01)


def test_client_is_right_when_the_first_packet_seen_is_a_reply():
    _, (web,) = assemble([tcp(0, B, A, 80, 5000, SYN | ACK)])
    _, (name,) = assemble([udp(0, B, A, 53, 5000, 80)])
    assert web["src_ip"] == name["src_ip"] == A
    assert (web["dst_port"], name["dst_port"]) == (80, 53)


def test_records_come_out_in_start_order_and_a_long_connection_delays_them_at_most_max_wait():
    packets = [tcp(0, A, B, 5000, 443, SYN), tcp(0.01, B, A, 443, 5000, SYN | ACK)]
    packets += probe(1, 22) + probe(2, 23)
    packets += [tcp(t, A, B, 5000, 443, ACK, 10) for t in range(3, 9)]
    a = FlowAssembler("lab", "r", max_wait_s=5)
    released = {}
    for p in packets:
        for flow in a.due(p.ts):
            released[flow["dst_port"]] = p.ts - T0
        a.add(p)
    assert list(released) == [443, 22, 23]           # start order, not finish order
    assert released[22] == released[443] == 5        # the open connection held the others for 5 s, not longer
    assert a.stats["cut_at_max_wait"] == 1 and a.stats["packets_after_export"] == 4
    extractor = FlowFeatureExtractor()
    for flow in assemble(packets)[1]:
        extractor.process(flow)                      # raises if a flow is out of time order


def test_late_packets_never_break_the_time_order():
    a = FlowAssembler("lab", "r")
    a.add(probe(5, 22)[0]), a.add(probe(5, 22)[1])
    first = a.due(T0 + 6)
    for p in probe(1, 23):                           # arrives after a newer flow was exported
        a.add(p)
    second = a.due(T0 + 7)
    assert second[0]["start_ms"] >= first[0]["start_ms"] and a.stats["late_starts_moved"] == 1


def test_repeated_dns_queries_from_one_port_are_separate_flows():
    packets = [p for i in range(4) for p in (udp(i, A, B, 40_000, 53, 60), udp(i + 0.01, B, A, 53, 40_000, 60))]
    _, flows = assemble(packets)
    assert [f["bytes"] for f in flows] == [120] * 4


def test_a_reset_of_an_unknown_connection_is_not_a_flow():
    a = FlowAssembler("lab", "r")
    a.add(tcp(0, B, A, 9999, 5000, RST))
    assert a.due(T0 + 60, flush=True) == [] and a.stats["stray_packets"] == 1


def run_agents(tmp_path, packets):
    db = tmp_path / "live.db"
    memory = SharedMemory(str(db))
    memory.initialize()
    source = CaptureSource("lab", packets=packets)
    detector = StreamingDetectionAgent(write_rules_only_bundle(tmp_path / "rules.joblib"), memory, adaptive=False)
    response = ResponseAgent(containment=ContainmentEngine(SimulatedEnforcement(db), {}))
    dispatcher = EventDispatcher(memory, InvestigationAgent(), response,
                                 ReportingAgent(tmp_path / "reports", flow_ids=source.flow_ids))
    LivePipeline(source, detector, dispatcher, network="lab", speed=1.0).run()
    assert dispatcher.errors == [] and validate_bundle(memory.read(), source.flow_ids) == []
    return memory, source, json.loads(get_meta(db, "live_status"))


@pytest.mark.parametrize("ports, alerts", [(9, 0), (10, 0), (11, 1), (30, 20)])
def test_port_scan_alerts_start_at_the_eleventh_port(tmp_path, ports, alerts):
    memory, _, _ = run_agents(tmp_path, [p for i in range(ports) for p in probe(i * 0.3, 100 + i)])
    found = memory.read("Alert")
    assert len(found) == alerts
    assert all(a["rule_hits"] == ["R-MANY-PORTS-5MIN"] and a["detector"] == "rules" for a in found)


def test_large_dns_reaches_every_agent(tmp_path):
    memory, source, status = run_agents(tmp_path, [p for i in range(20) for p in dns(i * 0.5, i, 500)])
    assert {tuple(a["rule_hits"]) for a in memory.read("Alert")} == {("R-DNS-LARGE-QUERY",)}
    last = memory.read("IncidentUpdate")[-1]
    assert [(t["technique_id"], t["support"]) for t in last["candidate_techniques"]] == [("T1048", "weak")]
    assert {a["severity"] for a in memory.read("Assessment")} == {"Low"}
    actions = memory.read("ContainmentAction")
    assert {(c["action"], c["simulated"]) for c in actions} == {("log_only", True), ("raise_monitoring", True)}
    assert status["source_kind"] == "capture" and "not an AIT replay" in status["note"]
    assert status["flows_processed"] == len(source) == 20


def test_dns_flood_fires_only_after_a_thousand_queries(tmp_path):
    memory, _, _ = run_agents(tmp_path, [p for i in range(1005) for p in dns(i * 0.2, i, 60)])
    assert [a["rule_hits"] for a in memory.read("Alert")] == [["R-DNS-VOLUME-HIGH"]] * 5


def test_known_blind_spots_and_normal_traffic_stay_quiet(tmp_path):
    slow = [p for i in range(12) for p in probe(i * 50, 100 + i)]                       # 6 ports per 5 minutes
    logins = [p for i in range(40) for p in probe(700 + i, 8080, sport=20_000 + i)]     # one port, many tries
    lookups = [p for i in range(20) for p in dns(800 + i, i, 60)]
    memory, _, _ = run_agents(tmp_path, slow + logins + lookups)
    assert memory.read("Alert") == []


def test_scapy_frames_give_payload_sizes_without_headers_or_padding(tmp_path):
    pytest.importorskip("scapy")
    from scapy.all import DNS, DNSQR, Ether, ICMP, IP, IPv6, TCP, UDP, Padding, Raw, wrpcap

    from sentinelai.streaming.capture import packet_from_scapy, read_pcap

    syn = Ether() / IP(src=A, dst=B) / TCP(sport=1, dport=22, flags="S")
    data = Ether() / IP(src=A, dst=B) / TCP(sport=1, dport=80, flags="PA", options=[("NOP", None)] * 4) / Raw(b"x" * 100)
    query = Ether() / IP(src=A, dst=B) / UDP(sport=1, dport=53) / DNS(qd=DNSQR(qname="lab.invalid"))
    frames = [Ether(bytes(syn) + b"\0" * 6), Ether(bytes(data)), Ether(bytes(query))]
    assert Padding in frames[0]
    assert [packet_from_scapy(f).payload for f in frames] == [0, 100, len(bytes(query[DNS]))]
    assert packet_from_scapy(frames[0]).flags == SYN
    assert packet_from_scapy(Ether() / IPv6()) == "not_ipv4"
    assert packet_from_scapy(Ether(bytes(Ether() / IP(src=A, dst=B) / ICMP()))) == "not_tcp_or_udp"
    assert packet_from_scapy(Ether(bytes(Ether() / IP(src=A, dst="224.0.0.251") / UDP()))) == "multicast_or_broadcast"
    path = tmp_path / "x.pcap"
    wrpcap(str(path), frames)
    assert [p.payload for p in read_pcap(path)] == [0, 100, len(bytes(query[DNS]))]


def test_run_capture_reads_a_saved_file_end_to_end(tmp_path):
    pytest.importorskip("scapy")
    from scapy.all import IP, TCP, Ether, wrpcap

    frames = []
    for i in range(15):
        for src, dst, sport, dport, flags in ((A, B, 50_000 + i, 100 + i, "S"), (B, A, 100 + i, 50_000 + i, "RA")):
            frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(
                sport=sport, dport=dport, flags=flags)
            frame.time = T0 + i * 0.3 + (flags == "RA") * 0.001
            frames.append(frame)
    wrpcap(str(tmp_path / "scan.pcap"), frames)
    out = tmp_path / "run"
    args = ["--pcap", str(tmp_path / "scan.pcap"), "--rules-only", "--network", "lab", "--out", str(out)]
    assert run_capture.main(args) == 0
    summary = json.loads((out / "capture_summary.json").read_text(encoding="utf-8"))
    assert summary["flows"] == 15 and summary["alerts_by_rule"] == {"R-MANY-PORTS-5MIN": 5}
    assert summary["model"] == "none (rules only)" and summary["audit_chain"] == "intact"
    assert list((out / "reports").glob("containment-*.md"))
    with pytest.raises(SystemExit):                  # a second run may not mix into the same database
        run_capture.main(args)


def test_the_capture_filter_takes_addresses_only():
    assert run_capture.capture_filter("") == "ip and (tcp or udp)"
    assert run_capture.capture_filter(f"{A}, 10.0.0.0/8") == \
        "ip and (tcp or udp) and (host 192.168.43.10 or net 10.0.0.0/8)"
    with pytest.raises(ValueError):
        run_capture.capture_filter("host 1.1.1.1 or tcp")


def test_lab_traffic_refuses_public_and_unprepared_targets(monkeypatch):
    for bad in ("8.8.8.8", "0.0.0.0", "169.254.1.1", "::1"):
        with pytest.raises(argparse.ArgumentTypeError):
            lab_traffic.lab_address(bad)
    assert lab_traffic.lab_address(B) == B
    sent = []
    monkeypatch.setitem(lab_traffic.SCENARIOS, "scan", (sent.append, "x"))
    monkeypatch.setattr(lab_traffic, "LAB_PORT", 9)  # nothing answers there
    with pytest.raises(SystemExit):
        lab_traffic.main(["scan", "--target", "127.0.0.1"])
    assert sent == []
