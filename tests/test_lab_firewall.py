"""Live lab response: the block rule for a repeating source, and its copy in the laptop's own firewall."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]

import run_capture  # noqa: E402
from sentinelai.assistant.corpus import build_corpus  # noqa: E402
from sentinelai.contracts.messages import validate_bundle  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.response.containment import (ContainmentEngine, LiveBlock, analyst_decision,  # noqa: E402
                                             containment_report)
from sentinelai.response.enforcement import SimulatedEnforcement  # noqa: E402
from sentinelai.response.lab_firewall import (RULE_NAME, LabFirewall, LinuxRules, WindowsRules,  # noqa: E402
                                              firewall_state, lab_targets)
from test_containment import _load  # noqa: E402

SOURCE = "10.0.1.5"             # inc-0002 of the fixtures: Low, one weak T1595 alert from this address


class FakeRules:
    def __init__(self):
        self.active, self.cleared, self.code = [], 0, 0

    def add(self, ip):
        if self.code == 0:
            self.active.append(ip)
        return self.code, "no rights"

    def remove(self, ip):
        self.active.remove(ip)
        return 0, ""

    def clear(self):
        self.cleared += 1
        self.active = []


@pytest.fixture
def memory(tmp_path):
    mem = SharedMemory(str(tmp_path / "f.db"))
    for name in ("alerts.json", "incident_updates.json", "assessments.json"):
        for message in _load(name):
            mem.write(message)
    return mem


def _act(memory, live_block, approve=True):
    """The block of inc-0002. One weak alert is never blocked automatically: the administrator approves it here."""
    layer = SimulatedEnforcement(memory.db_path)
    found = [m for m in ContainmentEngine(layer, live_block=live_block).act(memory.get("assess-0002"), memory)
             if m["action"] == "block_ip"]
    if found and approve:
        analyst_decision(memory, layer, found[0]["action_id"], "approve", analyst="Omar")
    return found


def test_weak_evidence_only_proposes_a_block(memory):
    [block] = _act(memory, LiveBlock(frozenset({SOURCE}), after=1, real_firewall=True, model=False), approve=False)
    assert block["target"] == {"kind": "ip", "value": SOURCE} and block["severity"] == "Low"
    assert block["catalogue_rule"] == "CONTAIN-LIVE-PROPOSE-BLOCK" and "real rule" in block["undo"]
    assert block["operation"] == "hold" and block["requires_confirmation"]
    rules = FakeRules()
    LabFirewall(memory.db_path, {SOURCE}, rules, say=lambda *a, **k: None).sync()
    assert rules.active == []                                        # nothing reaches the firewall before the approval
    analyst_decision(memory, SimulatedEnforcement(memory.db_path), block["action_id"], "approve", analyst="Omar")
    LabFirewall(memory.db_path, {SOURCE}, rules, say=lambda *a, **k: None).sync()
    assert rules.active == [SOURCE]
    assert "never touched" not in block["undo"]
    assert validate_bundle(memory.read()) == []


@pytest.mark.parametrize("real", [True, False])
def test_reports_and_assistant_say_whether_the_block_was_real(memory, real):
    _act(memory, LiveBlock(frozenset({SOURCE}), after=1, real_firewall=real, model=False))
    report = containment_report(memory, "inc-0002")
    section = ReportingAgent._containment_section(memory, "inc-0002")
    [doc] = [d for d in build_corpus(memory.read(), with_workflow=False)
             if d.kind == "containment" and "block_ip" in d.text]
    for text in (report, section, doc.text):
        assert ("the capture laptop's own firewall" in text) == real
    assert ("No real network, firewall or host was changed" in report) != real
    assert ("No real network was modified" in doc.text) != real
    assert ("(simulated)" in section) != real


@pytest.mark.parametrize("live_block", [None, LiveBlock(frozenset({SOURCE}), after=50),
                                        LiveBlock(frozenset({"10.9.9.9"}), after=1)])
def test_no_block_when_off_below_the_limit_or_not_listed(memory, live_block):
    assert _act(memory, live_block) == []


def test_firewall_follows_the_block_and_the_undo(memory):
    rules = FakeRules()
    firewall = LabFirewall(memory.db_path, {SOURCE}, rules, say=lambda *a, **k: None)
    firewall.sync()
    assert rules.active == [] and firewall_state(memory.db_path)["events"] == []
    [block] = _act(memory, LiveBlock(frozenset({SOURCE}), after=1, model=False))
    firewall.sync()
    firewall.sync()
    assert rules.active == [SOURCE] and firewall_state(memory.db_path)["blocked"] == [SOURCE]
    analyst_decision(memory, firewall.layer, block["action_id"], "undo", analyst="Omar")
    firewall.sync()
    assert rules.active == [] and firewall_state(memory.db_path)["blocked"] == []


def test_only_listed_addresses_reach_the_firewall_and_stop_clears_it(memory):
    _act(memory, LiveBlock(frozenset({SOURCE}), after=1, model=False))
    other, listed = FakeRules(), FakeRules()
    LabFirewall(memory.db_path, {"10.9.9.9"}, other, say=lambda *a, **k: None).sync()
    assert other.active == []
    firewall = LabFirewall(memory.db_path, {SOURCE}, listed, say=lambda *a, **k: None)
    firewall.sync()
    firewall.stop()
    assert listed.active == [] and listed.cleared == 1
    assert firewall_state(memory.db_path)["blocked"] == []


def test_a_failed_rule_is_reported_once_and_never_shown_as_blocked(memory):
    _act(memory, LiveBlock(frozenset({SOURCE}), after=1, model=False))
    rules = FakeRules()
    rules.code = 1
    firewall = LabFirewall(memory.db_path, {SOURCE}, rules, say=lambda *a, **k: None)
    firewall.sync()
    firewall.sync()
    state = firewall_state(memory.db_path)
    assert state["blocked"] == [] and [e["event"] for e in state["events"]] == ["failed"]
    rules.code = 0
    firewall.sync()
    assert firewall_state(memory.db_path)["blocked"] == [SOURCE]


@pytest.mark.parametrize("only", ["", "192.168.1.0/24", "8.8.8.8", "127.0.0.1", "192.168.1.20", "192.168.1.1"])
def test_dangerous_targets_are_refused(only):
    with pytest.raises(ValueError):
        lab_targets(only, own={"192.168.1.20"}, gateway="192.168.1.1")


def test_a_lab_target_is_accepted():
    assert lab_targets("192.168.1.25", own={"192.168.1.20"}, gateway="192.168.1.1") == {"192.168.1.25"}


def test_firewall_commands_touch_only_our_own_rule():
    calls = []

    def run(args):
        calls.append(args)
        return 0, f"-P INPUT ACCEPT\n-A INPUT -s 1.2.3.4/32 -j DROP\n-A INPUT -s 10.0.0.2/32 -m comment --comment {RULE_NAME} -j DROP"

    windows = WindowsRules(run)
    windows.add("10.0.0.2"), windows.remove("10.0.0.2"), windows.clear()
    assert calls[0] == ["netsh", "advfirewall", "firewall", "add", "rule", f"name={RULE_NAME}", "dir=in",
                        "action=block", "remoteip=10.0.0.2", "profile=any"]
    assert all(f"name={RULE_NAME}" in c for c in calls)
    calls.clear()
    LinuxRules(run).clear()
    deleted = [c for c in calls if "-D" in c]
    assert len(deleted) == 1 and "10.0.0.2/32" in deleted[0]


def test_real_blocking_needs_administrator_rights(monkeypatch, capsys):
    monkeypatch.setattr(run_capture, "own_addresses", lambda: ({"192.168.1.20"}, "192.168.1.1"))
    monkeypatch.setattr(run_capture, "is_admin", lambda: False)
    with pytest.raises(SystemExit):
        run_capture.main(["--iface", "x", "--only", "192.168.1.25", "--rules-only", "--respond", "firewall"])
    assert "administrator" in capsys.readouterr().err


# ---------------------------------------------------------------------- audit of 31 Dec 2026
def _alerts(n, *, detector="hybrid", rule="R-MANY-PORTS-5MIN", port=lambda i: 100 + i, start=0):
    from sentinelai.detection.agent import build_flow_alert
    out = []
    for i in range(start, start + n):
        at = f"2026-12-29T13:55:{i % 60:02d}.{i:03d}Z"
        row = {"flow_id": f"f-lab-{detector}-{i}", "network": "lab", "protocol": 17 if port(i) == 53 else 6,
               "src_ip": SOURCE, "dst_ip": "10.0.1.9", "src_port": 40_000 + i, "dst_port": port(i)}
        out.append(build_flow_alert(row, .2 if detector == "rules" else .8, [] if detector == "rf" else [rule],
                                    detector != "rules", at, at, at))
    return out


def _respond(tmp_path, alerts, name="x.db", **live):
    """The real Investigation and Response Agents on these alerts. Returns (assessment, block messages, memory)."""
    from sentinelai.investigation import InvestigationAgent
    from sentinelai.response.response_agent import ResponseAgent
    memory = SharedMemory(str(tmp_path / name)).initialize()
    memory.write_many(alerts)
    block = LiveBlock(frozenset({SOURCE}), 5, real_firewall=True, **live)
    agent = ResponseAgent(containment=ContainmentEngine(SimulatedEnforcement(memory.db_path), live_block=block))
    for update in InvestigationAgent().run(alerts[-1], memory):
        agent.run(update, memory)
    assert validate_bundle(memory.read()) == []
    return memory.read("Assessment")[-1], [m for m in memory.read("ContainmentAction") if m["action"] == "block_ip"], memory


def test_other_alerts_of_a_device_no_longer_count_towards_a_block(tmp_path):
    """Session final1 of 29 Dec: 1 scan alert and 7 model-only alerts were blocked as "5 alerts supporting T1595"."""
    _, blocks, _ = _respond(tmp_path, _alerts(7, detector="rf") + _alerts(1, start=7))
    assert blocks == []


def test_a_corroborated_scan_is_medium_and_blocked_automatically(tmp_path):
    assessment, [block], _ = _respond(tmp_path, _alerts(12))
    assert (assessment["severity"], assessment["policy_rule_id"]) == ("Medium", "SEV-CORROBORATED-SCAN")
    assert block["operation"] == "apply" and block["catalogue_rule"] == "CONTAIN-LIVE-BLOCK-SOURCE"
    assert "12 different targets" in block["reason"] and "not a confirmed attack" in " ".join(assessment["severity_reasons"])


def test_severity_follows_different_targets_not_the_number_of_alerts(tmp_path):
    assessment, blocks, _ = _respond(tmp_path, _alerts(300, port=lambda i: 100 + i % 4))      # 300 alerts, 4 targets
    assert assessment["severity"] == "Low" and blocks == []


def test_one_detector_alone_is_not_corroboration(tmp_path):
    assessment, blocks, _ = _respond(tmp_path, _alerts(40, detector="rules"))
    assert assessment["severity"] == "Low" and blocks == []
    _, [held], _ = _respond(tmp_path, _alerts(40, detector="rules"), "rules-only.db", model=False)
    assert held["operation"] == "hold"                               # a run without the model can only propose


def test_large_dns_stays_low_and_waits_for_the_administrator(tmp_path):
    assessment, [block], _ = _respond(tmp_path, _alerts(12, rule="R-DNS-LARGE-QUERY", port=lambda i: 53))
    assert assessment["severity"] == "Low" and block["operation"] == "hold" and block["technique_ids"] == ["T1048"]


def test_a_proposed_block_becomes_automatic_once_the_scan_is_corroborated(tmp_path):
    from sentinelai.investigation import InvestigationAgent
    from sentinelai.response.response_agent import ResponseAgent
    _, [held], memory = _respond(tmp_path, _alerts(6, rule="R-DNS-LARGE-QUERY", port=lambda i: 53))
    more = _alerts(12, start=6)
    memory.write_many(more)
    agent = ResponseAgent(containment=ContainmentEngine(SimulatedEnforcement(memory.db_path), live_block=LiveBlock(
        frozenset({SOURCE}), 5, real_firewall=True)))
    for update in InvestigationAgent().run(more[-1], memory):
        agent.run(update, memory)
        agent.run(update, memory)                                    # a retry changes nothing
    blocks = [m for m in memory.read("ContainmentAction") if m["action"] == "block_ip"]
    assert [(m["operation"], m["action_id"]) for m in blocks] == [("hold", held["action_id"]), ("apply", held["action_id"])]


def test_a_removed_rule_is_not_reported_as_active(tmp_path):
    _, [block], memory = _respond(tmp_path, _alerts(12))
    firewall = LabFirewall(memory.db_path, {SOURCE}, FakeRules(), say=lambda *a, **k: None)
    firewall.sync()
    text = containment_report(memory, block["incident_id"], firewall_state(memory.db_path))
    assert "CONTAIN-LIVE-BLOCK-SOURCE), now **active**" in text
    firewall.stop()
    text = containment_report(memory, block["incident_id"], firewall_state(memory.db_path), capture_ended=True)
    assert "**active**" not in text and "CONTAIN-LIVE-BLOCK-SOURCE), now **ended with the capture**" in text
