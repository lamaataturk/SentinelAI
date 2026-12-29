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


def _act(memory, live_block):
    engine = ContainmentEngine(SimulatedEnforcement(memory.db_path), live_block=live_block)
    return [m for m in engine.act(memory.get("assess-0002"), memory) if m["action"] == "block_ip"]


def test_a_repeating_listed_source_is_blocked_and_severity_stays_low(memory):
    [block] = _act(memory, LiveBlock(frozenset({SOURCE}), after=1, real_firewall=True))
    assert block["target"] == {"kind": "ip", "value": SOURCE} and block["severity"] == "Low"
    assert block["catalogue_rule"] == "CONTAIN-LIVE-BLOCK-SOURCE" and "real rule" in block["undo"]
    assert "never touched" not in block["undo"]
    assert validate_bundle(memory.read()) == []


@pytest.mark.parametrize("real", [True, False])
def test_reports_and_assistant_say_whether_the_block_was_real(memory, real):
    _act(memory, LiveBlock(frozenset({SOURCE}), after=1, real_firewall=real))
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
    [block] = _act(memory, LiveBlock(frozenset({SOURCE}), after=1))
    firewall.sync()
    firewall.sync()
    assert rules.active == [SOURCE] and firewall_state(memory.db_path)["blocked"] == [SOURCE]
    analyst_decision(memory, firewall.layer, block["action_id"], "undo", analyst="Omar")
    firewall.sync()
    assert rules.active == [] and firewall_state(memory.db_path)["blocked"] == []


def test_only_listed_addresses_reach_the_firewall_and_stop_clears_it(memory):
    _act(memory, LiveBlock(frozenset({SOURCE}), after=1))
    other, listed = FakeRules(), FakeRules()
    LabFirewall(memory.db_path, {"10.9.9.9"}, other, say=lambda *a, **k: None).sync()
    assert other.active == []
    firewall = LabFirewall(memory.db_path, {SOURCE}, listed, say=lambda *a, **k: None)
    firewall.sync()
    firewall.stop()
    assert listed.active == [] and listed.cleared == 1
    assert firewall_state(memory.db_path)["blocked"] == []


def test_a_failed_rule_is_reported_once_and_never_shown_as_blocked(memory):
    _act(memory, LiveBlock(frozenset({SOURCE}), after=1))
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
