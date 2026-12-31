"""What detector evidence can and cannot raise, pinned as behaviour (docs/evaluation/severity_audit.md).

Detection Agent alerts give at most weak technique evidence and no Kill Chain stage, unless
network context declares the scanning source external. With no stage and no strong finding
the O-4 policy gives Low, with one exception since 31 Dec 2026: a scan of at least 10 different targets
that the rule and the model both saw is Medium. These tests run real-shaped detector alerts through the actual
Investigation and Response agents, and check the audit's independent policy reading
(scripts/audit_incident_severity.py) against the Response Agent.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from sentinelai.investigation import InvestigationAgent
from sentinelai.platform.orchestrator import Orchestrator
from sentinelai.platform.shared_memory import SharedMemory
from sentinelai.response.response_agent import ResponseAgent, assess_severity
from test_reporting_scale import alert

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from audit_incident_severity import policy_severity  # noqa: E402

ATTACKER = "172.17.130.196"


def detector_attack():
    """A scan from one source over two servers, then encrypted web traffic flagged by the RF only."""
    scans = [alert(i, i * 10, ATTACKER, f"192.168.130.{1 + i % 2}", ["R-MANY-PORTS-5MIN"], 0.9, 20 + i)
             for i in range(40)]
    web = [alert(100 + i, 400 + i * 10, ATTACKER, "192.168.130.1", [], 0.8, 443) for i in range(10)]
    return scans + web


def run(tmp_path, external=()):
    tmp_path.mkdir(parents=True, exist_ok=True)
    memory = SharedMemory(str(tmp_path / "m.db"))
    memory.write_many(detector_attack())
    investigation = InvestigationAgent(external_sources={"big": list(external)})
    result = Orchestrator(memory, investigation, ResponseAgent(), None).run_once()
    assert result["errors"] == []
    (update,) = memory.read("IncidentUpdate")
    (assessment,) = memory.read("Assessment")
    return update, assessment, {a["message_id"]: a for a in memory.read("Alert")}


def test_detector_only_evidence_gives_no_stage_and_at_most_medium(tmp_path):
    update, assessment, _ = run(tmp_path)
    assert update["stage_hypotheses"] == []
    assert {(t["technique_id"], t["support"]) for t in update["candidate_techniques"]} == {("T1595", "weak")}
    assert (assessment["severity"], assessment["policy_rule_id"]) == ("Medium", "SEV-CORROBORATED-SCAN")
    # RF-only HTTPS alerts carry no technique: a score alone is not evidence of an exploit.
    web = {a for a in update["alert_ids"] if int(a[-12:]) >= 100}
    cited = {r for t in update["candidate_techniques"] for r in t["evidence_refs"]}
    assert not any(r.endswith(a) for r in cited for a in web)


def test_declared_external_scanner_gives_a_reconnaissance_stage_and_medium(tmp_path):
    update, assessment, _ = run(tmp_path, external=[ATTACKER])
    stages = {s["stage"]: s["support"] for s in update["stage_hypotheses"]}
    assert stages == {"reconnaissance": "strong"}       # two targets from one outside source
    assert (assessment["severity"], assessment["policy_rule_id"]) == ("Medium", "SEV-STRONG-EVIDENCE")


def test_audit_policy_reading_agrees_with_the_response_agent(tmp_path):
    for external in ((), (ATTACKER,)):
        update, assessment, alerts = run(tmp_path / str(len(external)), external=external)
        assert policy_severity(update, alerts) == (assessment["severity"], assessment["policy_rule_id"])
    # The fixture incidents cover Low, Medium (strong evidence) and High (three linked stages).
    updates = json.loads((ROOT / "fixtures" / "incident_updates.json").read_text(encoding="utf-8"))
    decisions = [(assess_severity(u).severity, assess_severity(u).rule_id) for u in updates]
    assert {d[0] for d in decisions} >= {"Low", "Medium", "High"}
    assert [policy_severity(u) for u in updates] == decisions
