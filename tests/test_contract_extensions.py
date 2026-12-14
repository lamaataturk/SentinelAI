"""Contract extensions of 14 Dec 2026: ContainmentAction and the optional Alert ``rules`` block.

Both are backward-compatible: bundles without them stay valid.
"""
import copy
import json
from pathlib import Path

import pytest

from sentinelai.contracts.messages import validate_bundle, validate_message

FIX = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture(scope="module")
def bundle():
    out = []
    for name in ("alerts.json", "incident_updates.json", "assessments.json", "report_requests.json",
                 "containment_actions.json"):
        out += json.loads((FIX / name).read_text())
    return out


def _first(bundle, **match):
    return copy.deepcopy(next(m for m in bundle if all(m.get(k) == v for k, v in match.items())))


def test_bundle_without_containment_is_still_valid(bundle):
    old = [m for m in bundle if m["message_type"] != "ContainmentAction"]
    assert validate_bundle(old) == []


def test_containment_fixture_is_valid(bundle):
    assert validate_bundle(bundle) == []


@pytest.mark.parametrize("field,value", [
    ("simulated", False), ("reversible", False), ("action", "wipe_disk"), ("operation", "execute"),
    ("target", {"kind": "host", "value": "not-an-ip"}), ("target", {"kind": "none", "value": "10.0.0.1"}),
    ("severity", "Severe"), ("action_id", "x-1"), ("technique_ids", ["TX"]), ("reason", " "),
])
def test_bad_containment_fields_are_rejected(bundle, field, value):
    m = _first(bundle, message_type="ContainmentAction", producer="response_agent", action="block_ip")
    m[field] = value
    assert validate_message(m)


def test_automatic_action_must_cite_its_assessment_and_an_observation(bundle):
    m = _first(bundle, message_type="ContainmentAction", producer="response_agent", action="block_ip")
    m["evidence_refs"] = [r for r in m["evidence_refs"] if not r.startswith("assessment:")]
    assert any("cite its assessment" in p for p in validate_message(m))
    m = _first(bundle, message_type="ContainmentAction", producer="response_agent", action="block_ip")
    m["evidence_refs"] = [r for r in m["evidence_refs"] if not r.startswith("alert:")]
    assert any("at least one alert" in p for p in validate_message(m))


def test_only_an_analyst_reverts_and_must_cite_the_action(bundle):
    m = _first(bundle, message_type="ContainmentAction", producer="analyst")
    m["producer"] = "response_agent"
    assert validate_message(m)
    m = _first(bundle, message_type="ContainmentAction", producer="analyst")
    m["evidence_refs"] = [r for r in m["evidence_refs"] if not r.startswith("containment:")]
    assert any("must cite containment:" in p for p in validate_message(m))


def test_wrong_producer_and_prefix_are_rejected(bundle):
    m = _first(bundle, message_type="ContainmentAction", producer="response_agent", action="block_ip")
    m["producer"] = "detection_agent"
    assert validate_message(m)
    m = _first(bundle, message_type="ContainmentAction", producer="response_agent", action="block_ip")
    m["message_id"] = "act-123"
    assert validate_message(m)


def test_bundle_catches_dangling_containment_references(bundle):
    broken = copy.deepcopy(bundle)
    revert = next(m for m in broken if m["message_type"] == "ContainmentAction" and m["producer"] == "analyst")
    revert["responds_to"] = "contain-9999"
    revert["evidence_refs"] = ["containment:contain-9999", "incident:inc-0001"]
    problems = validate_bundle(broken)
    assert any("contain-9999" in p for p in problems)

    broken = copy.deepcopy(bundle)
    action = next(m for m in broken if m["message_type"] == "ContainmentAction" and m["action"] == "block_ip")
    action["severity"] = "Low"
    assert any("severity differs" in p for p in validate_bundle(broken))


def test_alert_rules_block_is_optional_and_checked(bundle):
    alert = _first(bundle, message_type="Alert", detector="hybrid")
    assert validate_message(alert) == []
    alert["rules"] = {"version": 3, "set_id": "fixture-net/v3", "adaptive": True,
                      "thresholds": {"R-MANY-PORTS-5MIN": 12.0},
                      "values": {"win5_distinct_dst_ports": 160}}
    assert validate_message(alert) == []
    for key, bad in [("version", 0), ("version", "3"), ("set_id", ""), ("adaptive", "yes"),
                     ("thresholds", {"R-MANY-PORTS-5MIN": "12"}), ("values", None)]:
        broken = copy.deepcopy(alert)
        broken["rules"][key] = bad
        assert validate_message(broken), key
