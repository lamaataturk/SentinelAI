"""Per-host roll-up of behavioural findings (Phase 4, decision 1): a view that keeps every finding."""
from __future__ import annotations

import copy
import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from sentinelai.investigation.findings import build_findings
from sentinelai.platform.api import create_app
from test_behavioral_findings import _toy_findings


@pytest.fixture
def rollup_api(demo_settings, tmp_path):
    flows, w, idx, s, z, alerted = _toy_findings()
    base = build_findings(flows.assign(network="fixture-net"), w, idx, s, z, threshold=-1.0, alerted=alerted)
    findings = list(base)
    # Two more occurrences of the first finding's behaviour on the same host, later in time,
    # and one finding on the same host with a DIFFERENT primary deviation (must stay separate).
    first = base[0]
    for i in (1, 2):
        again = copy.deepcopy(first)
        again["finding_id"] = f"{first['finding_id']}-again{i}"
        again["time_window"]["start"] = f"2026-01-1{i}T00:00:00Z"
        again["time_window"]["end"] = f"2026-01-1{i}T00:15:00Z"
        findings.append(again)
    other = copy.deepcopy(first)
    other["finding_id"] = f"{first['finding_id']}-other"
    other["behavior"]["deviations"] = [{"feature": "some_other_feature", "direction": "below", "robust_z": -4.0}]
    findings.append(other)
    path = tmp_path / "behavioral_findings.json"
    path.write_text(json.dumps(findings))
    with TestClient(create_app(replace(demo_settings, findings_path=path))) as client:
        yield client, findings, first


def test_rollup_keeps_every_finding_and_groups_only_the_same_behaviour(rollup_api):
    api, findings, first = rollup_api
    body = api.get("/api/findings/rollup").json()
    assert body["findings_total"] == len(findings)
    listed = [fid for g in body["groups"] for fid in g["finding_ids"]]
    assert sorted(listed) == sorted(f["finding_id"] for f in findings)            # nothing lost or duplicated
    group = next(g for g in body["groups"] if first["finding_id"] in g["finding_ids"])
    assert group["occurrences"] == 3 and group["source_host"] == first["source_host"]
    assert first["finding_id"] + "-other" not in group["finding_ids"]            # different deviation: separate
    assert group["first_start"] <= group["last_end"]
    assert group["supporting_flows"] == 3 * first["supporting_flows"]
    assert len(body["groups"]) < body["findings_total"]


def test_individual_findings_stay_available_and_filters_apply(rollup_api):
    api, findings, first = rollup_api
    for fid in (first["finding_id"], first["finding_id"] + "-again1"):
        assert api.get(f"/api/findings/{fid}").status_code == 200
    assert api.get("/api/findings").json()["total"] == len(findings)
    host_only = api.get("/api/findings/rollup", params={"host": first["source_host"]}).json()
    assert all(g["source_host"] == first["source_host"] for g in host_only["groups"])
    paged = api.get("/api/findings/rollup", params={"limit": 1, "offset": 0}).json()
    assert len(paged["groups"]) == 1 and paged["groups_total"] >= 2
    assert api.get("/api/findings/rollup", params={"category": "bogus"}).status_code == 422


def test_rollup_without_a_findings_file_is_empty(api):
    body = api.get("/api/findings/rollup").json()
    assert body["available"] is False and body["groups_total"] == 0 and body["groups"] == []
