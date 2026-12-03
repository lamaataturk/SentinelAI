"""Research Phase 3: checks on REAL four-agent output (AIT NetFlow, fox).

Skipped unless SENTINELAI_REAL_DATA=1 and the run exists, so the default suite stays
synthetic and fast. Create the run with:

    python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz \
        --model outputs/detection_run/malak_random_forest.joblib --out outputs/phase3/live_fox
    python scripts/build_live_findings.py --db outputs/phase3/live_fox/sentinelai_live.db \
        --features data/processed/features_fox.csv.gz

and run:  SENTINELAI_REAL_DATA=1 python -m pytest tests/test_phase3_real_data.py
"""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "outputs" / "phase3" / "live_fox"
DB = RUN / "sentinelai_live.db"
FINDINGS = RUN / "behavioral_findings.json"

pytestmark = pytest.mark.skipif(
    os.environ.get("SENTINELAI_REAL_DATA") != "1" or not DB.is_file() or not FINDINGS.is_file(),
    reason="real-data checks: set SENTINELAI_REAL_DATA=1 and create outputs/phase3/live_fox")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def store():
    from sentinelai.platform.shared_memory import SharedMemory

    mem = SharedMemory(str(DB))
    return {"alerts": mem.read("Alert"), "updates": mem.read("IncidentUpdate"),
            "findings": json.loads(FINDINGS.read_text())}


@pytest.fixture(scope="module")
def api():
    from fastapi.testclient import TestClient

    from sentinelai.platform.api import create_app
    from sentinelai.platform.config import Settings

    settings = Settings.for_mode("live", db_path=DB, reports_dir=RUN / "reports", flows_csv=None)
    before = _sha(DB)
    with TestClient(create_app(settings)) as client:
        yield client
    assert _sha(DB) == before, "serving the API must not change the database"


def test_finding_refs_resolve_to_stored_alerts_and_incidents(store):
    alert_ids = {a["message_id"] for a in store["alerts"]}
    incidents = {u["incident_id"] for u in store["updates"]}
    for f in store["findings"]:
        assert set(f["alert_refs"]) <= alert_ids
        assert set(f["incident_refs"]) <= incidents
    assert len({f["finding_id"] for f in store["findings"]}) == len(store["findings"])


def test_strong_links_are_direct_or_same_host(store):
    from sentinelai.investigation.evidence_links import link_alerts_to_findings

    res = link_alerts_to_findings(store["alerts"], store["findings"])
    levels = Counter((l["relation"], l["level"]) for l in res["links"])
    assert not any(rel == "target_host_time" and lvl != "weak" for rel, lvl in levels)
    assert res["links_by_relation"].get("direct", 0) == sum(len(f["alert_refs"]) for f in store["findings"])


def test_large_incident_investigation_is_bounded(api):
    big = max(api.get("/api/incidents").json()["items"], key=lambda i: i["alert_count"])
    inv = api.get(f"/api/incidents/{big['incident_id']}/investigation").json()
    assert inv["linked_alerts"]["stored"] == big["alert_count"] > 10_000
    assert inv["timeline"]["grouped"] and len(inv["timeline"]["events"]) <= 300
    assert len(json.dumps(inv)) < 1_000_000
    assert inv["conclusion"]["kind"] == "hypothesis"


def test_findings_api_on_real_data(api, store):
    body = api.get("/api/findings", params={"limit": 10, "sort": "flows"}).json()
    assert body["available"] and body["total"] == len(store["findings"])
    flows = [f["supporting_flows"] for f in body["findings"]]
    assert flows == sorted(flows, reverse=True)
    top = body["findings"][0]["finding_id"]
    page = api.get(f"/api/findings/{top}", params={"max_refs": 100, "refs_offset": 100}).json()
    assert len(page["evidence_refs"]) <= 100 and page["evidence_refs_total"] == body["findings"][0]["supporting_flows"]
    links = api.get(f"/api/findings/{top}/alerts", params={"limit": 5}).json()
    assert links["total"] >= len(links["links"]) and not links["missing_alert_refs"]
