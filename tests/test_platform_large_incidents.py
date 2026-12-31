"""Dashboard API on a large real-style incident (fox: 52,935 alerts in one incident).

The full responses sent every alert, link and evidence reference at once (17-36 MB, 18-33 s
on fox) and the dashboard timed out. The compact options page, group and shorten them;
these tests check that nothing is lost: totals match the full data and paging covers every
alert exactly once.
"""
from __future__ import annotations

from collections import Counter

import pytest

from sentinelai.platform.config import Settings
from sentinelai.platform.service import PREVIEW, PlatformService, alert_kind
from test_reporting_scale import big_attack, run

N = 3000


@pytest.fixture(scope="module")
def service(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("large")
    memory, reports = run(tmp, big_attack(N))
    svc = PlatformService(Settings(mode="live", db_path=tmp / "m.db", reports_dir=reports, flows_csv=None))
    incident = max(svc.list_incidents()["items"], key=lambda i: i["alert_count"])
    return svc, incident["incident_id"]


def test_compact_incident_keeps_the_totals(service):
    svc, incident_id = service
    full = svc.get_incident(incident_id)
    compact = svc.get_incident(incident_id, compact=True)
    assert compact["alert_count"] == len(full["alert_ids"]) > PREVIEW
    assert compact["alert_ids"] == full["alert_ids"][:PREVIEW]
    assert compact["evidence_refs_total"] == len(full["evidence_refs"])
    weak = sum(1 for link in full["link_reasons"] if link["strength"] == "weak")
    assert compact["link_summary"] == {"total": len(full["link_reasons"]), "weak": weak,
                                       "strong": len(full["link_reasons"]) - weak}
    assert "link_reasons" not in compact
    assert compact["current_assessment"]["severity"] == full["current_assessment"]["severity"]
    assert compact["current_assessment"]["evidence_refs_total"] == len(full["current_assessment"]["evidence_refs"])
    assert full["missing_alerts"] == compact["missing_alerts"] == []


def test_alert_pages_cover_every_alert_once(service):
    svc, incident_id = service
    every = svc.incident_alerts(incident_id)
    seen, offset = [], 0
    while True:
        page = svc.incident_alerts(incident_id, limit=700, offset=offset, sort="score")
        if not page["items"]:
            break
        seen += page["items"]
        offset += 700
    assert sorted(a["message_id"] for a in seen) == sorted(a["message_id"] for a in every["items"])
    scores = [a["rf_score"] if a["rf_score"] is not None else -1 for a in seen]
    assert scores == sorted(scores, reverse=True)
    assert sum(page["kind_counts"].values()) == every["total"] == len(seen)
    kind = next(iter(page["kind_counts"]))
    only = svc.incident_alerts(incident_id, limit=5000, kind=kind)
    assert only["total"] == page["kind_counts"][kind] and all(a["kind"] == kind for a in only["items"])


def test_large_timeline_is_grouped_without_losing_alerts(service):
    svc, incident_id = service
    total = svc.get_incident(incident_id, compact=True)["alert_count"]
    timeline = svc.incident_timeline(incident_id, max_events=300)
    assert timeline["grouped"] and timeline["events"] == [] and timeline["events_total"] == total
    assert sum(b["alerts"] for b in timeline["buckets"]) == total
    assert sum(s["alerts"] for s in timeline["story"]) == total
    firsts = [s["first_seen"] for s in timeline["story"]]
    assert firsts == sorted(firsts)
    small = svc.incident_timeline(incident_id, max_events=total)   # at the limit: one event per alert
    assert not small["grouped"] and len(small["events"]) == total


def test_framework_evidence_is_shortened_but_all_checked(service):
    svc, incident_id = service
    full = svc.incident_frameworks(incident_id)
    short = svc.incident_frameworks(incident_id, max_evidence=30)
    for f, s in zip(full["techniques"] + full["kill_chain"], short["techniques"] + short["kill_chain"]):
        assert len(s["evidence"]) <= 30
        assert s["evidence_total"] == len(f["evidence"])
        assert sum(s["evidence_status"].values()) == s["evidence_total"]
        assert s["evidence_status"] == dict(Counter(e["status"] for e in f["evidence"]))


def test_alert_list_types_severity_and_score_order(service):
    svc, incident_id = service
    data = svc.list_alerts(limit=50, sort="score")
    assert data["total"] == N and sum(data["kind_counts"].values()) == N
    assert all(a["kind"] == alert_kind(a) and a["incident_severity"] == "Medium" for a in data["items"]
               if incident_id in a["incident_ids"])
    scores = [a["rf_score"] for a in data["items"]]
    assert scores == sorted(scores, reverse=True)
    assert svc.list_alerts(severity="High")["total"] == 0
    # a scan of many targets on which rule and model agree: SEV-CORROBORATED-SCAN
    assert svc.list_alerts(severity="Medium")["total"] + svc.list_alerts(severity="Low")["total"] + svc.list_alerts(severity="none")["total"] == N
    assert "Port scan" in data["kind_counts"]


def test_validation_is_cached_until_a_message_arrives(service):
    svc, _ = service
    first = svc.validation()
    assert svc.validation()["messages_checked"] == first["messages_checked"]
    assert svc._validation_cache[1] is not None


def test_stats_count_alerts_in_incidents(service):
    svc, _ = service
    stats = svc.stats()
    assert stats["alerts_in_incidents"] + stats["alerts_not_in_incidents"] == stats["total_alerts"] == N
