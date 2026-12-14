"""Research Phase 3, part C: verify a REAL four-agent run end to end.

    python scripts/verify_four_agent_integration.py --run outputs/phase3/live_fox \
        --features data/processed/features_fox.csv.gz

Reads <run>/sentinelai_live.db read-only and <run>/behavioral_findings.json. Checks:

 1. Alert IDs: every Alert's ID is alert-<sha256(flow_id)[:16]> of its flow reference, the
    flow exists in the feature file, and rule: references equal rule_hits.
 2. ML scores: the stored rf_score equals the bundle's probability recomputed for that flow.
 3. Incident links: every IncidentUpdate alert ID resolves, versions are 1..n per incident,
    every Assessment points at a stored (incident, version), every ReportRequest at an Assessment.
 4. Findings: IDs unique; every alert_ref is a stored alert of the same network; every
    incident_ref is a stored incident; every evidence_ref is a flow of the feature file;
    alert_refs equal the stored alerts on the finding's flows.
 5. Evidence sources are distinguishable: producer and ID prefix per message type, and the
    findings' kind, never overlap.
 6. Idempotency (on a disposable COPY of the database): a restarted Detection Agent and
    Orchestrator write nothing new; rebuilding the links gives the same result.
 7. Failure handling (on a new disposable database with a slice of the flows): an agent
    that fails is reported per message, the others continue, the next run completes the
    work and nothing is duplicated.
 8. Missing evidence: the workflow runs with alerts missing and with no findings file.
 9. The original database is byte-for-byte unchanged afterwards.

Writes <run>/integration_checks.json. Exit code 1 when any check fails.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinelai.detection.agent import DetectionAgent  # noqa: E402
from sentinelai.detection.data import load_feature_tables  # noqa: E402
from sentinelai.investigation import InvestigationAgent  # noqa: E402
from sentinelai.investigation.evidence_links import link_alerts_to_findings  # noqa: E402
from sentinelai.investigation.findings import alert_id_for_flow  # noqa: E402
from sentinelai.investigation.workflow import investigate_incident  # noqa: E402
from sentinelai.platform.orchestrator import Orchestrator  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.response.response_agent import ResponseAgent  # noqa: E402


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class FlakyResponseAgent(ResponseAgent):
    """Fails on the first `fail_first` IncidentUpdates it sees, then works."""

    def __init__(self, fail_first: int):
        super().__init__()
        self.left = fail_first

    def run(self, message, memory):
        if self.left > 0:
            self.left -= 1
            raise RuntimeError("injected failure (verification)")
        return super().run(message, memory)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--run", required=True, type=Path)
    ap.add_argument("--features", required=True, type=Path)
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "detection_run" / "malak_random_forest.joblib")
    ap.add_argument("--failure-slice", type=int, default=20000, help="flows for the failure-handling run")
    a = ap.parse_args(argv)
    db = a.run / "sentinelai_live.db"
    digest_before = sha(db)
    checks, timing = {}, {}

    def check(name, ok, **detail):
        checks[name] = {"ok": bool(ok), **detail}
        print(f"{'PASS' if ok else 'FAIL'} {name} {json.dumps(detail, default=str)[:300]}", flush=True)

    t = time.perf_counter()
    mem = SharedMemory(str(db))
    msgs = mem.read()
    timing["read_all_messages_s"] = round(time.perf_counter() - t, 2)
    by_type = defaultdict(list)
    for m in msgs:
        by_type[m["message_type"]].append(m)
    alerts, updates = by_type["Alert"], by_type["IncidentUpdate"]
    assessments, requests = by_type["Assessment"], by_type["ReportRequest"]
    table = load_feature_tables([a.features])
    flows = set(table["flow_id"].astype(str))

    # 1 alert IDs / flow refs / rule refs
    bad_id, bad_flow, bad_rules = [], [], []
    for x in alerts:
        flow = [r[5:] for r in x["evidence_refs"] if r.startswith("flow:")]
        if len(flow) != 1 or x["message_id"] != alert_id_for_flow(flow[0]):
            bad_id.append(x["message_id"])
        if not flow or flow[0] not in flows:
            bad_flow.append(x["message_id"])
        if sorted(r[5:] for r in x["evidence_refs"] if r.startswith("rule:")) != sorted(x["rule_hits"] or []):
            bad_rules.append(x["message_id"])
    check("alert_ids_match_flow_hash", not bad_id, alerts=len(alerts), bad=bad_id[:5])
    check("alert_flow_refs_exist", not bad_flow, bad=bad_flow[:5])
    check("alert_rule_refs_equal_rule_hits", not bad_rules, bad=bad_rules[:5],
          alerts_with_rules=sum(bool(x["rule_hits"]) for x in alerts))

    # 2 ML scores preserved
    bundle = joblib.load(a.model)
    pos = {f: i for i, f in enumerate(table["flow_id"].astype(str))}
    scored = [x for x in alerts if x.get("rf_score") is not None]
    idx = np.array([pos[x["evidence_refs"][0][5:]] for x in scored])
    X = table.iloc[idx][bundle["feature_columns"]].apply(pd.to_numeric, errors="coerce")
    p = bundle["model"].predict_proba(X)[:, list(bundle["model"].classes_).index(1)]
    diff = np.abs(p - np.array([x["rf_score"] for x in scored]))
    check("rf_scores_preserved", float(diff.max(initial=0)) < 1e-9, scored=len(scored), max_abs_diff=float(diff.max(initial=0)),
          detectors=dict(Counter(x["detector"] for x in alerts)),
          rf_alerts_with_score=sum(x.get("rf_score") is not None for x in alerts if x["detector"] in ("rf", "hybrid")))

    # 3 incident links
    alert_ids = {x["message_id"] for x in alerts}
    unresolved = [(u["incident_id"], aid) for u in updates for aid in u["alert_ids"] if aid not in alert_ids]
    versions = defaultdict(list)
    for u in updates:
        versions[u["incident_id"]].append(u["version"])
    bad_versions = {k: v for k, v in versions.items() if sorted(v) != list(range(1, len(v) + 1))}
    inc_versions = {(u["incident_id"], u["version"]) for u in updates}
    bad_assess = [x["message_id"] for x in assessments if (x["incident_id"], x["incident_version"]) not in inc_versions]
    assess_ids = {x["message_id"] for x in assessments}
    bad_req = [r["message_id"] for r in requests if r["assessment_id"] not in assess_ids]
    check("incident_alert_ids_resolve", not unresolved, incidents=len(versions), unresolved=unresolved[:5])
    check("incident_versions_contiguous", not bad_versions, bad=list(bad_versions)[:5])
    check("assessments_point_at_stored_versions", not bad_assess, assessments=len(assessments), bad=bad_assess[:5])
    check("report_requests_point_at_assessments", not bad_req, requests=len(requests), bad=bad_req[:5])
    latest = {}
    for u in updates:
        if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
            latest[u["incident_id"]] = u
    in_incident = {aid for u in latest.values() for aid in u["alert_ids"]}
    check("alerts_outside_any_incident_reported", True, alerts_outside=len(alert_ids - in_incident),
          note="alerts the Investigation Agent left out of every incident (counted, not an error)")

    # 4 findings
    fpath = a.run / "behavioral_findings.json"
    findings = json.loads(fpath.read_text()) if fpath.exists() else []
    net_alerts = {x["message_id"] for x in alerts if x["network"] in {f["network"] for f in findings}}
    ids = [f["finding_id"] for f in findings]
    bad_aref = [f["finding_id"] for f in findings if not set(f["alert_refs"]) <= net_alerts]
    bad_iref = [f["finding_id"] for f in findings if not set(f["incident_refs"]) <= set(versions)]
    bad_eref = [f["finding_id"] for f in findings if any(r[5:] not in flows for r in f["evidence_refs"])]
    flow_to_alert = {x["evidence_refs"][0][5:]: x["message_id"] for x in alerts}
    bad_recompute = [f["finding_id"] for f in findings
                     if sorted(flow_to_alert[r[5:]] for r in f["evidence_refs"] if r[5:] in flow_to_alert) != f["alert_refs"]]
    check("finding_ids_unique", len(ids) == len(set(ids)), findings=len(ids))
    check("finding_alert_refs_are_stored_alerts", not bad_aref, bad=bad_aref[:5],
          alert_refs=sum(len(f["alert_refs"]) for f in findings))
    check("finding_incident_refs_are_stored_incidents", not bad_iref, bad=bad_iref[:5],
          findings_with_incident=sum(bool(f["incident_refs"]) for f in findings))
    check("finding_flow_refs_exist", not bad_eref, bad=bad_eref[:5])
    check("finding_alert_refs_equal_stored_alerts_on_its_flows", not bad_recompute, bad=bad_recompute[:5])

    # 5 evidence sources distinguishable
    prefix = {t: Counter(m["message_id"].split("-")[0] for m in ms) for t, ms in by_type.items()}
    producers = {t: Counter(m["producer"] for m in ms) for t, ms in by_type.items()}
    clash = [t for t, c in prefix.items() if len(c) != 1] + [t for t, c in producers.items() if len(c) != 1]
    all_prefixes = [next(iter(c)) for c in prefix.values() if len(c) == 1]
    kinds = Counter(f["kind"] for f in findings)
    check("evidence_sources_distinguishable", not clash and len(all_prefixes) == len(set(all_prefixes))
          and "fnd" not in all_prefixes and set(kinds) <= {"behavioral_anomaly"},
          id_prefixes={t: dict(c) for t, c in prefix.items()}, producers={t: dict(c) for t, c in producers.items()},
          finding_kinds=dict(kinds))

    # 6 idempotency on a disposable copy
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "copy.db"
        shutil.copyfile(db, copy)
        cm = SharedMemory(str(copy))
        n0 = len(cm.read())
        t = time.perf_counter()
        # Restart with the alert policy the run used (all3_live_summary.json); older runs
        # have no such entry and used the default "or" policy.
        summary_path = Path(a.run) / "all3_live_summary.json"
        run_summary = json.loads(summary_path.read_text()) if summary_path.exists() else {}
        policy = run_summary.get("decision_policy") or "or"
        context_model = run_summary.get("context_model") if policy == "contextual" else None
        again = DetectionAgent(a.model, cm, decision_policy=policy, context_model_path=context_model).run(
            table.drop(columns=["label", "label_raw"]))
        orch = Orchestrator(cm, InvestigationAgent(), ResponseAgent(), None)
        res = orch.run_once()
        timing["idempotent_rerun_s"] = round(time.perf_counter() - t, 1)
        n1 = len(cm.read())
        check("restart_writes_nothing_new", n1 == n0 and not res["errors"], messages_before=n0, messages_after=n1,
              detection_rerun_new_alerts=len(again), orchestrator={k: v for k, v in res.items() if k != "errors"})
    l1 = link_alerts_to_findings(alerts, findings)
    l2 = link_alerts_to_findings(list(reversed(alerts)), list(reversed(findings)))
    key = lambda r: sorted((x["alert_id"], x["finding_id"], x["relation"], x["strength"]) for x in r["links"])  # noqa: E731
    check("links_deterministic_under_reordering", key(l1) == key(l2), links=len(l1["links"]))

    # 7 failure handling on a new disposable database
    with tempfile.TemporaryDirectory() as tmp:
        fm = SharedMemory(str(Path(tmp) / "failure.db"))
        part = table.drop(columns=["label", "label_raw"]).sort_values("start_time").head(a.failure_slice)
        DetectionAgent(a.model, fm).run(part)
        orch = Orchestrator(fm, InvestigationAgent(), FlakyResponseAgent(fail_first=1), None)
        r1 = orch.run_once()
        n_inc = len({u["incident_id"] for u in fm.read("IncidentUpdate")})
        first = {"errors": len(r1["errors"]), "error_types": sorted({e["message_type"] for e in r1["errors"]}),
                 "assessments": len(fm.read("Assessment")), "incidents": n_inc}
        r2 = orch.run_once()
        r3 = Orchestrator(fm, InvestigationAgent(), ResponseAgent(), None).run_once()      # a restart after recovery
        assess = fm.read("Assessment")
        dup = [k for k, n in Counter((x["incident_id"], x["incident_version"]) for x in assess).items() if n > 1]
        check("agent_failure_reported_and_recovered",
              (first["errors"] == 1 and first["error_types"] == ["IncidentUpdate"] and not r2["errors"]
               and not r3["errors"] and len(assess) == n_inc and not dup) if n_inc else False,
              first_run=first, second_run={k: v for k, v in r2.items() if k != "errors"},
              restart={k: v for k, v in r3.items() if k != "errors"}, duplicates=dup, flows=len(part))

    # 8 missing evidence
    biggest = max(latest.values(), key=lambda u: len(u["alert_ids"]))
    stored = [x for x in alerts if x["message_id"] in set(biggest["alert_ids"])]
    half = stored[: len(stored) // 2]
    inv = investigate_incident(biggest, half, None)
    check("workflow_survives_missing_evidence",
          inv["linked_alerts"]["missing"] == len(stored) - len(half) and inv["linked_findings"]["available"] is False,
          incident=biggest["incident_id"], missing_alerts=inv["linked_alerts"]["missing"],
          uncertainty=inv["conclusion"]["uncertainty"])

    # 9 the original database is unchanged
    check("original_database_unchanged", sha(db) == digest_before, sha256=digest_before[:16])
    out = {"run": str(a.run), "database": str(db), "messages": len(msgs), "by_type": {t: len(v) for t, v in by_type.items()},
           "findings": len(findings), "checks": checks, "timing": timing,
           "passed": sum(c["ok"] for c in checks.values()), "failed": sum(not c["ok"] for c in checks.values())}
    (a.run / "integration_checks.json").write_text(json.dumps(out, indent=1, default=str) + "\n")
    print(f"{out['passed']} passed, {out['failed']} failed")
    if out["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
