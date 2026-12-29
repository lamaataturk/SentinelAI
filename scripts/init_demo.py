"""L-6: build (or refresh) the persistent demo database from the fixtures.

    python scripts/init_demo.py            # safe to run again: nothing is duplicated
    python scripts/init_demo.py --reset    # delete the DEMO database and reports first

What it does
1. Opens data/platform/demo/sentinelai_demo.db (or --db).
2. Refuses to touch a database that holds data not marked as demo fixtures.
3. Writes every fixture message through SharedMemory.write() (contract-checked).
   Messages already stored with the same content are skipped.
4. Loads flow IDs from fixtures/features_sample.csv for flow evidence checks.
5. Runs the existing EvidenceValidator, then the existing Reporting Agent for each
   ReportRequest whose assessment matches the latest incident version.

Fixture data is invented. Its Random Forest scores are hand-written, not model output.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinelai.platform.config import FIXTURES_DIR, Settings, load_flow_ids  # noqa: E402
from sentinelai.platform.metadata import get_meta, message_count, set_meta, utc_now  # noqa: E402
from sentinelai.platform.reviews import ReviewStore  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.reporting.reporting_agent import ReportingAgent  # noqa: E402
from sentinelai.response.enforcement import SimulatedEnforcement  # noqa: E402
from sentinelai.reporting.traceability import EvidenceValidator  # noqa: E402

FIXTURE_FILES = ("alerts.json", "incident_updates.json", "assessments.json", "report_requests.json",
                 "containment_actions.json")


class InitError(RuntimeError):
    pass


def initialise(db_path: Path, reports_dir: Path, fixtures_dir: Path = FIXTURES_DIR,
               reset: bool = False, log=print, extras: bool = False) -> dict:
    """extras=True also loads fixtures/demo_extras.json and fixtures/behavioral_findings.json
    (the DEMONSTRATION data for the live feed, adaptive rules, timing, findings, evaluation and a
    held containment action). The command line and the dashboard's Demo reset use it; the base
    fixtures alone (extras=False) stay what the automated tests check."""
    db_path, reports_dir = Path(db_path), Path(reports_dir)

    source = get_meta(db_path, "data_source")
    stored = message_count(db_path)
    if stored and source != "fixtures":
        raise InitError(
            f"{db_path} already holds {stored} message(s) that are not marked as demo fixtures. "
            "It will not be changed. Use another --db path for the demo."
        )

    if reset:
        if db_path.exists():
            _empty_database(db_path)          # in place: works while the demo API has the file open
            log(f"Emptied demo database {db_path.name}")
        for extra in ("behavioral_findings.json", "live_summary.json"):
            (db_path.parent / extra).unlink(missing_ok=True)
        evaluation = db_path.parent / "evaluation"
        if evaluation.is_dir():
            for item in evaluation.iterdir():
                item.unlink()
        if reports_dir.is_dir():
            old = list(reports_dir.glob("repreq-*.md"))
            for report in old:
                report.unlink()
            log(f"Removed {len(old)} generated demo report(s)")

    db_path.parent.mkdir(parents=True, exist_ok=True)
    memory = SharedMemory(str(db_path))
    ReviewStore(str(db_path)).initialize()  # create the review table explicitly (opening creates nothing)
    set_meta(db_path, "data_source", "fixtures")

    added = skipped = 0
    for filename in FIXTURE_FILES:
        for message in json.loads((fixtures_dir / filename).read_text(encoding="utf-8")):
            existing = memory.get(message["message_id"])
            if existing is not None:
                if existing != message:
                    raise InitError(
                        f"{message['message_id']} is stored with different content than {filename}. "
                        "Run with --reset to rebuild the demo database."
                    )
                skipped += 1
                continue
            memory.write(message)
            added += 1
    if extras and (fixtures_dir / "demo_extras.json").is_file():
        for message in json.loads((fixtures_dir / "demo_extras.json").read_text(encoding="utf-8")).get(
                "extra_messages", []):
            existing = memory.get(message["message_id"])
            if existing is None:
                memory.write(message)
                added += 1
            elif existing == message:
                skipped += 1
            else:
                raise InitError(f"{message['message_id']} is stored with different content than demo_extras.json. "
                                "Run with --reset to rebuild the demo database.")
    log(f"Fixture messages: {added} added, {skipped} already present")
    # The simulated enforcement layer is a projection of the ContainmentAction messages.
    applied = SimulatedEnforcement(str(db_path)).rebuild(memory)
    log(f"Simulated containment layer: {applied} action message(s) applied (nothing real is changed)")

    flow_ids = load_flow_ids(fixtures_dir / "features_sample.csv")
    log(f"Flow IDs available for evidence checks: {len(flow_ids or ())}")

    validation = EvidenceValidator().validate(memory, flow_ids)
    log(f"Evidence validation: {'passed' if validation['valid'] else 'FAILED'} "
        f"({validation['messages_checked']} messages checked)")
    for error in validation["errors"]:
        log(f"  - {error}")

    generated, not_current = [], []
    if validation["valid"]:
        agent = ReportingAgent(reports_dir, flow_ids=flow_ids)
        for request in memory.read("ReportRequest"):
            assessment = memory.get(request["assessment_id"])
            incident = memory.latest_incident(request["incident_id"])
            if not assessment or not incident or assessment["incident_version"] != incident["version"]:
                not_current.append(request["message_id"])
                continue
            path = agent.run(request, memory)
            generated.append(path.name)
            log(f"Report generated: {path.name}")
    for request_id in not_current:
        log(f"Skipped {request_id}: its assessment is not for the latest incident version")

    extras = load_demo_extras(db_path, fixtures_dir, memory, log) if extras else {}
    set_meta(db_path, "initialised_at", utc_now())
    return {"added": added, "skipped": skipped, "reports": generated,
            "validation_passed": validation["valid"], "flow_ids": len(flow_ids or ()), "extras": extras}


def _empty_database(db_path: Path) -> None:
    """Drop every table of the DEMO database (the caller has checked it holds only fixtures)."""
    import sqlite3
    from contextlib import closing
    with closing(sqlite3.connect(str(db_path), timeout=30)) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' "
                                             "AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            conn.execute(f'DROP TABLE IF EXISTS "{table}"')
        conn.commit()
        conn.execute("VACUUM")


def _epoch(iso: str) -> float:
    from datetime import datetime
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


def load_demo_extras(db_path: Path, fixtures_dir: Path, memory, log=print) -> dict:
    """DEMONSTRATION data for the pages the fixture messages alone leave empty: live replay status,
    adaptive-rule versions, illustrative stage timings, behavioural findings and an evaluation of the
    fixture alerts against the fixture labels. Counts are derived from the stored fixtures, never typed in."""
    import csv
    import shutil
    from collections import Counter

    extras_path = fixtures_dir / "demo_extras.json"
    if not extras_path.is_file():
        return {}
    extras = json.loads(extras_path.read_text(encoding="utf-8"))
    network = extras["network"]
    with open(fixtures_dir / "features_sample.csv", newline="", encoding="utf-8") as fh:
        flows = list(csv.DictReader(fh))
    messages = memory.read()
    counts = Counter(m["message_type"] for m in messages)
    alerts = [m for m in messages if m["message_type"] == "Alert"]
    done = {}

    # 1. adaptive rules: versions, a safety event and analyst feedback (only once)
    from sentinelai.detection.adaptive import ThresholdStore
    store = ThresholdStore(str(db_path))
    if not store.latest_version(network):
        for version in extras.get("threshold_versions", []):
            store.write_version(network, version["changes"], event_time=version.get("event_time"))
        for event in extras.get("threshold_events", []):
            store.add_event(network, event["rule_id"], event["kind"], event["detail"], event.get("event_time"))
        for row in extras.get("feedback", []):
            store.add_feedback(row["alert_id"], network, row["verdict"], row.get("analyst", ""), row.get("comment", ""))
    done["threshold_versions"] = store.latest_version(network)

    # 2. illustrative stage timings, derived from the fixture messages with fixed offsets
    from sentinelai.platform.timing import TimingStore
    timing = TimingStore(str(db_path))
    off = extras.get("illustrative_timings_s", {})
    if not timing.rows():
        flow_rows, written, alert_wall = [], [], {}
        for a in alerts:
            flow_ref = next((r[5:] for r in a["evidence_refs"] if r.startswith("flow:")), None)
            event = _epoch(a["first_seen"])
            ingest = event + off.get("ingest_after_event", 0.0)
            detection = ingest + off.get("feature_extraction_and_scoring", 0.0)
            wall = detection + off.get("alert_written_after_scoring", 0.0)
            alert_wall[a["message_id"]] = wall
            flow_rows.append((flow_ref, a["message_id"], event, ingest, detection, event))
            written.append(([a], wall))
        update_wall, assess_wall = {}, {}
        for u in sorted((m for m in messages if m["message_type"] == "IncidentUpdate"), key=lambda m: m["version"]):
            wall = max(alert_wall.get(x, 0.0) for x in u["alert_ids"]) + off.get("investigation_after_last_alert", 0.0)
            update_wall[(u["incident_id"], u["version"])] = wall
            written.append(([u], wall))
        for s_ in (m for m in messages if m["message_type"] == "Assessment"):
            wall = update_wall.get((s_["incident_id"], s_["incident_version"]), 0.0) + off.get("response_after_investigation", 0.0)
            assess_wall[s_["message_id"]] = wall
            written.append(([s_], wall))
        for c in (m for m in messages if m["message_type"] == "ContainmentAction" and m["producer"] == "response_agent"):
            written.append(([c], assess_wall.get(c["assessment_id"], 0.0) + off.get("containment_after_assessment", 0.0)))
        timing.record_flows(flow_rows)
        for batch, wall in written:
            timing.record_messages(batch, wall=wall)
        for r in (m for m in messages if m["message_type"] == "ReportRequest"):
            if r["assessment_id"] in assess_wall:
                timing.record_report(r["message_id"], r["incident_id"],
                                     wall=assess_wall[r["assessment_id"]] + off.get("report_after_assessment", 0.0))
    done["timing_rows"] = len(timing.rows())

    # 3. live replay status (illustrative), with every count taken from the stored fixtures
    ls = extras.get("live_status")
    if ls:
        starts = sorted(f["start_time"] for f in flows)
        wall_s = float(ls["illustrative_wall_seconds"])
        status = {
            "state": ls["state"], "network": network, "speed": ls["speed"],
            "flows_total": len(flows), "flows_processed": len(flows), "alerts_written": counts.get("Alert", 0),
            "threshold_changes": max(0, done["threshold_versions"] - 1),
            "replay_clock": ls["replay_end"], "first_event": starts[0], "last_event": starts[-1],
            "elapsed_s": wall_s, "flows_per_s": round(len(flows) / wall_s, 2) if wall_s else None,
            "max_replay_lag_s": ls["max_replay_lag_s"],
            "dispatcher": {t: counts.get(t, 0) for t in ("Alert", "IncidentUpdate", "Assessment",
                                                         "ContainmentAction", "ReportRequest")},
            "dispatcher_errors": 0, "updated_at": utc_now(), "demonstration": True, "note": ls["note"]}
        set_meta(db_path, "live_status", json.dumps(status))
        (db_path.parent / "live_summary.json").write_text(json.dumps({
            "network": network, "source": "fixtures/features_sample.csv (DEMONSTRATION)",
            "model": "fixtures (hand-written Random Forest scores)", "demonstration": True,
            "note": ls["note"], "status": status, "wall_s": wall_s, "dispatcher_errors": []}, indent=2) + "\n")
        done["live_status"] = True

    # 4. behavioural findings (DEMONSTRATION file next to the demo database)
    findings = fixtures_dir / "behavioral_findings.json"
    if findings.is_file():
        shutil.copyfile(findings, db_path.parent / "behavioral_findings.json")
        done["findings"] = len(json.loads(findings.read_text(encoding="utf-8"))["findings"])

    # 5. correlated telemetry and Isolation Forest signals: the REAL ingest + the trained investigation
    #    model (outputs/investigation_iforest) run on the fixture flows, exactly as scripts/ingest_telemetry.py
    from sentinelai.telemetry import EvidenceStore, NetflowFeatureAdapter, TelemetryIngestor
    from sentinelai.platform.sqlite_access import connect_readonly, table_exists
    conn = connect_readonly(db_path)
    linked = bool(conn and table_exists(conn, "evidence_links")
                  and conn.execute("SELECT COUNT(*) FROM evidence_links").fetchone()[0])
    if conn is not None:
        conn.close()
    if not linked:
        flow_ids = {ref[5:] for a in alerts if a["network"] == network
                    for ref in a["evidence_refs"] if ref.startswith("flow:")}
        events = NetflowFeatureAdapter(fixtures_dir / "features_sample.csv", network, flow_ids=flow_ids).events()
        done["telemetry"] = TelemetryIngestor(EvidenceStore(str(db_path))).ingest_and_correlate(events, memory)["links"]
        model = ROOT / "outputs" / "investigation_iforest" / "investigation_iforest.joblib"
        if model.is_file():
            from sentinelai.investigation.anomaly import AnomalyInvestigationAgent
            done["anomaly_signals"] = AnomalyInvestigationAgent(model, str(db_path)).run(network, memory)[
                "signals_inserted"]
        else:
            done["anomaly_signals"] = f"skipped (no model at {model})"

    # 6. evaluation of the fixture alerts against the fixture labels (computed, never typed in)
    done["evaluation"] = _demo_evaluation(db_path.parent / "evaluation", flows, alerts)
    log("Demo extras (DEMONSTRATION data): " + ", ".join(f"{k}={v}" for k, v in done.items()))
    return done


def _demo_evaluation(out: Path, flows: list[dict], alerts: list[dict]) -> dict:
    """Confusion matrix of the stored fixture alerts against the labels in features_sample.csv,
    in the same files scripts/evaluate_detection.py writes. A flow counts as flagged by an approach
    when a stored alert of that approach cites it."""
    import pandas as pd
    from sentinelai.detection.evaluation import evaluate_predictions

    out.mkdir(parents=True, exist_ok=True)
    by_flow: dict[str, set] = {}
    for a in alerts:
        for ref in a["evidence_refs"]:
            if ref.startswith("flow:"):
                by_flow.setdefault(ref[5:], set()).add(a["detector"])
    approaches = {"Hybrid OR (stored demo alerts)": {"rf", "rules", "hybrid", "context"},
                  "Random Forest part (rf or hybrid alerts)": {"rf", "hybrid"},
                  "Rules part (rules or hybrid alerts)": {"rules", "hybrid"}}
    y = [int(f["label"]) for f in flows]
    rows = []
    for name, detectors in approaches.items():
        pred = [int(bool(by_flow.get(f["flow_id"], set()) & detectors)) for f in flows]
        rows.append({"network": "ALL TEST", "approach": name, **evaluate_predictions(y, pred)})
        rows.append({"network": flows[0]["network"], "approach": name, **evaluate_predictions(y, pred)})
    pd.DataFrame(rows).to_csv(out / "confusion_per_network.csv", index=False)
    attack = [f for f in flows if f["label"] == "1"]
    per = {}
    for f in attack:
        per.setdefault(f["label_raw"], []).append(f)
    pd.DataFrame([{"attack_label": k, "flows": len(v), "networks": v[0]["network"],
                   "recall Hybrid OR (stored demo alerts)": sum(1 for f in v if f["flow_id"] in by_flow) / len(v)}
                  for k, v in per.items()]).to_csv(out / "recall_per_attack_type.csv", index=False)
    benign = {}
    for f in flows:
        if f["label"] == "0":
            benign.setdefault(f["label_raw"], []).append(f)
    pd.DataFrame([{"benign_label": k, "flows": len(v),
                   "false positives Hybrid OR (stored demo alerts)": sum(1 for f in v if f["flow_id"] in by_flow)}
                  for k, v in benign.items()]).to_csv(out / "false_positives_by_type.csv", index=False)
    (out / "DEMONSTRATION.txt").write_text(
        "Demo Mode evaluation: the fixture alerts (hand-written) scored against the fixture labels of\n"
        "fixtures/features_sample.csv (32 invented flows). It shows how the evaluation page works; it is\n"
        "NOT the trained Random Forest's performance (see outputs/evaluation/ in Live mode).\n", encoding="utf-8")
    total = rows[0]
    return f"tp={total['tp']} fp={total['fp']} fn={total['fn']} tn={total['tn']}"


def main(argv=None) -> int:
    demo = Settings.for_mode("demo")
    parser = argparse.ArgumentParser(description="Initialise the SentinelAI demo database from fixtures.")
    parser.add_argument("--db", type=Path, default=demo.db_path, help="demo database file")
    parser.add_argument("--reports-dir", type=Path, default=demo.reports_dir, help="demo reports folder")
    parser.add_argument("--reset", action="store_true", help="delete the demo database and reports first")
    parser.add_argument("--no-extras", action="store_true",
                        help="load only the base fixtures (no DEMONSTRATION live feed, rules, timing, findings, "
                             "evaluation or held action)")
    args = parser.parse_args(argv)

    live = Settings.for_mode("live")
    if args.db.resolve() == Path(live.db_path).resolve():
        print("Refusing to load fixtures into the live database.", file=sys.stderr)
        return 2
    try:
        result = initialise(args.db, args.reports_dir, reset=args.reset, extras=not args.no_extras)
    except InitError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"\nDemo database ready: {args.db}")
    print(f"Reports folder:      {args.reports_dir}")
    print("All demo data is synthetic (fixtures), not real agent output.")
    return 0 if result["validation_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
