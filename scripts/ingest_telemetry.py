"""Ingest normalized telemetry into the existing shared SQLite memory."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402
from sentinelai.telemetry import EvidenceStore, NetflowFeatureAdapter, NormalizedJsonlAdapter, TelemetryIngestor  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="existing SentinelAI shared-memory SQLite file")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--jsonl", type=Path, help="normalized evidence JSONL (schema 1.0)")
    source.add_argument("--netflow-features", type=Path, help="features_<network>.csv[.gz]")
    parser.add_argument("--network", help="required with --netflow-features")
    parser.add_argument("--anomaly-model", type=Path,
                        help="optional trusted local model bundle; score linked NetFlow after ingestion")
    args = parser.parse_args(argv)
    if args.netflow_features and not args.network:
        parser.error("--network is required with --netflow-features")
    if args.anomaly_model and not args.network:
        parser.error("--network is required with --anomaly-model")

    memory = SharedMemory(args.db)
    store = EvidenceStore(args.db)
    ingestor = TelemetryIngestor(store)
    if args.jsonl:
        events = NormalizedJsonlAdapter(args.jsonl).events()
    else:
        flow_ids = {
            ref[5:] for alert in memory.read("Alert") if alert["network"] == args.network
            for ref in alert["evidence_refs"] if ref.startswith("flow:")
        }
        events = NetflowFeatureAdapter(args.netflow_features, args.network, flow_ids=flow_ids).events()
    result = ingestor.ingest_and_correlate(events, memory)
    if args.anomaly_model:
        from sentinelai.investigation.anomaly import AnomalyInvestigationAgent

        result["anomaly_signals"] = AnomalyInvestigationAgent(args.anomaly_model, args.db).run(args.network, memory)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
