"""Opt-in scoring of already-ingested NetFlow evidence for incident triage.

    python scripts/enrich_incidents_anomalies.py --db shared.db --model outputs/investigation_iforest/investigation_iforest.joblib --network fox

The command reads no dataset labels, writes only append-only anomaly signal rows,
and never changes Alert/IncidentUpdate/Assessment messages or severity.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.investigation.anomaly import AnomalyInvestigationAgent
from sentinelai.platform.shared_memory import SharedMemory


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", type=Path, required=True, help="shared SQLite memory with correlated evidence")
    parser.add_argument("--model", type=Path, required=True, help="trusted local anomaly bundle")
    parser.add_argument("--network", required=True, help="network key to score")
    args = parser.parse_args(argv)
    if not args.db.is_file():
        parser.error("--db must name an existing shared-memory database")
    if not args.model.is_file():
        parser.error("--model must name an existing trusted local bundle")
    agent = AnomalyInvestigationAgent(args.model, args.db)
    result = agent.run(args.network, SharedMemory(args.db))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
