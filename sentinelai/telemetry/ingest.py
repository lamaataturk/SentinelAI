"""Adapters for available NetFlow and the normalized JSONL input contract."""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

import pandas as pd

from sentinelai.contracts.features import FLOW_FEATURES, ID_COLUMNS, WINDOW_FEATURES
from sentinelai.contracts.evidence import EvidenceContractError, EvidenceEvent, EvidenceProvenance

from .store import EvidenceStore, _build_correlation_index, correlate_event


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class NormalizedJsonlAdapter:
    """Read UTF-8 JSONL where each line conforms to EvidenceEvent schema v1.0."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def events(self) -> Iterator[EvidenceEvent]:
        with self.path.open("r", encoding="utf-8") as stream:
            for number, line in enumerate(stream, start=1):
                if not line.strip():
                    continue
                try:
                    event = EvidenceEvent.from_dict(json.loads(line))
                    yield replace(event, ingested_at=event.ingested_at or _utc_now())
                except (json.JSONDecodeError, EvidenceContractError) as exc:
                    raise EvidenceContractError(f"{self.path.name}:{number}: {exc}") from exc


class NetflowFeatureAdapter:
    """Yield normalized NetFlow events without reading training/evaluation labels."""

    COLUMNS = ID_COLUMNS + FLOW_FEATURES + WINDOW_FEATURES

    def __init__(self, path: str | Path, network: str, *, flow_ids: Iterable[str] | None = None,
                 chunksize: int = 20_000):
        self.path = Path(path)
        self.network = network
        self.flow_ids = set(flow_ids) if flow_ids is not None else None
        self.chunksize = chunksize

    def events(self) -> Iterator[EvidenceEvent]:
        digest = hashlib.sha256()
        with self.path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        source_hash = digest.hexdigest()
        found = set()
        for chunk in pd.read_csv(self.path, usecols=self.COLUMNS, chunksize=self.chunksize):
            if self.flow_ids is not None:
                chunk = chunk[chunk["flow_id"].isin(self.flow_ids)]
            for row in chunk.to_dict("records"):
                if str(row["network"]) != self.network:
                    continue
                flow_id = str(row["flow_id"])
                found.add(flow_id)
                attrs = {name: (None if pd.isna(row[name]) else row[name].item()
                                if hasattr(row[name], "item") else row[name])
                         for name in (FLOW_FEATURES + WINDOW_FEATURES) if name != "dst_port"}
                event = EvidenceEvent(
                    event_id=flow_id, source_type="netflow", event_type="netflow.flow",
                    observed_at=str(row["start_time"]), network=self.network,
                    host_id=str(row["src_ip"]), src_ip=str(row["src_ip"]), dst_ip=str(row["dst_ip"]),
                    src_port=int(row["src_port"]), dst_port=int(row["dst_port"]),
                    identifiers={"flow_id": flow_id}, attributes=attrs,
                    provenance=EvidenceProvenance(
                        origin="raw_telemetry", source_id=f"ait-netflow:{self.network}",
                        record_id=flow_id, verification_status="unverified",
                        artifact_ref=self.path.name, artifact_sha256=source_hash,
                    ), ingested_at=_utc_now(),
                )
                event.validate()
                yield event
        if self.flow_ids is not None:
            missing = self.flow_ids - found
            if missing:
                raise EvidenceContractError(f"feature file is missing {len(missing)} requested flow IDs")


class TelemetryIngestor:
    def __init__(self, store: EvidenceStore):
        self.store = store

    def ingest(self, events: Iterable[EvidenceEvent], *, allow_synthetic: bool = False) -> dict:
        return self.store.append(events, allow_synthetic=allow_synthetic)

    def ingest_jsonl(self, path: str | Path, *, allow_synthetic: bool = False) -> dict:
        return self.ingest(NormalizedJsonlAdapter(path).events(), allow_synthetic=allow_synthetic)

    def ingest_and_correlate(self, events: Iterable[EvidenceEvent], memory, *,
                             allow_synthetic: bool = False, window_seconds: int = 900) -> dict:
        batch = list(events)
        result = self.ingest(batch, allow_synthetic=allow_synthetic)
        if not batch:
            return {**result, "links": 0, "ambiguous": 0, "unmatched": 0}
        latest = {}
        for update in memory.read("IncidentUpdate"):
            previous = latest.get(update["incident_id"])
            if previous is None or update["version"] > previous["version"]:
                latest[update["incident_id"]] = update
        incidents = list(latest.values())
        alerts = memory.read("Alert")
        correlation_index = _build_correlation_index(incidents, alerts)
        linked = ambiguous = unmatched = 0
        pending_links = []
        for event in batch:
            if event.provenance.origin == "synthetic_demo":
                continue
            matches = correlate_event(event, incidents, alerts, window_seconds=window_seconds,
                                      _index=correlation_index)
            if not matches:
                unmatched += 1
            for match in matches:
                pending_links.append((event, match["incident_id"], match["version"],
                                      match["method"], match["status"], match["matched_alert_id"]))
                linked += 1
                ambiguous += match["status"] == "ambiguous"
        self.store.link_many(pending_links)
        return {**result, "links": linked, "ambiguous": ambiguous, "unmatched": unmatched}
