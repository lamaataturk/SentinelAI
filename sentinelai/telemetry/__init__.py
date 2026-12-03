"""Optional, provenance-aware telemetry ingestion and correlation."""

from .ingest import NormalizedJsonlAdapter, NetflowFeatureAdapter, TelemetryIngestor
from .schema import EvidenceEvent, EvidenceProvenance
from .store import EvidenceConflict, EvidenceStore

__all__ = ["EvidenceEvent", "EvidenceProvenance", "EvidenceConflict", "EvidenceStore",
           "NormalizedJsonlAdapter", "NetflowFeatureAdapter", "TelemetryIngestor"]
