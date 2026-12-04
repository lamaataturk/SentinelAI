"""Versioned, normalized event contract for optional multi-source telemetry.

These records live beside agent messages in SQLite. They are not agent messages and
do not alter the Alert/IncidentUpdate contracts.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

EVIDENCE_SCHEMA_VERSION = "1.0"
SOURCE_TYPES = {"netflow", "dns_resolver", "web_waf", "endpoint", "authentication", "firewall_proxy"}
ORIGINS = {"raw_telemetry", "source_alert", "analyst_observation", "synthetic_demo", "unverified_legacy"}
VERIFICATION = {"unverified", "verified"}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LABEL_KEYS = {"label", "label_raw", "ground_truth", "groundtruth"}
EVENT_TYPES = {
    "netflow": {"netflow.flow"},
    "dns_resolver": {"dns.query", "dns.response", "dns.alert"},
    "web_waf": {"web.request", "web.response", "waf.alert"},
    "endpoint": {"endpoint.process", "endpoint.file", "endpoint.network", "endpoint.alert"},
    "authentication": {"auth.login", "auth.session", "auth.privilege", "auth.alert"},
    "firewall_proxy": {"firewall.connection", "firewall.alert", "proxy.request", "proxy.response"},
}
ATTRIBUTE_FIELDS = {
    "netflow": {
        "duration_s", "bytes", "packets", "bytes_per_packet", "protocol",
        "win5_conn_count", "win5_distinct_dst_ports", "win5_distinct_dst_hosts",
        "win5_dns_count", "win5_dns_avg_bytes",
    },
    "dns_resolver": {"query_name", "query_type", "response_code", "answers", "query_bytes",
                     "response_bytes", "resolver", "client_process", "transaction_id"},
    "web_waf": {"method", "request_host", "path", "status_code", "rule_id", "action",
                 "request_id", "bytes_in", "bytes_out", "user_agent", "content_type"},
    "endpoint": {"action", "process_name", "process_id", "parent_process", "file_path",
                 "file_hash", "user", "command_line", "command_sha256"},
    "authentication": {"user", "action", "result", "auth_method", "session_id",
                        "source_interface", "privilege"},
    "firewall_proxy": {"action", "policy_id", "hostname", "url", "bytes_in", "bytes_out",
                        "session_id", "direction", "application"},
}


class EvidenceContractError(ValueError):
    """A normalized evidence record is malformed or contains prohibited fields."""


def _utc(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise EvidenceContractError(f"{name} must be ISO 8601 UTC ending in Z")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise EvidenceContractError(f"{name} is not a valid UTC timestamp") from exc


def _ip(value: str | None, name: str) -> None:
    if value is not None:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise EvidenceContractError(f"{name} is not a valid IP address") from exc


def _reject_labels(value: Any, where="attributes") -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).casefold() in _LABEL_KEYS:
                raise EvidenceContractError(f"{where} must not contain label fields")
            _reject_labels(item, where)
    elif isinstance(value, list):
        for item in value:
            _reject_labels(item, where)


@dataclass(frozen=True)
class EvidenceProvenance:
    origin: str
    source_id: str
    record_id: str
    verification_status: str = "unverified"
    artifact_ref: str | None = None
    artifact_sha256: str | None = None

    def validate(self) -> None:
        if self.origin not in ORIGINS:
            raise EvidenceContractError(f"origin must be one of {sorted(ORIGINS)}")
        if self.verification_status not in VERIFICATION:
            raise EvidenceContractError(f"verification_status must be one of {sorted(VERIFICATION)}")
        if not self.source_id.strip() or not self.record_id.strip():
            raise EvidenceContractError("provenance source_id and record_id are required")
        if self.artifact_sha256 is not None and not _SHA256.fullmatch(self.artifact_sha256):
            raise EvidenceContractError("artifact_sha256 must be a lowercase SHA-256 hex digest")
        if self.origin == "synthetic_demo" and self.verification_status == "verified":
            raise EvidenceContractError("synthetic demonstration evidence cannot be verified")


@dataclass(frozen=True)
class EvidenceEvent:
    event_id: str
    source_type: str
    event_type: str
    observed_at: str
    network: str
    provenance: EvidenceProvenance
    host_id: str | None = None
    hostname: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    identifiers: dict[str, str] = field(default_factory=dict)
    attributes: dict[str, Any] = field(default_factory=dict)
    schema_version: str = EVIDENCE_SCHEMA_VERSION
    ingested_at: str | None = None

    @property
    def evidence_ref(self) -> str:
        flow_id = self.identifiers.get("flow_id") if self.source_type == "netflow" else None
        return f"flow:{flow_id}" if flow_id else f"raw_log:{self.provenance.source_id}/{self.event_id}"

    def validate(self) -> None:
        if self.schema_version != EVIDENCE_SCHEMA_VERSION:
            raise EvidenceContractError(f"unsupported evidence schema_version {self.schema_version!r}")
        if self.source_type not in SOURCE_TYPES:
            raise EvidenceContractError(f"source_type must be one of {sorted(SOURCE_TYPES)}")
        if self.event_type not in EVENT_TYPES[self.source_type]:
            raise EvidenceContractError(f"event_type {self.event_type!r} is not valid for {self.source_type}")
        if not self.event_id.strip() or not self.event_type.strip() or not self.network.strip():
            raise EvidenceContractError("event_id, event_type, and network are required")
        _utc(self.observed_at, "observed_at")
        if self.ingested_at is not None:
            _utc(self.ingested_at, "ingested_at")
        for name in ("src_ip", "dst_ip"):
            _ip(getattr(self, name), name)
        for name in ("src_port", "dst_port"):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or not 0 <= value <= 65535):
                raise EvidenceContractError(f"{name} must be an integer from 0 through 65535")
        if not isinstance(self.identifiers, dict) or not isinstance(self.attributes, dict):
            raise EvidenceContractError("identifiers and attributes must be objects")
        extra_attributes = set(self.attributes) - ATTRIBUTE_FIELDS[self.source_type]
        if extra_attributes:
            raise EvidenceContractError(f"unsupported {self.source_type} attributes: {sorted(extra_attributes)}")
        if any(not isinstance(k, str) or not isinstance(v, str) for k, v in self.identifiers.items()):
            raise EvidenceContractError("identifiers must map strings to strings")
        _reject_labels(self.identifiers, "identifiers")
        _reject_labels(self.attributes)
        self.provenance.validate()

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict) -> "EvidenceEvent":
        if not isinstance(value, dict):
            raise EvidenceContractError("normalized event must be an object")
        item = dict(value)
        provenance = item.get("provenance")
        if not isinstance(provenance, dict):
            raise EvidenceContractError("provenance object is required")
        try:
            event = cls(**{**item, "provenance": EvidenceProvenance(**provenance)})
        except TypeError as exc:
            raise EvidenceContractError(f"normalized event fields are invalid: {exc}") from exc
        event.validate()
        return event
