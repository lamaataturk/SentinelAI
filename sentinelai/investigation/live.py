"""ALL-3: the Investigation Agent's live-mode adapter, run(message, memory).

The correlation rules (correlation.py) work on a table of alerts. In live mode the
orchestrator hands the agent one Alert message at a time. This adapter:

1. turns the stored Alert messages of the message's network into the alerts table
   (alerts_frame). Both producers are accepted:
     * Detection Agent alerts (detector rf / rules / hybrid): the machine is the flow's
       src_ip, the alert type is "Detection Agent: <rule IDs>" (or "Random Forest"),
       and every IP is kept.
     * IDS alerts (detector ids, producer ait_ids_loader): read back exactly as
       incident_updates.alert_message() wrote them.
2. runs the unchanged correlation rules on the whole network, as the batch runs do,
3. maps every incident with Omar's O-3 mapper, reading the ORIGINAL Alert messages,
   so Detection Agent rule hits, RF scores and flow: references reach the mapper,
4. writes an IncidentUpdate only when an incident is new or its content changed
   (then as version n + 1). An incident that no longer exists after re-investigation
   (for example merged into an earlier one by Rule 5) gets a final "closed" version.

Incident IDs are stable: inc-<network>-<12 hex of SHA-256 of the incident's earliest
alert ID>. Running again on the same alerts writes nothing (idempotent), so an
orchestrator restart never duplicates messages.

The agent reads only Alert messages; it never sees labels.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone

import pandas as pd

from sentinelai.contracts.messages import SCHEMA_VERSION, validate_message

from .correlation import CorrelationConfig, investigate
from .incident_updates import incident_updates
from .knowledge import DETECTION_SIGNATURE_PREFIX, EvidenceObservation

FLOW_DETECTORS = {"rf", "rules", "hybrid", "context"}
_CONTENT_EXCLUDED = {"message_id", "created_at", "version"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _epoch_seconds(ts: str) -> float:
    return pd.Timestamp(ts).timestamp()


def alert_type(alert: dict) -> tuple[str, str]:
    """(short, signature) of one Alert message, the alert type used by the correlation rules."""
    if alert["detector"] in FLOW_DETECTORS:
        rules = list(alert["rule_hits"])
        if rules:
            return "DET-" + "+".join(rules), DETECTION_SIGNATURE_PREFIX + " + ".join(rules)
        if alert["detector"] == "context":
            # Raised by host / DNS context only; no rule, so no technique evidence (O-1).
            return "DET-CTX", DETECTION_SIGNATURE_PREFIX + "Context model"
        return "DET-RF", DETECTION_SIGNATURE_PREFIX + "Random Forest"
    signature = alert.get("signature") or ""
    summary = alert.get("summary") or ""
    suffix = f": {signature}"
    short = summary[: -len(suffix)] if signature and summary.endswith(suffix) else signature
    return short or "unknown", signature or short or "unknown"


def alerts_frame(alerts: Iterable[dict]) -> pd.DataFrame:
    """Alert messages -> the table the correlation rules read (one row per alert)."""
    rows = []
    for alert in alerts:
        short, signature = alert_type(alert)
        flow = alert["detector"] in FLOW_DETECTORS
        host = alert.get("hostname") or (alert["src_ip"] if flow else alert.get("host_ip")) \
            or alert.get("src_ip") or alert.get("dst_ip")
        rows.append({
            "alert_id": alert["message_id"],
            "network": alert["network"],
            "ts": _epoch_seconds(alert["first_seen"]),
            "time": alert["first_seen"],
            "ids_source": alert.get("ids_source") or ("detection_agent" if flow else None),
            "signature": signature,
            "short": short,
            "host": host,
            "host_ip": alert.get("host_ip") or (alert["src_ip"] if flow else None),
            "src_ip": alert.get("src_ip"),
            "dst_ip": alert.get("dst_ip"),
        })
    columns = ["alert_id", "network", "ts", "time", "ids_source", "signature", "short",
               "host", "host_ip", "src_ip", "dst_ip"]
    frame = pd.DataFrame(rows, columns=columns)
    return frame.sort_values(["ts", "alert_id"], kind="stable").reset_index(drop=True)


def stable_incident_id(network: str, first_alert_id: str) -> str:
    key = hashlib.sha256(f"{network}|{first_alert_id}".encode()).hexdigest()[:12]
    return f"inc-{network}-{key}"


def _content(message: dict) -> dict:
    return {k: v for k, v in message.items() if k not in _CONTENT_EXCLUDED}


class InvestigationAgent:
    """Orchestrator adapter for the Investigation Agent (L-3 interface).

    external_sources: IPs known to be outside the network, either one iterable for all
        networks or {network: iterable}. Network context for the O-3 mapper.
    reviewed_observations: EvidenceObservations from analyst review or host telemetry.
        Adding some later (add_reviewed_observations) makes the next run write a new
        incident version when they change what the mapper concludes.
    dns_rule_match: "any" (default: one DNS rule gives weak T1048) or "all" (original O-3 rule).
    """

    def __init__(self, cfg: CorrelationConfig = CorrelationConfig(), *, external_sources=(),
                 reviewed_observations: Iterable = (), dns_rule_match: str = "any"):
        self.cfg = cfg
        self.dns_rule_match = dns_rule_match
        self._external = external_sources
        self._reviewed = list(reviewed_observations)
        self._investigated: dict[str, frozenset] = {}

    def add_reviewed_observations(self, observations: Iterable) -> None:
        self._reviewed.extend(observations)
        self._investigated.clear()          # the next Alert re-investigates its network

    def _external_for(self, network: str):
        if isinstance(self._external, Mapping):
            return tuple(self._external.get(network, ()))
        return tuple(self._external)

    def run(self, message: dict, memory) -> list[dict]:
        if not isinstance(message, dict) or message.get("message_type") != "Alert":
            raise ValueError("InvestigationAgent.run requires an Alert message")
        problems = validate_message(message)
        if problems:
            raise ValueError("; ".join(problems))
        network = message["network"]
        if message["message_id"] in self._investigated.get(network, frozenset()):
            return []          # already part of the last investigation of this network
        return self.investigate_network(network, memory)

    def investigate_network(self, network: str, memory) -> list[dict]:
        """Re-investigate every stored alert of one network; write new/changed incidents."""
        alerts = [m for m in memory.read("Alert") if m["network"] == network]
        if not alerts:
            return []
        by_id = {m["message_id"]: m for m in alerts}
        memory.add_investigation_observations(
            observation for observation in self._reviewed if observation.alert_id in by_id
        )
        stored_observations = [
            EvidenceObservation(**observation)
            for observation in memory.investigation_observations()
            if observation["alert_id"] in by_id
        ]
        table = alerts_frame(alerts)
        a, g, links, inc = investigate(table, self.cfg)
        drafts = incident_updates(a, g, links, inc, network,
                                  external_sources=self._external_for(network),
                                  alert_messages=by_id,
                                  reviewed_observations=stored_observations,
                                  dns_rule_match=self.dns_rule_match)

        latest = {}
        pattern = re.compile(rf"^inc-{re.escape(network)}-[0-9a-f]{{12}}$")
        for update in memory.read("IncidentUpdate"):
            if update["network"] == network and pattern.match(update["incident_id"]):
                known = latest.get(update["incident_id"])
                if known is None or update["version"] > known["version"]:
                    latest[update["incident_id"]] = update

        written, current, home_of_alert = [], set(), {}
        for draft in drafts:
            incident_id = stable_incident_id(network, draft["alert_ids"][0])
            draft["incident_id"] = incident_id
            current.add(incident_id)
            home_of_alert.update({alert_id: incident_id for alert_id in draft["alert_ids"]})
            written += self._write_if_changed(draft, latest.get(incident_id), memory)

        for incident_id, previous in sorted(latest.items()):
            if incident_id in current or previous["status"] == "closed":
                continue
            homes = sorted({home_of_alert[x] for x in previous["alert_ids"] if x in home_of_alert})
            note = ("Closed by re-investigation: its alerts are now part of " + ", ".join(homes) + "."
                    if homes else "Closed by re-investigation: its alerts no longer form a non-routine incident.")
            closed = dict(_content(previous), status="closed",
                          uncertainty_notes=(previous["uncertainty_notes"] + " " + note).strip())
            written += self._write_if_changed(closed, previous, memory)

        self._investigated[network] = frozenset(by_id)
        return written

    @staticmethod
    def _write_if_changed(draft: dict, previous: dict | None, memory) -> list[dict]:
        if previous is not None and _content(previous) == _content(draft):
            return []
        version = 1 if previous is None else previous["version"] + 1
        key = draft["incident_id"][len("inc-"):]
        message = dict(_content(draft), message_id=f"incupd-{key}-v{version}", message_type="IncidentUpdate",
                       schema_version=SCHEMA_VERSION, created_at=_now(), version=version)
        problems = validate_message(message)
        if problems:
            raise ValueError("Investigation Agent produced an invalid IncidentUpdate: " + "; ".join(problems))
        memory.write(message)
        return [message]
