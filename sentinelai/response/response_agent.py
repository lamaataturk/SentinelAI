"""Explain incident severity and write versioned Assessments to shared memory."""
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from sqlite3 import IntegrityError
from uuid import NAMESPACE_URL, uuid5

import logging
import re

from sentinelai.contracts.messages import KILL_CHAIN_STAGES, SCHEMA_VERSION, validate_message
from sentinelai.response.recommendations import build_recommendations
from sentinelai.response.risk import assess_risk

log = logging.getLogger("sentinelai.response")

# Least privilege, decided in code (Lab 8, layer 3): the Response Agent only ever advises
# analysis and evidence handling. Any recommendation that would change systems (block,
# isolate, kill, delete ...) is refused here, whatever produced it, so a future
# catalogue entry or model output cannot slip an automated containment step through.
FORBIDDEN_ACTION = re.compile(
    r"\b(block|isolat\w*|quarantin\w*|shut ?down|kill|terminat\w*|delet\w*|wipe|disabl\w*|"
    r"revok\w*|reset password|reimag\w*|firewall rule|null-?route)\b", re.IGNORECASE)


def enforce_action_policy(recommendations: list[dict]) -> list[dict]:
    """Drop recommendations that are not advisory; every kept one needs human approval."""
    kept = []
    for item in recommendations:
        if FORBIDDEN_ACTION.search(item.get("action", "")) or item.get("requires_human_approval") is not True:
            log.warning("Refused a non-advisory recommendation: %r", item.get("action"))
            continue
        kept.append(item)
    return kept


def triage_recommendations(triage: dict | None) -> list[dict]:
    """Context-aware advice from the incident triage (advisory, always human-approved)."""
    if not triage or triage.get("assessment") in (None, "not_estimated", "uncertain"):
        return []
    strongest = [f"alert:{a['alert_id']}" for a in triage.get("strongest_alerts", [])]
    share = triage["expected_attack_share"]
    if triage["assessment"] == "likely_attack":
        return [{
            "action": "Review this incident before lower-priority ones, starting with its strongest alerts; "
                      "confirm with host or IDS evidence before any escalation.",
            "reason": (f"Model estimate: about {share['estimate']:.0%} of its alerts look like attack activity "
                       f"(90% interval {share['low']:.0%}-{share['high']:.0%}). Evidence includes "
                       + ", ".join(strongest) + ". An estimate is not a confirmed stage."),
            "technique_id": None,
            "requires_human_approval": True,
        }]
    return [{
        "action": "Verify that the hosts' usual DNS and HTTPS behaviour explains these alerts before "
                  "closing the incident as a probable false positive.",
        "reason": (f"Model estimate: at most {share['high']:.0%} of its alerts look like attack activity. "
                   "Closing remains an analyst decision."),
        "technique_id": None,
        "requires_human_approval": True,
    }]

DEMO_ASSET_INVENTORY = {"fixture-net": {"host:wordpress": "high"}}
_SUPPORT = {"unmapped": 0, "weak": 1, "strong": 2}


@dataclass(frozen=True)
class ExploitationConfirmation:
    """Reviewed log evidence tying successful exploitation to an affected asset."""

    alert_id: str
    asset: str
    raw_log_ref: str


@dataclass(frozen=True)
class SeverityDecision:
    severity: str
    rule_id: str
    reasons: tuple[str, ...]
    evidence_refs: tuple[str, ...]


def _evidence(references, alert_ids):
    """Keep observations and in-incident alert references."""
    evidence = set()
    for reference in references:
        kind, _, item_id = reference.partition(":")
        if item_id and (kind in {"raw_log", "flow"} or (kind == "alert" and item_id in alert_ids)):
            evidence.add(reference)
    return evidence


def _supported_findings(findings, alert_ids):
    return [
        (item, refs) for item in findings
        if item["support"] in ("strong", "weak") and (refs := _evidence(item["evidence_refs"], alert_ids))
    ]


def _strong_findings(techniques, stages) -> str:
    """Name the strongly supported techniques and stages, in a stable order."""
    names = sorted({item["technique_id"] for item, _ in techniques if item["support"] == "strong"})
    names += [stage.replace("_", " ").title() for stage in KILL_CHAIN_STAGES
              if any(item["stage"] == stage and item["support"] == "strong" for item, _ in stages)]
    return " and ".join([", ".join(names[:-1]), names[-1]]) if len(names) > 1 else names[0]


def recommendations_for(incident: dict) -> list[dict]:
    """Build analyst advice from the incident's evidence-backed techniques."""
    findings = _supported_findings(incident["candidate_techniques"], set(incident["alert_ids"]))
    return build_recommendations(findings)


def _linked_stage_groups(alert_ids, stages, link_reasons):
    """Yield stage findings supported by alerts in the same linked component."""
    neighbors = defaultdict(set)
    weak_edges = set()
    for link in link_reasons:
        left, right = link["alert_id"], link["linked_to"]
        if left in alert_ids and right in alert_ids and left != right:
            neighbors[left].add(right)
            neighbors[right].add(left)
            if link["strength"] == "weak":
                weak_edges.add(frozenset((left, right)))

    stage_anchors = [
        (stage["stage"], stage["support"], {ref[6:] for ref in refs if ref.startswith("alert:")})
        for stage, refs in stages
    ]
    visited = set()
    for start in sorted(neighbors):
        if start in visited:
            continue
        component = {start}
        pending = [start]
        has_weak_link = False
        while pending:
            current = pending.pop()
            for neighbor in neighbors[current]:
                if frozenset((current, neighbor)) in weak_edges:
                    has_weak_link = True
                if neighbor not in component:
                    component.add(neighbor)
                    pending.append(neighbor)
        visited.update(component)

        support_by_stage = {}
        supporting_alerts = set()
        for stage, support, anchors in stage_anchors:
            incident_anchors = anchors & component
            if incident_anchors:
                supporting_alerts.update(incident_anchors)
                support_by_stage[stage] = max(_SUPPORT[support], support_by_stage.get(stage, 0))
        if len(supporting_alerts) >= 2 and len(support_by_stage) >= 2:
            yield support_by_stage, has_weak_link


# Different host:port targets of one source on which the scan rule AND the trained model agree. The scan rule itself
# needs 10 ports in five minutes. On the non-test networks all 7 scan episodes are attacks and the smallest has 426.
CORROBORATED_TARGETS = 10


def corroborated_scan(incident: dict, alerts: Mapping[str, dict]) -> tuple[str, int, list[str]] | None:
    """(source, targets, alert IDs) of the widest scan in the incident that two detectors agree on, else None.

    Counts different targets, not alerts: a thousand repeats against one port are one target.
    """
    members, by_source = set(incident["alert_ids"]), {}
    for technique in incident["candidate_techniques"]:
        if technique["technique_id"] != "T1595" or technique["support"] not in ("strong", "weak"):
            continue
        for ref in technique["evidence_refs"]:
            alert = alerts.get(ref[6:]) if ref.startswith("alert:") and ref[6:] in members else None
            if alert and alert.get("detector") == "hybrid" and alert.get("src_ip"):
                target = (alert.get("dst_ip"), alert.get("dst_port"))
                by_source.setdefault(alert["src_ip"], {}).setdefault(target, alert["message_id"])
    if not by_source:
        return None
    source, targets = max(by_source.items(), key=lambda item: (len(item[1]), item[0]))
    return (source, len(targets), sorted(targets.values())) if len(targets) >= CORROBORATED_TARGETS else None


def assess_severity(
    incident: dict,
    *,
    alerts: Mapping[str, dict] | None = None,
    asset_inventory: Mapping[str, Mapping[str, str]] = DEMO_ASSET_INVENTORY,
    exploitation_confirmations: Iterable[ExploitationConfirmation] = (),
) -> SeverityDecision:
    """Apply the O-4 priority table to one incident and its reviewed context.

    alerts: the incident's Alert messages by ID. With them a scan that both detectors saw on many different targets
    is Medium; without them (the original table) only the incident itself is read.
    """
    if incident.get("message_type") != "IncidentUpdate":
        raise ValueError("O-4 requires an IncidentUpdate")
    errors = validate_message(incident)
    if errors:
        raise ValueError("; ".join(errors))
    version = incident["version"]
    if type(version) is not int or version < 1:
        raise ValueError("O-4 requires a positive incident version")

    alert_ids = set(incident["alert_ids"])
    techniques = _supported_findings(incident["candidate_techniques"], alert_ids)
    stages = _supported_findings(incident["stage_hypotheses"], alert_ids)
    findings = techniques + stages
    strongest = max((_SUPPORT[item["support"]] for item, _ in findings), default=0)
    reached = [stage for stage in KILL_CHAIN_STAGES if any(item["stage"] == stage for item, _ in stages)]
    groups = list(_linked_stage_groups(alert_ids, stages, incident["link_reasons"]))

    inventory = asset_inventory.get(incident["network"], {})
    entity_keys = {f"host:{host.casefold()}" for host in incident["entities"].get("hosts", [])}
    entity_keys.update(f"ip:{ip}" for ip in incident["entities"].get("ips", []))
    known_assets = sorted(entity_keys & inventory.keys())
    exploit_alerts = {
        ref[6:] for item, refs in stages
        if item["stage"] == "exploitation" and item["support"] == "strong"
        for ref in refs if ref.startswith("alert:")
    }
    critical = sorted(
        (proof.asset, proof.alert_id, proof.raw_log_ref) for proof in exploitation_confirmations
        if proof.asset in entity_keys and inventory.get(proof.asset) == "critical"
        and proof.alert_id in exploit_alerts and proof.raw_log_ref.startswith("raw_log:")
        and proof.raw_log_ref[8:].strip()
    )

    high_groups = [
        (support, weak_link) for support, weak_link in groups
        if len(support) >= 3 and support.get("actions_on_objectives") == _SUPPORT["strong"]
    ]
    linked_group = max(high_groups or groups, key=lambda group: (len(group[0]), not group[1]), default=None)
    evidence_refs = {f"incident:{incident['incident_id']}"}
    evidence_refs.update(ref for _, refs in findings for ref in refs)
    reasons = []
    if critical:
        asset, alert_id, raw_log = critical[0]
        severity, rule = "Critical", "SEV-CRITICAL-ASSET-EXPLOIT"
        reasons.append(f"Reviewed log evidence supports successful exploitation of critical asset {asset}.")
        evidence_refs.update({f"alert:{alert_id}", raw_log})
    elif high_groups:
        severity, rule = "High", "SEV-MULTISTAGE-OBJECTIVE"
        reasons.append(f"{len(linked_group[0])} linked stages include strongly supported Actions on Objectives.")
    elif strongest == _SUPPORT["strong"]:
        severity, rule = "Medium", "SEV-STRONG-EVIDENCE"
        reasons.append(f"Strong evidence supports {_strong_findings(techniques, stages)}. "
                       "The High and Critical conditions require additional evidence.")
    elif linked_group:
        severity, rule = "Medium", "SEV-MULTISTAGE-WEAK"
        reasons.append(f"{len(linked_group[0])} linked stages have weak support.")
    elif alerts and (scan := corroborated_scan(incident, alerts)):
        severity, rule = "Medium", "SEV-CORROBORATED-SCAN"
        reasons.append(f"{scan[0]} probed {scan[1]:,} different host and port targets, and the scan rule and the trained "
                       "model agree on each of them. Repeated alerts on one target count once.")
        reasons.append("A scan is suspicious activity, not a confirmed attack: authorised testing looks the same.")
        evidence_refs.update(f"alert:{a}" for a in scan[2][:50])
    elif len(alert_ids) == 1 and strongest == _SUPPORT["weak"]:
        severity, rule = "Low", "SEV-SINGLE-WEAK"
        reasons.append("One alert supports a weak technique or stage hypothesis.")
    elif len(alert_ids) == 1:
        severity, rule = "Low", "SEV-SINGLE-UNMAPPED"
        reasons.append("One alert has no evidence-backed technique or stage hypothesis.")
    else:
        severity, rule = "Low", "SEV-LIMITED-EVIDENCE"
        reasons.append("Available evidence is limited to unmapped or unlinked weak findings.")

    if reached:
        reasons.append(f"Furthest supported stage hypothesis: {reached[-1].replace('_', ' ').title()}.")
    if linked_group and linked_group[1]:
        reasons.append("The linked stage group includes a weak alert link.")
    if known_assets:
        assets = ", ".join(f"{asset} ({inventory[asset]})" for asset in known_assets)
        reasons.append(f"Incident assets with configured importance: {assets}.")
    return SeverityDecision(severity, rule, tuple(reasons), tuple(sorted(evidence_refs)))


class ResponseAgent:
    """Orchestrator adapter. Reuse the stored assessment on retries."""

    def __init__(
        self,
        *,
        asset_inventory: Mapping[str, Mapping[str, str]] = DEMO_ASSET_INVENTORY,
        exploitation_confirmations: Mapping[
            tuple[str, int], Iterable[ExploitationConfirmation]
        ] | None = None,
        triage=None,
        risk: bool = False,
        containment=None,
    ):
        """triage: an IncidentTriage (sentinelai/investigation/triage.py) or None.

        With a triage, each Assessment carries an advisory ``triage`` block (priority and
        expected attack share with its reasons) and triage-based advice. Severity is
        unaffected: it stays the O-4 policy decision.

        risk=True adds an uncertainty-aware ``risk`` block (sentinelai/response/risk.py):
        evidence confidence, potential impact and missing telemetry, kept apart from severity.

        containment: a ContainmentEngine (sentinelai/response/containment.py) or None. With an
        engine, the agent also acts after rating severity: catalogue actions on the SIMULATED
        enforcement layer, written as ContainmentAction messages the analyst can undo. Without
        one (the default) the agent only advises, exactly as before. Severity and the
        recommendations are the same either way.
        """
        self.containment = containment
        self.triage = triage
        self.risk = risk
        self._alerts = {}
        self.asset_inventory = {network: dict(assets) for network, assets in asset_inventory.items()}
        self.exploitation_confirmations = {
            key: tuple(confirmations) for key, confirmations in (exploitation_confirmations or {}).items()
        }

    def run(self, message: dict, memory) -> dict | None:
        """Assess the latest stored update and return its Assessment (then contain, if enabled)."""
        assessment = self._assess(message, memory)
        if assessment is not None and self.containment is not None:
            # Also on retries: the step is idempotent and finishes a run that stopped halfway.
            self.containment.act(assessment, memory)
        return assessment

    def _scan_alerts(self, incident: dict, memory) -> dict:
        """The alerts that the incident's scan technique cites. Alerts never change, so each is read once."""
        cited = {ref[6:] for t in incident["candidate_techniques"] if t["technique_id"] == "T1595"
                 for ref in t["evidence_refs"] if ref.startswith("alert:")}
        missing = cited - self._alerts.keys()
        if len(missing) > 200:
            self._alerts = {a["message_id"]: a for a in memory.read("Alert")}
        else:
            for alert_id in missing:
                if (alert := memory.get(alert_id)) is not None:
                    self._alerts[alert_id] = alert
        return {a: self._alerts[a] for a in cited if a in self._alerts}

    def _assess(self, message: dict, memory) -> dict | None:
        if message.get("message_type") != "IncidentUpdate":
            raise ValueError("ResponseAgent.run requires an IncidentUpdate")
        incident_id, version = message["incident_id"], message["version"]
        latest = memory.latest_incident(incident_id)
        if latest is None or latest["message_id"] != message["message_id"]:
            return None

        key = uuid5(NAMESPACE_URL, f"sentinelai:assessment:{incident_id}:{version}")
        message_id = f"assess-{key.hex}"
        existing = memory.get(message_id)
        if existing is not None:
            return existing
        for existing in memory.read("Assessment"):
            if existing["incident_id"] == incident_id and existing["incident_version"] == version:
                return existing

        decision = assess_severity(
            latest,
            alerts=self._scan_alerts(latest, memory),
            asset_inventory=self.asset_inventory,
            exploitation_confirmations=self.exploitation_confirmations.get((incident_id, version), ()),
        )
        triage = risk = None
        if self.triage is not None or self.risk:
            missing = [a for a in latest["alert_ids"] if a not in self._alerts]
            if missing:              # one read of the stored alerts, refreshed only when needed
                self._alerts = {a["message_id"]: a for a in memory.read("Alert")}
            members = [self._alerts[a] for a in latest["alert_ids"] if a in self._alerts]
            if self.triage is not None:
                triage = self.triage.assess(latest, members)
            if self.risk:
                risk = assess_risk(latest, members, triage)
        assessment = {
            "message_id": message_id,
            "message_type": "Assessment",
            "schema_version": SCHEMA_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "producer": "response_agent",
            "evidence_refs": list(decision.evidence_refs),
            "incident_id": incident_id,
            "incident_version": version,
            "severity": decision.severity,
            "policy_rule_id": decision.rule_id,
            "severity_reasons": list(decision.reasons),
            "recommendations": enforce_action_policy(
                triage_recommendations(triage) + recommendations_for(latest)),
            "review_status": "pending",
        }
        if triage is not None:
            assessment["triage"] = triage
        if risk is not None:
            assessment["risk"] = risk
        try:
            memory.write(assessment)
        except IntegrityError:
            existing = memory.get(message_id)
            if existing is None or (existing.get("message_type"), existing.get("incident_id"),
                                    existing.get("incident_version")) != ("Assessment", incident_id, version):
                raise
            return existing
        return assessment
