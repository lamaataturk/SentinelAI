"""Containment step of the Response Agent: act on the SIMULATED enforcement layer.

After the Response Agent rates an incident's severity (the unchanged O-4 policy), this
step picks actions from a fixed catalogue by severity and by the incident's
evidence-backed ATT&CK techniques, writes one ContainmentAction message per action and
applies it to the simulated layer (sentinelai/response/enforcement.py). Nothing here
changes a real network: the contract refuses any ContainmentAction that is not marked
simulated and reversible.

Catalogue (cumulative: a higher severity also takes the actions of the lower ones):

    Low       log_only                      CONTAIN-LOW-LOG
              raise_monitoring  (hosts / sources named by an evidence-backed technique)
                                                    CONTAIN-LOW-WATCH (non-disruptive)
    Medium    raise_monitoring  (affected host)     CONTAIN-MEDIUM-MONITOR-HOST
              rate_limit_dns    (T1048 host)        CONTAIN-MEDIUM-RATE-LIMIT-DNS (only with T1048)
    High      block_ip          (attacking source)  CONTAIN-HIGH-BLOCK-SOURCE     (T1595 / T1190 source)
              isolate_host      (affected host)     CONTAIN-HIGH-ISOLATE-HOST     (T1505.003, T1059,
                                                                                    T1548.003, T1048 host;
                                                                                    or the main host if no
                                                                                    technique names one)
    Critical  isolate_host + alert_immediately      CONTAIN-CRITICAL-ISOLATE-HOST, CONTAIN-CRITICAL-PAGE
              (+ block_ip of the source, as High)

Live lab only (LiveBlock, off by default; scripts/run_capture.py --respond block | firewall):

    Medium+   block_ip          (scanning source)   CONTAIN-LIVE-BLOCK-SOURCE     (corroborated scan from a listed address)
    Low       block_ip, on HOLD (repeated source)   CONTAIN-LIVE-PROPOSE-BLOCK    (LiveBlock.after alerts from a listed
                                                                                    address on which rule and model agree;
                                                                                    an administrator decides)

Targets come from the alerts the technique cites (its evidence), so every action names
the alerts it rests on: the scanning / exploiting source is the src_ip of the T1595 and
T1190 alerts; the affected host is the dst_ip of T1190 / T1505.003 / T1059 / T1548.003
alerts (the server the commands reached) and the src_ip of T1048 alerts (the host that
sends the DNS traffic). At most MAX_TARGETS hosts per action type.

Human override:
* Isolating a host marked "critical" in the asset inventory (key ip:<address>, or any
  host:<name> of the incident marked critical, because a host name cannot be tied to an
  IP from flow data) is not done automatically: the action is written as "hold" and waits
  for the analyst's confirmation on the dashboard.
* The analyst can undo any action. An action that was undone (or declined) is never
  applied again automatically for that incident, also not by a later incident version.
"""
from __future__ import annotations

import hashlib
import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4

from sentinelai.contracts.messages import SCHEMA_VERSION, validate_message
from sentinelai.response.response_agent import CORROBORATED_TARGETS

SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
SOURCE_TECHNIQUES = ("T1595", "T1190")                       # the address the attack comes from
HOST_TECHNIQUES_DST = ("T1190", "T1505.003", "T1059", "T1548.003")   # the server that was reached
HOST_TECHNIQUES_SRC = ("T1048",)                             # the host that sends the data out
POST_EXPLOITATION = ("T1505.003", "T1059", "T1548.003", "T1048")
MAX_TARGETS = 3
MAX_REFS = 5

ACTION_TEXT = {
    "log_only": "Log the incident for the analyst queue; no enforcement.",
    "raise_monitoring": "Raise monitoring of {target}: record every flow from and to it in full detail.",
    "rate_limit_dns": "Rate-limit DNS from {target} to 10 queries per minute.",
    "block_ip": "Block {target} at the perimeter.",
    "isolate_host": "Isolate {target} from the network (analyst access only).",
    "alert_immediately": "Page the on-call analyst now.",
}

UNDO_TEXT = {
    "log_only": "Nothing to undo: no rule was installed. Undo marks the entry as withdrawn.",
    "raise_monitoring": "Undo removes the simulated LOG-ALL rule for {target}.",
    "rate_limit_dns": "Undo removes the simulated DNS rate limit for {target}.",
    "block_ip": "Undo removes the simulated perimeter rule and the blocklist entry for {target}.",
    "isolate_host": "Undo removes the simulated isolation rule for {target}.",
    "alert_immediately": "Undo withdraws the simulated page (the notification stays in the log).",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def action_id_for(incident_id: str, action: str, target: str | None) -> str:
    """Stable ID: the same action on the same target of the same incident is one action."""
    key = hashlib.sha256(f"{incident_id}|{action}|{target or '-'}".encode()).hexdigest()[:16]
    return f"act-{key}"


def undo_instructions(action: str, target: str | None, action_id: str) -> str:
    return (UNDO_TEXT[action].format(target=target) +
            f" Dashboard: Response Center page, action {action_id}, button Undo; "
            f"API: POST /api/containment/{action_id}/undo. Only simulated tables change; "
            "the real network was never touched.")


# Reason text of a block_ip that run_capture.py --respond firewall also puts in the laptop's own firewall.
REAL_BLOCK_TEXT = "Block {target}; run_capture.py copies this block to the capture laptop's own firewall."


def copied_to_firewall(message: dict) -> bool:
    """True when this automatic block is also meant for the capture laptop's own firewall."""
    return (message["action"] == "block_ip"
            and REAL_BLOCK_TEXT.format(target=message["target"]["value"]) in message["reason"])


@dataclass
class PlannedAction:
    action: str
    target_kind: str
    target: str | None
    catalogue_rule: str
    reason: str
    technique_ids: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    hold: bool = False


@dataclass(frozen=True)
class LiveBlock:
    """Stop a source in a live lab run. Only addresses in ``targets`` (the machines the operator named) can be blocked.

    Automatic only for a corroborated scan (severity Medium or more). Weaker evidence, such as large DNS messages, looks
    the same as some legitimate traffic, so there the block is only proposed and waits for an administrator.
    model: False for a rules-only run. There two detectors cannot agree, so every block is a proposal.
    """
    targets: frozenset
    after: int = 5
    real_firewall: bool = False
    model: bool = True


def _is_ip(value) -> bool:
    """A real host address that an action can target: loopback (a host talking to its own local
    resolver), link-local, multicast and unspecified addresses are never containment targets."""
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def _top(counter: Counter, limit: int = MAX_TARGETS) -> list[str]:
    return [ip for ip, _ in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]]


class ContainmentEngine:
    """Plans and applies catalogue actions for one assessment (Response Agent, step 2).

    enforcement: a SimulatedEnforcement (or None: messages are written, no tables touched).
    asset_inventory: {network: {"ip:<addr>" | "host:<name>": importance}}, the same
        mapping the Response Agent's severity policy uses.
    """

    def __init__(self, enforcement=None, asset_inventory=None, max_targets: int = MAX_TARGETS,
                 live_block: LiveBlock | None = None):
        self.live_block = live_block
        self.enforcement = enforcement
        self.asset_inventory = {n: dict(a) for n, a in (asset_inventory or {}).items()}
        self.max_targets = max_targets

    # ------------------------------------------------------------------ planning (pure)
    def plan(self, assessment: dict, incident: dict, alerts_by_id: dict) -> list[PlannedAction]:
        planned = self._plan_by_severity(assessment, incident, alerts_by_id)
        if self.live_block is not None:
            done = {p.target for p in planned if p.action == "block_ip"}
            planned += [p for p in self._plan_live_block(assessment, incident, alerts_by_id) if p.target not in done]
        return planned

    def _plan_live_block(self, assessment: dict, incident: dict, alerts_by_id: dict) -> list[PlannedAction]:
        members = set(incident["alert_ids"])
        named = {}                # source address -> technique -> its cited alerts that both detectors raised
        for tech in incident["candidate_techniques"]:
            if tech["support"] not in ("strong", "weak"):
                continue
            for ref in tech["evidence_refs"]:
                alert = alerts_by_id.get(ref[6:]) if ref.startswith("alert:") and ref[6:] in members else None
                if (alert and alert.get("src_ip") in self.live_block.targets
                        and (alert.get("detector") == "hybrid" or not self.live_block.model)):
                    named.setdefault(alert["src_ip"], {}).setdefault(tech["technique_id"], []).append(alert)
        planned = []
        sev = f"Severity {assessment['severity']} ({assessment['policy_rule_id']})"
        agreed = "that the rule and the trained model both raised" if self.live_block.model else "raised by the rules alone"
        for source, techniques in sorted(named.items()):
            scanned = {(a["dst_ip"], a["dst_port"]): a for a in techniques.get("T1595", [])}
            if (self.live_block.model and SEVERITY_RANK[assessment["severity"]] >= 1
                    and len(scanned) >= max(self.live_block.after, CORROBORATED_TARGETS)):
                planned.append(PlannedAction(
                    "block_ip", "ip", source, "CONTAIN-LIVE-BLOCK-SOURCE",
                    f"{sev}: {source} probed {len(scanned)} different targets and both detectors agree on each; the live "
                    "lab rule stops a corroborated scan.",
                    ["T1595"], sorted(f"alert:{a['message_id']}" for a in scanned.values())[:MAX_REFS]))
                continue
            # A scan counts by its different targets, other techniques by their flows.
            proof = {t: (list(scanned.values()) if t == "T1595" else found) for t, found in techniques.items()}
            proof = {t: found for t, found in proof.items() if len(found) >= self.live_block.after}
            if "T1595" in proof and self.live_block.model:
                del proof["T1595"]                  # a scan that is still growing: wait until it is corroborated
            if proof:
                refs = sorted({f"alert:{a['message_id']}" for found in proof.values() for a in found})
                planned.append(PlannedAction(
                    "block_ip", "ip", source, "CONTAIN-LIVE-PROPOSE-BLOCK",
                    f"{sev}: {len(refs)} alerts from {source} {agreed} support {', '.join(sorted(proof))}. Legitimate "
                    "traffic can look the same, so the block is proposed, not applied.",
                    sorted(proof), refs[:MAX_REFS], hold=True))
        return planned

    def _plan_by_severity(self, assessment: dict, incident: dict, alerts_by_id: dict) -> list[PlannedAction]:
        severity = assessment["severity"]
        rank = SEVERITY_RANK[severity]
        in_incident = set(incident["alert_ids"])
        supported = {}            # technique -> list of in-incident alert IDs it cites
        for tech in incident["candidate_techniques"]:
            if tech["support"] not in ("strong", "weak"):
                continue
            cited = [r[6:] for r in tech["evidence_refs"] if r.startswith("alert:") and r[6:] in in_incident]
            if cited:
                supported.setdefault(tech["technique_id"], []).extend(cited)

        def ips(techniques, side):
            counter, refs, used = Counter(), [], []
            for tid in techniques:
                for alert_id in supported.get(tid, []):
                    alert = alerts_by_id.get(alert_id)
                    ip = alert and alert.get(side)
                    if ip and _is_ip(ip):
                        counter[ip] += 1
                        if f"alert:{alert_id}" not in refs:
                            refs.append(f"alert:{alert_id}")
                        if tid not in used:
                            used.append(tid)
            return _top(counter, self.max_targets), sorted(refs)[:MAX_REFS], used

        sources, source_refs, source_techs = ips(SOURCE_TECHNIQUES, "src_ip")
        host_dst, dst_refs, dst_techs = ips(HOST_TECHNIQUES_DST, "dst_ip")
        host_src, src_refs, src_techs = ips(HOST_TECHNIQUES_SRC, "src_ip")
        hosts = list(dict.fromkeys(host_src + host_dst))[: self.max_targets]
        host_refs = sorted(set(src_refs + dst_refs))[:MAX_REFS]
        host_techs = list(dict.fromkeys(src_techs + dst_techs))
        post_exploit = [t for t in POST_EXPLOITATION if t in supported]

        # Fallback when no technique names a host: the most frequent src_ip of the incident's alerts.
        members = [alerts_by_id[a] for a in incident["alert_ids"] if a in alerts_by_id]
        main_counter = Counter(a["src_ip"] for a in members if a.get("src_ip") and _is_ip(a["src_ip"]))
        main_host = _top(main_counter, 1)
        main_refs = sorted(f"alert:{a['message_id']}" for a in members
                           if main_host and a.get("src_ip") == main_host[0])[:MAX_REFS]
        any_refs = sorted(f"alert:{a}" for a in incident["alert_ids"])[:MAX_REFS]
        sev = f"Severity {severity} ({assessment['policy_rule_id']})"
        planned: list[PlannedAction] = []

        def add(action, target, rule, why, techs, refs):
            planned.append(PlannedAction(action, "none" if target is None else ("ip" if action == "block_ip" else "host"),
                                         target, rule, f"{sev}: {why}", list(techs), list(refs)))

        if rank == 0:
            add("log_only", None, "CONTAIN-LOW-LOG",
                "low severity is logged for review only; no enforcement.", [], any_refs)
            # Low with at least one evidence-backed technique: watch (non-disruptive) the
            # hosts and sources the techniques name, so the evidence an analyst needs to raise
            # the severity is collected. Nothing is blocked, isolated or slowed.
            watch = list(dict.fromkeys(hosts + sources))[: self.max_targets]
            for target in watch:
                techs = [t for t in (host_techs + source_techs) if t in supported]
                refs = sorted(set((host_refs if target in hosts else []) + (source_refs if target in sources else [])))
                add("raise_monitoring", target, "CONTAIN-LOW-WATCH",
                    f"{target} is named by {', '.join(dict.fromkeys(techs))} (weak support); watch it so the "
                    "evidence needed to confirm or dismiss the incident is collected.",
                    list(dict.fromkeys(techs)), refs[:MAX_REFS] or any_refs)
            return planned

        monitor = hosts or main_host
        for host in monitor:
            refs = host_refs if hosts else main_refs
            add("raise_monitoring", host, "CONTAIN-MEDIUM-MONITOR-HOST",
                f"{host} is the affected host"
                + (f" named by {', '.join(host_techs)}" if hosts else " with the most alerts in the incident")
                + "; record its traffic in full detail.", host_techs if hosts else [], refs)
        for host in host_src:
            add("rate_limit_dns", host, "CONTAIN-MEDIUM-RATE-LIMIT-DNS",
                f"possible exfiltration over DNS (T1048) from {host}; slow its DNS traffic.", ["T1048"], src_refs)

        if rank >= 2:
            for source in sources:
                if source in hosts:
                    continue          # never block the victim itself as "the attacker"
                add("block_ip", source, "CONTAIN-HIGH-BLOCK-SOURCE",
                    f"{source} is the source of {', '.join(source_techs)} activity; block it at the perimeter.",
                    source_techs, source_refs)
            isolate = hosts if (post_exploit and hosts) else (hosts or main_host)
            if rank == 2 and (post_exploit or not sources):
                for host in isolate:
                    add("isolate_host", host, "CONTAIN-HIGH-ISOLATE-HOST",
                        f"{host} shows post-exploitation activity ({', '.join(post_exploit)}); isolate it."
                        if post_exploit else f"{host} is the main host of a High incident; isolate it.",
                        post_exploit, host_refs if hosts else main_refs)
            if rank == 3:
                for host in isolate:
                    add("isolate_host", host, "CONTAIN-CRITICAL-ISOLATE-HOST",
                        f"critical incident on {host}; isolate it.", post_exploit or host_techs,
                        host_refs if hosts else main_refs)
                add("alert_immediately", None, "CONTAIN-CRITICAL-PAGE",
                    "critical incident; page the on-call analyst now.", [], any_refs)
        return planned

    def needs_confirmation(self, network: str, incident: dict, planned: PlannedAction) -> bool:
        """Isolating a critical asset waits for the analyst."""
        if planned.action != "isolate_host":
            return False
        inventory = self.asset_inventory.get(network, {})
        if inventory.get(f"ip:{planned.target}") == "critical":
            return True
        names = {f"host:{h.casefold()}" for h in incident["entities"].get("hosts", [])}
        return any(inventory.get(name) == "critical" for name in names)

    # ------------------------------------------------------------------ acting
    def act(self, assessment: dict, memory) -> list[dict]:
        """Write and apply the catalogue actions for one assessment. Idempotent."""
        incident = memory.latest_incident(assessment["incident_id"])
        if incident is None or incident["version"] != assessment["incident_version"]:
            return []          # a newer version exists: its own assessment will act
        stored = [m for m in memory.read("ContainmentAction") if m["incident_id"] == incident["incident_id"]]
        known = {m["action_id"] for m in stored}
        if self.enforcement is not None:       # finish a run that stopped after writing a message
            for message in stored:
                self.enforcement.enforce(message)
        cited = {a[6:] for t in incident["candidate_techniques"] for a in t["evidence_refs"]
                 if a.startswith("alert:")}
        wanted = cited | set(incident["alert_ids"][:200])
        alerts = {}
        for alert_id in wanted:
            alert = memory.get(alert_id)
            if alert is not None and alert.get("message_type") == "Alert":
                alerts[alert_id] = alert
        written = []
        for planned in self.plan(assessment, incident, alerts):
            action_id = action_id_for(incident["incident_id"], planned.action, planned.target)
            before = []
            if action_id in known:
                before = [m for m in stored + written if m["action_id"] == action_id]
                if not (planned.catalogue_rule == "CONTAIN-LIVE-BLOCK-SOURCE" and before[-1]["operation"] == "hold"):
                    continue      # already applied, held, or undone by the analyst: never re-apply
            known.add(action_id)
            hold = planned.hold or self.needs_confirmation(incident["network"], incident, planned)
            text = ACTION_TEXT[planned.action].format(target=planned.target)
            undo = undo_instructions(planned.action, planned.target, action_id)
            if planned.action == "block_ip" and self.live_block and self.live_block.real_firewall \
                    and planned.target in self.live_block.targets:
                text = REAL_BLOCK_TEXT.format(target=planned.target)
                undo = (f"Undo removes the block entry for {planned.target}; run_capture.py then removes the real rule "
                        "on the capture laptop. Dashboard: Response Center page, "
                        f"action {action_id}, button Undo; API: POST /api/containment/{action_id}/undo.")
            reason = (f"{planned.reason} {text}"
                      + (" Waiting for the administrator to approve or decline." if planned.hold else
                         " Waiting for analyst confirmation: the host is a critical asset." if hold else ""))
            message = {
                "message_id": f"contain-{hashlib.sha256((action_id + ('|auto' if not before else '|corroborated')).encode()).hexdigest()[:24]}",
                "message_type": "ContainmentAction",
                "schema_version": SCHEMA_VERSION,
                "created_at": _now(),
                "producer": "response_agent",
                "evidence_refs": [f"incident:{incident['incident_id']}", f"assessment:{assessment['message_id']}"]
                                 + planned.evidence_refs,
                "network": incident["network"],
                "incident_id": incident["incident_id"],
                "incident_version": incident["version"],
                "assessment_id": assessment["message_id"],
                "action_id": action_id,
                "action": planned.action,
                "operation": "hold" if hold else "apply",
                "target": {"kind": planned.target_kind, "value": planned.target},
                "severity": assessment["severity"],
                "catalogue_rule": planned.catalogue_rule,
                "technique_ids": planned.technique_ids,
                "reason": reason,
                "undo": undo,
                "simulated": True,
                "reversible": True,
                "requires_confirmation": hold,
                "analyst": None,
                "responds_to": None,
            }
            problems = validate_message(message)
            if problems:
                raise ValueError("Containment step produced an invalid ContainmentAction: " + "; ".join(problems))
            memory.write(message)
            if self.enforcement is not None:
                self.enforcement.enforce(message)
            written.append(message)
        return written


# ---------------------------------------------------------------------- analyst override
class ContainmentError(ValueError):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status


def latest_action_message(memory, action_id: str) -> dict | None:
    found = [m for m in memory.read("ContainmentAction") if m["action_id"] == action_id]
    return found[-1] if found else None


def analyst_decision(memory, enforcement, action_id: str, decision: str, analyst: str = "",
                     comment: str = "") -> dict:
    """Undo an action (decision "undo") or confirm a held one ("approve").

    Writes an analyst ContainmentAction that cites the message it answers, then applies it
    to the simulated layer. 404 when the action does not exist, 409 when the decision does
    not fit its current state (undo of an undone action, approve of an action not on hold).
    """
    if decision not in ("undo", "approve"):
        raise ContainmentError(422, "decision must be undo or approve")
    latest = latest_action_message(memory, action_id)
    if latest is None:
        raise ContainmentError(404, f"containment action {action_id} not found")
    if decision == "undo" and latest["operation"] == "revert":
        raise ContainmentError(409, f"{action_id} is already undone")
    if decision == "approve" and latest["operation"] != "hold":
        raise ContainmentError(409, f"{action_id} is not waiting for confirmation")
    who = analyst.strip() or "analyst"
    note = f" Comment: {comment.strip().rstrip('.')}." if comment.strip() else ""
    target = latest["target"]["value"] or "no target"
    if decision == "undo":
        verb = "declined" if latest["operation"] == "hold" else "undid"
        reason = f"{who} {verb} {latest['action']} on {target}.{note}"
        undo = "To restore it, the analyst can apply the action again from the incident (not automatic)."
    else:
        reason = f"{who} confirmed {latest['action']} on {target}"
        reason += (" (critical asset)." if latest["catalogue_rule"] != "CONTAIN-LIVE-PROPOSE-BLOCK" else ".") + note
        undo = latest["undo"]
    message = {
        "message_id": f"contain-{uuid4().hex}",
        "message_type": "ContainmentAction",
        "schema_version": SCHEMA_VERSION,
        "created_at": _now(),
        "producer": "analyst",
        "evidence_refs": [f"containment:{latest['message_id']}", f"incident:{latest['incident_id']}",
                          f"assessment:{latest['assessment_id']}"],
        "network": latest.get("network"),
        "incident_id": latest["incident_id"],
        "incident_version": latest["incident_version"],
        "assessment_id": latest["assessment_id"],
        "action_id": action_id,
        "action": latest["action"],
        "operation": "revert" if decision == "undo" else "apply",
        "target": dict(latest["target"]),
        "severity": latest["severity"],
        "catalogue_rule": latest["catalogue_rule"],
        "technique_ids": list(latest["technique_ids"]),
        "reason": reason,
        "undo": undo,
        "simulated": True,
        "reversible": True,
        "requires_confirmation": latest["requires_confirmation"],
        "analyst": analyst.strip(),
        "responds_to": latest["message_id"],
    }
    problems = validate_message(message)
    if problems:
        raise ContainmentError(422, "; ".join(problems))
    memory.write(message)
    if enforcement is not None:
        enforcement.enforce(message)
    return message


# ---------------------------------------------------------------------- per-incident text report
def action_states(messages: list[dict]) -> dict[str, dict]:
    """Current state per action_id from its messages (in stored order)."""
    states: dict[str, dict] = {}
    for m in messages:
        state = states.setdefault(m["action_id"], {"action_id": m["action_id"], "first": m, "history": []})
        state["history"].append(m)
        state["latest"] = m
        state["status"] = {"apply": "active", "hold": "waiting for confirmation", "revert": "undone"}[m["operation"]]
    return states


def _main_hosts(memory, incident: dict, states: dict, limit: int = 8) -> str:
    """The incident's main hosts: containment targets first, then the IPs with the most alerts
    (not the first IPs in alphabetical order, which for a scan are just its targets)."""
    ips = incident["entities"].get("ips", [])
    if not ips:
        return "none recorded"
    known = set(ips)
    targets = [s["latest"]["target"]["value"] for s in states.values()
               if (s["latest"].get("target") or {}).get("value") in known]
    wanted = set(incident["alert_ids"])
    counts = Counter()
    for alert in memory.read("Alert"):
        if alert["message_id"] in wanted:
            for ip in {alert.get("src_ip"), alert.get("dst_ip"), alert.get("host_ip")} & known:
                counts[ip] += 1
    ranked = list(dict.fromkeys(targets + [ip for ip, _ in counts.most_common()] + ips))
    shown = ", ".join(f"{ip} ({counts[ip]:,} alerts)" if counts[ip] else ip for ip in ranked[:limit])
    return shown + (f" and {len(ranked) - limit:,} more" if len(ranked) > limit else "")


STATUS_WORDS = {"active": "active", "waiting for confirmation": "waiting for confirmation", "undone": "undone",
                "ended": "ended with the capture", "failed": "failed, not enforced"}


def settled_status(state: dict, firewall: dict, capture_ended: bool) -> str:
    """The status of one action NOW. Its messages say what was decided. The firewall log says whether a real rule still
    exists, and an action of a live capture cannot outlive that capture.
    """
    if state["status"] != "active":
        return "ended" if state["status"] == "waiting for confirmation" and capture_ended else state["status"]
    if copied_to_firewall(state["first"]):
        ip = state["first"]["target"]["value"]
        events = [e for e in firewall["events"] if e["ip"] == ip and e["at"] >= state["first"]["created_at"]]
        if ip in firewall["blocked"]:
            return "active"
        if any(e["event"] == "unblocked" for e in events):
            return "ended"
        if capture_ended or any(e["event"] == "failed" for e in events):
            return "failed"
    return "ended" if capture_ended else "active"


def containment_report(memory, incident_id: str, firewall: dict | None = None, capture_ended: bool = False) -> str | None:
    """Short Markdown report: detected, severity and why, actions and when, how to undo.

    Every line cites the message it comes from. None when the incident has no actions.
    firewall: lab_firewall.firewall_state(), so that a real rule that is gone is not reported as active.
    """
    messages = [m for m in memory.read("ContainmentAction") if m["incident_id"] == incident_id]
    if not messages:
        return None
    incident = memory.latest_incident(incident_id)
    states = action_states(messages)
    status = {k: settled_status(s, firewall or {"blocked": [], "events": []}, capture_ended) if firewall is not None else s["status"]
              for k, s in states.items()}
    assessment_ids = list(dict.fromkeys(m["assessment_id"] for m in messages))
    assessment = memory.get(assessment_ids[-1])
    inc_ref = f"[Incident: {incident_id}]"
    real = [s["first"]["target"]["value"] for s in states.values() if copied_to_firewall(s["first"])]
    where = ("All actions ran on the SIMULATED enforcement layer (tables in the shared-memory file). "
             "No real network, firewall or host was changed." if not real else
             f"Live lab run: run_capture.py copies the block of {', '.join(real)} to the capture laptop's own "
             "firewall, and removes it after an undo or when the capture ends. Every other action ran only on the "
             "SIMULATED enforcement layer (tables in the shared-memory file).")
    lines = [f"# Containment report: {incident_id}", "", where, "", "## What was detected", ""]
    if incident is not None:
        techniques = ", ".join(f"{t['technique_id']} ({t['support']})" for t in incident["candidate_techniques"]
                               if t["support"] != "unmapped") or "no evidence-backed technique"
        lines += [f"- {len(incident['alert_ids']):,} alerts on network {incident['network']} from "
                  f"{incident['start_time']} to {incident['end_time']} (version {incident['version']}). {inc_ref}",
                  f"- Hosts: {_main_hosts(memory, incident, states)}. {inc_ref}",
                  f"- Possible techniques: {techniques}. {inc_ref}"]
    lines += ["", "## Severity and why", ""]
    if assessment is not None:
        a_ref = f"[Assessment: {assessment['message_id']}]"
        lines.append(f"- {assessment['severity']} by policy {assessment['policy_rule_id']} "
                     f"(incident version {assessment['incident_version']}). {a_ref}")
        lines += [f"- {reason} {a_ref}" for reason in assessment["severity_reasons"]]
    lines += ["", "## Actions taken and when" if real else "## Actions taken (simulated) and when", ""]
    for state in states.values():
        first, latest = state["first"], state["latest"]
        target = first["target"]["value"] or "no target"
        lines.append(f"- **{first['action']}** on {target} ({first['catalogue_rule']}), now "
                     f"**{STATUS_WORDS[status[state['action_id']]]}**. [Action: {state['action_id']}]")
        for m in state["history"]:
            who = m["producer"] if not m.get("analyst") else f"analyst {m['analyst']}"
            lines.append(f"  - {m['created_at']} {m['operation']} by {who}: {m['reason']} "
                         f"Evidence: {', '.join(m['evidence_refs'][:6])}. [Containment: {m['message_id']}]")
    lines += ["", "## How to undo", ""]
    for state in states.values():
        latest = state["latest"]
        if latest["operation"] == "revert":
            lines.append(f"- {state['action_id']} ({latest['action']}): already undone. "
                         f"[Containment: {latest['message_id']}]")
        elif status[state["action_id"]] in ("ended", "failed"):
            lines.append(f"- {state['action_id']} ({latest['action']}): nothing to undo, it is no longer in force. "
                         f"[Containment: {latest['message_id']}]")
        elif latest["operation"] == "hold":
            lines.append(f"- {state['action_id']} ({latest['action']}): not applied yet; confirm or decline "
                         f"it on the Response Center page. [Containment: {latest['message_id']}]")
        else:
            undo = latest["undo"].replace("; the real network was never touched", " for this action") if real \
                else latest["undo"]
            lines.append(f"- {state['action_id']} ({latest['action']}): {undo} "
                         f"[Containment: {latest['message_id']}]")
    return "\n".join(lines) + "\n"
