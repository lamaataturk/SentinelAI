"""Evidence corpus for the analyst assistant: one run's stored messages -> citable documents.

Read-only. Every document says what kind of knowledge it is and which stored evidence it
rests on (``refs``), so an answer built from it can be traced back to alerts, incidents
and assessments. Nothing here reads labels or writes to the run database.

Document kinds
* ``incident``     one per open incident version: time span, hosts, techniques and their
                   support, Kill Chain hypotheses, link summary, uncertainty notes
* ``history``      how a repeatedly updated incident changed: its earlier versions in shared memory
* ``alert_group``  alerts of one incident grouped by (alert type, source host): counts,
                   time span, detectors, scores, ports, example alert IDs. Grouping keeps
                   the corpus small (an incident can hold 100,000 alerts).
* ``assessment``   severity, the policy rule, reasons, recommendations, triage reasons
* ``workflow``     the investigation workflow's typed statements (fact, detection,
                   hypothesis …) and its missing-evidence list
* ``technique`` / ``stage`` / ``playbook``   the ATT&CK and Kill Chain catalogue and the
                   response advice catalogue (knowledge, not evidence about the incident)

Text that can come from outside the system (IDS signatures, hostnames, user names) is
marked ``untrusted`` so the guard can screen it before it reaches a prompt.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

FRAMEWORKS = Path(__file__).resolve().parents[1] / "frameworks"
MAX_EXAMPLE_REFS = 5
MAX_HISTORY = 12                 # version changes listed per incident


@dataclass
class EvidenceDoc:
    doc_id: str
    kind: str
    text: str
    refs: list[str] = field(default_factory=list)
    incident_id: str = ""          # "" for knowledge documents
    hosts: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    stages: list[str] = field(default_factory=list)
    untrusted: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


def _ref(value: str) -> str:
    """Workflow statements cite raw alert IDs; normalise them to kind:id."""
    if ":" in value:
        return value
    if value.startswith("alert-"):
        return f"alert:{value}"
    if value.startswith("fnd-"):
        return f"finding:{value}"
    return value


def _latest(updates: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for u in updates:
        if u["incident_id"] not in out or u["version"] > out[u["incident_id"]]["version"]:
            out[u["incident_id"]] = u
    return out


def _alert_kind(alert: dict) -> str:
    if alert["detector"] in ("rf", "rules", "hybrid", "context"):
        if alert["rule_hits"]:
            return "rules " + " + ".join(alert["rule_hits"])
        return "host-context model" if alert["detector"] == "context" else "Random Forest only"
    return f"IDS signature: {alert.get('signature') or 'unknown'}"


def knowledge_docs() -> list[EvidenceDoc]:
    """ATT&CK techniques, Kill Chain stages and the response advice catalogue."""
    from sentinelai.response.recommendations import CATALOGUE

    docs = []
    techniques = json.loads((FRAMEWORKS / "attack_techniques.json").read_text())["techniques"]
    for t in techniques:
        docs.append(EvidenceDoc(
            doc_id=f"technique:{t['technique_id']}", kind="technique",
            text=(f"MITRE ATT&CK technique {t['technique_id']} {t['name']} "
                  f"(tactics: {', '.join(t['tactics'])}): {t['description']} Source: {t['source_url']}"),
            refs=[f"technique:{t['technique_id']}"], techniques=[t["technique_id"]]))
    stages = json.loads((FRAMEWORKS / "kill_chain_stages.json").read_text())["stages"]
    for s in stages:
        docs.append(EvidenceDoc(
            doc_id=f"stage:{s['stage']}", kind="stage",
            text=f"Cyber Kill Chain stage {s['order']} of 7, {s['name']}: {s['description']}",
            stages=[s["stage"]]))
    for technique_id, advice in CATALOGUE.items():
        docs.append(EvidenceDoc(
            doc_id=f"playbook:{technique_id}", kind="playbook",
            text=(f"Response advice for {technique_id}. With weak support: {advice.weak_action} "
                  f"With strong support: {advice.strong_action} Why: {advice.reason} "
                  "Every recommendation needs human approval; SentinelAI never executes an action."),
            refs=[f"technique:{technique_id}"], techniques=[technique_id]))
    return docs


def _incident_doc(u: dict, alerts: list[dict]) -> EvidenceDoc:
    iid = u["incident_id"]
    hosts = Counter(a.get("src_ip") or a.get("host_ip") for a in alerts)
    hosts.pop(None, None)
    detectors = Counter(a["detector"] for a in alerts)
    strong = sum(1 for link in u["link_reasons"] if link["strength"] == "strong")
    weak = len(u["link_reasons"]) - strong
    shared = Counter(link["shared_entity"] for link in u["link_reasons"]).most_common(3)
    techniques = [f"{t['technique_id']} {t['name']} ({t['support']} support)" for t in u["candidate_techniques"]]
    stages = [f"{s['stage'].replace('_', ' ')} ({s['support']} support)" for s in u["stage_hypotheses"]]
    text = (
        f"Incident {iid}, version {u['version']}, status {u['status']}, network {u['network']}. "
        f"It groups {len(u['alert_ids']):,} alerts from {u['start_time']} to {u['end_time']}. "
        f"Source hosts (alerts): " + ", ".join(f"{h} ({n:,})" for h, n in hosts.most_common(8)) + ". "
        f"Detectors: " + ", ".join(f"{k} {v:,}" for k, v in detectors.most_common()) + ". "
        f"Candidate ATT&CK techniques: {', '.join(techniques) or 'none'}. "
        f"Kill Chain stage hypotheses: {', '.join(stages) or 'none'}. "
        f"Links between alert groups: {strong} strong, {weak} weak"
        + (f"; most shared entities: {', '.join(f'{e} ({n})' for e, n in shared)}" if shared else "") + ". "
        f"Link confidence: {u['confidence']}. Uncertainty notes: {u['uncertainty_notes']}"
    )
    others = [ip for ip in u["entities"].get("ips", []) if ip not in hosts][:12]
    if others:
        text += f" Other IP addresses in the incident's evidence: {', '.join(others)}."
    involved = [h for h, _ in hosts.most_common(20)] + others
    return EvidenceDoc(doc_id=f"incident:{iid}", kind="incident", text=text, refs=[f"incident:{iid}"],
                       incident_id=iid, hosts=involved,
                       techniques=[t["technique_id"] for t in u["candidate_techniques"]],
                       stages=[s["stage"] for s in u["stage_hypotheses"]])


def _history_doc(versions: list[dict], assessments: dict[tuple, dict]) -> EvidenceDoc:
    """Earlier versions of one incident, oldest first (first, then changes, then latest)."""
    versions = sorted(versions, key=lambda u: u["version"])
    iid, lines, previous = versions[0]["incident_id"], [], None
    for u in versions:
        s = assessments.get((iid, u["version"]))
        state = (sorted(t["technique_id"] for t in u["candidate_techniques"]),
                 len(u["entities"].get("ips", [])), s["severity"] if s else None, u["status"])
        if state != previous or u is versions[-1]:
            lines.append(f"version {u['version']} ({u['created_at']}): {len(u['alert_ids']):,} alerts, "
                         f"{state[1]} IP addresses, techniques {', '.join(state[0]) or 'none'}, "
                         f"severity {state[2] or 'not assessed'}, status {state[3]}")
        previous = state
    shown = lines if len(lines) <= MAX_HISTORY else lines[:MAX_HISTORY - 1] + lines[-1:]
    text = (f"History of incident {iid}: {len(versions)} versions in shared memory. A new version means that new "
            "evidence arrived. Versions where the techniques, IP addresses, severity or status changed, and the "
            f"latest: {'; '.join(shown)}."
            + (f" {len(lines) - len(shown)} further changes are not listed." if len(lines) > len(shown) else ""))
    return EvidenceDoc(doc_id=f"history:{iid}", kind="history", text=text, refs=[f"incident:{iid}"], incident_id=iid)


def _alert_group_docs(u: dict, alerts: list[dict]) -> list[EvidenceDoc]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for a in alerts:
        groups[(_alert_kind(a), a.get("src_ip") or a.get("host_ip") or "unknown")].append(a)
    docs = []
    for (kind, host), items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        items.sort(key=lambda a: a["first_seen"])
        scores = [a["rf_score"] for a in items if a.get("rf_score") is not None]
        ctx = [a["context"]["score"] for a in items if isinstance(a.get("context"), dict)]
        ports = Counter(a.get("dst_port") for a in items if a.get("dst_port") is not None).most_common(4)
        dsts = Counter(a.get("dst_ip") for a in items if a.get("dst_ip")).most_common(4)
        untrusted = any(a["detector"] == "ids" or a.get("hostname") or a.get("user") for a in items)
        names = sorted({a.get("hostname") for a in items if a.get("hostname")})[:3]
        text = (
            f"In incident {u['incident_id']}: {len(items):,} alerts of type '{kind}' from source {host}, "
            f"first {items[0]['first_seen']}, last {items[-1]['last_seen']}. "
            f"Detectors: {', '.join(f'{k} {v}' for k, v in Counter(a['detector'] for a in items).most_common())}. "
            + (f"RF score {min(scores):.2f}-{max(scores):.2f}. " if scores else "")
            + (f"Context score {min(ctx):.2f}-{max(ctx):.2f}. " if ctx else "")
            + (f"Top destination ports: {', '.join(f'{p} ({n})' for p, n in ports)}. " if ports else "")
            + (f"Top destinations: {', '.join(f'{d} ({n})' for d, n in dsts)}. " if dsts else "")
            + (f"Reported hostnames: {', '.join(names)}. " if names else "")
        )
        key = hashlib.sha256(f"{u['incident_id']}|{kind}|{host}".encode()).hexdigest()[:10]
        docs.append(EvidenceDoc(
            doc_id=f"alertgroup:{key}", kind="alert_group", text=text.strip(),
            refs=[f"alert:{a['message_id']}" for a in items[:MAX_EXAMPLE_REFS]],
            incident_id=u["incident_id"], hosts=[host], untrusted=untrusted,
            techniques=[t["technique_id"] for t in u["candidate_techniques"]
                        if any(f"alert:{a['message_id']}" in t["evidence_refs"] for a in items[:200])]))
    return docs


def _assessment_doc(s: dict) -> EvidenceDoc:
    triage = s.get("triage") or {}
    share = triage.get("expected_attack_share") or {}
    text = (
        f"Assessment {s['message_id']} of incident {s['incident_id']} version {s['incident_version']}: "
        f"severity {s['severity']} by policy rule {s['policy_rule_id']}. Reasons: {' '.join(s['severity_reasons'])} "
        + ("Recommendations (advice only, each needs human approval): "
           + " | ".join(r["action"] for r in s["recommendations"]) + ". " if s["recommendations"] else
           "No recommendations. ")
        + (f"Triage (model estimate, not a verdict): priority P{triage['priority']}, {triage['assessment']}"
           + (f", expected attack share {share['estimate']:.0%} (90% interval {share['low']:.0%}-{share['high']:.0%})"
              if share else "") + ". " + " ".join(r["text"] for r in triage.get("reasons", []))
           if triage else "")
    )
    return EvidenceDoc(doc_id=f"assessment:{s['message_id']}", kind="assessment", text=text.strip(),
                       refs=[f"assessment:{s['message_id']}", f"incident:{s['incident_id']}"],
                       incident_id=s["incident_id"])


def _workflow_docs(u: dict, record: dict) -> list[EvidenceDoc]:
    docs = []
    statements = []
    for key in ("observed_facts", "verified_detection_evidence", "model_observations", "statistical_deviations",
                "repeated_behaviour", "conflicting_evidence", "hypotheses"):
        statements += [s for s in record.get(key) or [] if isinstance(s, dict) and s.get("statement")]
    conclusion = record.get("conclusion")
    if isinstance(conclusion, dict) and conclusion.get("statement"):
        statements.append(conclusion)
    for i, s in enumerate(statements):
        docs.append(EvidenceDoc(
            doc_id=f"workflow:{u['incident_id']}:{i}", kind="workflow",
            text=f"Investigation workflow, {s.get('kind', 'statement')}: {s['statement']}",
            refs=[_ref(r) for r in (s.get("evidence_refs") or [])[:MAX_EXAMPLE_REFS]] or [f"incident:{u['incident_id']}"],
            incident_id=u["incident_id"]))
    missing = [m for m in record.get("missing_evidence") or [] if isinstance(m, str)]
    if missing:
        docs.append(EvidenceDoc(
            doc_id=f"workflow:{u['incident_id']}:missing", kind="workflow",
            text="Evidence this incident does not have (stated by the investigation workflow): " + " ".join(missing),
            refs=[f"incident:{u['incident_id']}"], incident_id=u["incident_id"]))
    return docs


def build_corpus(messages: list[dict], *, findings: list[dict] | None = None,
                 with_workflow: bool = True, include_knowledge: bool = True) -> list[EvidenceDoc]:
    """All documents for one run (open incidents, latest versions)."""
    by_type = defaultdict(list)
    for m in messages:
        by_type[m["message_type"]].append(m)
    alerts = {a["message_id"]: a for a in by_type["Alert"]}
    latest = _latest(by_type["IncidentUpdate"])
    versions = defaultdict(list)
    for u in by_type["IncidentUpdate"]:
        versions[u["incident_id"]].append(u)
    assessed = {(s["incident_id"], s["incident_version"]): s for s in by_type["Assessment"]}
    current = {}
    for s in by_type["Assessment"]:
        u = latest.get(s["incident_id"])
        if u is not None and s["incident_version"] == u["version"]:
            current[s["incident_id"]] = s
    docs = knowledge_docs() if include_knowledge else []
    for iid, u in sorted(latest.items()):
        if u["status"] != "open":
            continue
        members = [alerts[a] for a in u["alert_ids"] if a in alerts]
        docs.append(_incident_doc(u, members))
        if len(versions[iid]) > 1:
            docs.append(_history_doc(versions[iid], assessed))
        docs += _alert_group_docs(u, members)
        if iid in current:
            docs.append(_assessment_doc(current[iid]))
        if with_workflow:
            from sentinelai.investigation.workflow import investigate_incident
            docs += _workflow_docs(u, investigate_incident(u, members, findings))
    return docs


def corpus_fingerprint(docs: list[EvidenceDoc]) -> str:
    h = hashlib.sha256()
    for d in docs:
        h.update(d.doc_id.encode())
        h.update(d.text.encode())
    return h.hexdigest()[:16]
