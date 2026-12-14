"""Uncertainty-aware risk assessment, kept apart from the O-4 severity policy.

O-4 answers "what does the reviewed evidence prove?" and, on NetFlow alone, correctly answers
Low for everything. An analyst also needs to know how confident the system is that something
is happening, what it would mean if it were, and what evidence is missing to decide. These are
three different questions, so they are three separate fields, never folded into severity:

* ``evidence_confidence`` — how strongly independent evidence agrees that activity is malicious.
  Counts *sensor families* with mapped technique evidence on the incident's own alerts:
  network_flow (Detection Agent rule hits), network_ids (Suricata), host_ids (Wazuh, AMiner on
  host logs). Independent families agreeing is the strongest signal NetFlow + IDS can give.
* ``potential_impact`` — the furthest Kill Chain consequence among the incident's candidate
  techniques (any support): limited (reconnaissance only), elevated (exploitation /
  installation), severe (command and control, actions on objectives, privilege escalation).
  It says what the activity would mean, not that it happened.
* ``category`` —
  confirmed_malicious        only from analyst-reviewed (strong) evidence; never automatic
  high_confidence_suspicious evidence_confidence high
  insufficient_evidence      some signal, but not enough independent evidence; the missing
                             telemetry is listed. Missing telemetry never counts as low risk.
  unclassified               no mapped technique and no model signal

The rules were fixed before the test evaluation (docs/research/severity_and_telemetry.md) and
are deliberately simple: there are no severity labels to learn from, and AIT attack labels say
what happened, not how severe it was.
"""
from __future__ import annotations

from collections import defaultdict

RISK_VERSION = "sentinelai-risk-1.0"
CATEGORIES = ("confirmed_malicious", "high_confidence_suspicious", "insufficient_evidence", "unclassified")
STAGE_IMPACT = {"reconnaissance": 1, "weaponization": 2, "delivery": 2, "exploitation": 2, "installation": 2,
                "command_and_control": 3, "actions_on_objectives": 3}
TECHNIQUE_STAGE = {"T1595": "reconnaissance", "T1190": "exploitation", "T1505.003": "installation",
                   "T1059": "command_and_control", "T1048": "actions_on_objectives", "T1548.003": None}
IMPACT_NAMES = {0: "none", 1: "limited", 2: "elevated", 3: "severe"}
# What would turn each technique hypothesis into a checkable claim (O-1 strong-evidence text).
CONFIRMING_TELEMETRY = {
    "T1595": "source context (is the scanner external or an authorised scanner?)",
    "T1190": "application / proxy logs reviewed by an analyst",
    "T1505.003": "web-directory file changes or process logs",
    "T1059": "process or audit logs tied to the initiating account",
    "T1048": "DNS query names (resolver logs) or egress content",
    "T1548.003": "sudo / audit logs reviewed against approved administration",
}


def sensor_family(alert: dict) -> str:
    if alert.get("detector") != "ids":
        return "network_flow"
    return "network_ids" if alert.get("ids_source") == "suricata" else "host_ids"


def assess_risk(incident: dict, alerts: list[dict], triage: dict | None = None) -> dict:
    by_id = {a["message_id"]: a for a in alerts}
    families_per_technique: dict[str, set] = defaultdict(set)
    strong = []
    for t in incident.get("candidate_techniques", []):
        for ref in t.get("evidence_refs", []):
            if ref.startswith("alert:") and ref[6:] in by_id:
                families_per_technique[t["technique_id"]].add(sensor_family(by_id[ref[6:]]))
        if t["support"] == "strong":
            strong.append(t["technique_id"])
    techniques = sorted(families_per_technique)
    families = sorted(set().union(*families_per_technique.values())) if families_per_technique else []
    present = sorted({sensor_family(a) for a in alerts})
    beyond_recon = [t for t in techniques if t != "T1595"]

    impact = 0
    for t in techniques:
        stage = TECHNIQUE_STAGE.get(t)
        impact = max(impact, 3 if t == "T1548.003" else STAGE_IMPACT.get(stage, 0))
    p1 = bool(triage and triage.get("priority") == 1)
    if len(families) >= 2 and len(techniques) >= 2:
        confidence = "high"
    elif len(families) >= 2 or len(techniques) >= 2 or p1:
        confidence = "moderate"
    elif techniques:
        confidence = "low"
    else:
        confidence = "none"

    if strong:
        category = "confirmed_malicious"
    elif confidence == "high":
        category = "high_confidence_suspicious"
    elif techniques or p1:
        category = "insufficient_evidence"
    else:
        category = "unclassified"

    missing = [f"{t}: {CONFIRMING_TELEMETRY[t]}" for t in techniques if t in CONFIRMING_TELEMETRY and t not in strong]
    iid = incident.get("incident_id")
    reasons = [
        {"kind": "observed_fact",
         "text": f"Sensor families on this incident: {', '.join(present) or 'none'}; with mapped technique "
                 f"evidence: {', '.join(families) or 'none'}.",
         "evidence_refs": [f"incident:{iid}"]},
        {"kind": "observed_fact",
         "text": "Techniques with evidence: " + (", ".join(
             f"{t} ({'+'.join(sorted(families_per_technique[t]))})" for t in techniques) or "none") + ".",
         "evidence_refs": [f"incident:{iid}"]},
    ]
    if impact:
        reasons.append({"kind": "hypothesis",
                        "text": f"If the activity is real, its furthest consequence would be {IMPACT_NAMES[impact]} "
                                f"impact. This describes what it would mean, not that it happened.",
                        "evidence_refs": [f"incident:{iid}"]})
    if category == "insufficient_evidence":
        reasons.append({"kind": "observed_fact",
                        "text": "Not enough independent evidence to decide. Missing telemetry is not evidence "
                                "of low risk; what would decide it: " + ("; ".join(missing) or
                                                                         "a second, independent sensor") + ".",
                        "evidence_refs": [f"incident:{iid}"]})
    return {"version": RISK_VERSION, "kind": "evidence_assessment", "category": category,
            "evidence_confidence": confidence, "potential_impact": IMPACT_NAMES[impact],
            "sensor_families_present": present, "sensor_families_with_technique_evidence": families,
            "techniques_with_evidence": techniques, "techniques_beyond_reconnaissance": beyond_recon,
            "missing_telemetry": missing, "reasons": reasons,
            "note": "Separate from severity: severity is the O-4 policy decision and is not changed by this."}
