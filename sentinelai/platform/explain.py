""""Why did this happen?" for one incident, in plain words and only from stored records.

Each section has a question, a one-line answer, the facts behind it and the evidence it cites.
Nothing is re-scored here: numbers, severities and reasons are the ones the agents wrote.
"""
from __future__ import annotations

from collections import Counter

from sentinelai.platform.monitor import METHOD, RULE_TEXT, blocks, run_state

STAGE_NOTE = ("A technique is a hypothesis about what the traffic could be. With weak support it is not a finding: "
              "ordinary traffic can look the same.")


def _count(n: int, one: str, many: str | None = None) -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def explain_incident(service, incident_id: str) -> dict:
    incident, versions = service._incident(incident_id)
    alerts = service._stored_alerts(incident)
    assessment = service._current_assessment(incident["version"], service._assessments_for(incident_id))
    state = run_state(service)
    actions = [m for m in service._messages("ContainmentAction") if m["incident_id"] == incident_id]
    lifecycles = [b for b in blocks(service, state["capture"]) if b["incident_id"] == incident_id]
    sections = []

    # 1. observed
    pairs = Counter((a["src_ip"] or a["host_ip"] or "unknown", a["dst_ip"] or a["host_ip"] or "unknown", a["dst_port"])
                    for a in alerts)
    facts = [f"{src} to {dst}" + (f", port {port}" if port is not None else "") + f": {_count(n, 'suspicious flow')}"
             for (src, dst, port), n in pairs.most_common(5)]
    if len(pairs) > 5:
        facts.append(f"and {len(pairs) - 5} more connections")
    sections.append({"key": "observed", "question": "What did the system observe?",
                     "answer": f"{_count(len(alerts), 'suspicious flow')} between {incident['start_time']} and "
                               f"{incident['end_time']}. Source: {state['source']['label'].lower()}.",
                     "facts": facts, "refs": [r for a in alerts[:3] for r in a["evidence_refs"] if r.startswith("flow:")]})

    # 2. rules
    hits = Counter(r for a in alerts for r in a["rule_hits"])
    facts = []
    for rule, n in hits.most_common():
        title, feature, words, unit = RULE_TEXT.get(rule, (rule, None, "", ""))
        example = next((a for a in reversed(alerts) if rule in a["rule_hits"] and a.get("rules")), None)
        value = (example or {}).get("rules", {}).get("values", {}).get(feature)
        limit = (example or {}).get("rules", {}).get("thresholds", {}).get(rule)
        detail = f" Latest: {words} was {value:,.0f} {unit}; the limit is {limit:,.0f}." if None not in (value, limit) else ""
        facts.append(f"{title} ({rule}) matched {_count(n, 'time')}.{detail}")
    sections.append({"key": "rules", "question": "Which rules matched?",
                     "answer": f"{_count(len(hits), 'detection rule')} matched." if hits else "No detection rule matched.",
                     "facts": facts, "refs": [f"rule:{r}" for r in hits]})

    # 3. Random Forest
    methods = Counter(a["detector"] for a in alerts)
    scores = [a["rf_score"] for a in alerts if a["rf_score"] is not None]
    forest = methods["rf"] + methods["hybrid"]
    placeholder = "Rules only" in (service.meta("live_source") or "")
    if placeholder:
        answer, facts = "This run used no trained model, so the forest made no prediction.", []
    elif not scores:
        answer, facts = "No Random Forest score is stored for these alerts.", []
    else:
        answer = (f"The Random Forest itself flagged {forest} of {_count(len(alerts), 'alert')}."
                  if forest else "The Random Forest did not flag these flows; the rules did.")
        facts = [f"Scores from {min(scores):.2f} to {max(scores):.2f}, where 1 means every tree votes attack.",
                 "Detected by: " + ", ".join(f"{METHOD.get(m, m)} {n}" for m, n in methods.most_common()),
                 "The score is not a calibrated probability."]
        if state["source"]["kind"] == "capture":
            facts.append("The forest was trained on recorded AIT networks. Its scores are not validated on this Wi-Fi traffic.")
    sections.append({"key": "forest", "question": "What did the Random Forest predict?", "answer": answer, "facts": facts,
                     "refs": []})

    # 4. grouping
    links = Counter(link["shared_entity"] for link in incident["link_reasons"])
    shared = Counter(ip for a in alerts for ip in {a["src_ip"] or a["host_ip"]} if ip)
    facts = [f"{entity} links {_count(n, 'pair')} of alerts" for entity, n in links.most_common(4)]
    if not facts and shared:
        ip, n = shared.most_common(1)[0]
        facts = [f"{n} of {len(alerts)} alerts come from {ip}", "No separate link reason was stored for this incident."]
    facts.append(f"The incident grew through {_count(len(versions), 'version')} as new alerts arrived.")
    sections.append({"key": "grouping", "question": "Why were the alerts grouped?",
                     "answer": "They share a host and follow each other closely, so the Investigation Agent keeps them in "
                               "one evolving incident." if len(alerts) > 1 else "There is only one alert, so nothing was grouped.",
                     "facts": facts, "refs": [f"incident:{incident_id}"]})

    # 5. techniques
    techniques = [t for t in incident["candidate_techniques"] if t["support"] != "unmapped"]
    strong = [t for t in techniques if t["support"] == "strong"]
    sections.append({"key": "technique", "question": "What could it be?",
                     "answer": ("Possibly " + ", ".join(f"{t['technique_id']} {t['name']}" for t in techniques)
                                + (". Not confirmed." if len(strong) == len(techniques) else
                                   ". This is a hypothesis with weak evidence, not a finding.")) if techniques else
                     "No MITRE ATT&CK technique fits the evidence.",
                     "facts": [f"{t['technique_id']} {t['name']}: {t['support']} evidence from "
                               f"{_count(len(t['evidence_refs']), 'reference')}" for t in techniques] + ([STAGE_NOTE] if techniques else []),
                     "refs": [r for t in techniques for r in t["evidence_refs"][:3]]})

    # 6. severity
    if assessment:
        facts = [*assessment["severity_reasons"], f"Policy rule: {assessment['policy_rule_id']}"]
        answer = f"The Response Agent rated it {assessment['severity']} under its fixed severity policy."
        refs = [f"assessment:{assessment['message_id']}"]
    else:
        answer, facts, refs = "This version has not been assessed yet.", [], []
    sections.append({"key": "severity", "question": "Why this severity?", "answer": answer, "facts": facts, "refs": refs})

    # 7. response
    auto = [m for m in actions if m["producer"] == "response_agent"]
    live = next((m for m in auto if m["catalogue_rule"] == "CONTAIN-LIVE-BLOCK-SOURCE"), None)
    facts = [f"{m['action'].replace('_', ' ')}"
             + (f" on {m['target']['value']}" if m["target"]["value"] else "") + f": {m['reason']}" for m in auto]
    proposed = next((m for m in auto if m["catalogue_rule"] == "CONTAIN-LIVE-PROPOSE-BLOCK"), None)
    if live:
        answer = f"{live['target']['value']} raised repeated alerts, so the live response rule blocked it."
        facts.insert(0, "Severity says how strong the evidence is. The live response rule may block only the one watched device, "
                        "the block is reversible, and it is removed when the capture ends.")
        if live["severity"] == "Low":
            facts.insert(1, "This block was made at Low severity by the rule in use until 31 Dec 2026, which counted every alert "
                            "of the device. Since then a real block needs a scan that both detectors agree on, or an approval.")
    elif proposed:
        answer = f"The evidence against {proposed['target']['value']} is weak, so a block was only proposed to the administrator."
    elif auto:
        answer = "The Response Agent took the standard actions for this severity."
    else:
        answer = "No response action is stored."
    sections.append({"key": "response", "question": "Why this response?", "answer": answer, "facts": facts,
                     "refs": [f"containment:{m['message_id']}" for m in auto][:4]})

    # 8. approval
    held = [m for m in actions if m["operation"] == "hold"]
    people = [m for m in actions if m["producer"] == "analyst"]
    facts = [m["reason"] for m in people]
    if assessment and assessment["recommendations"]:
        done = service.reviews.summary(assessment)
        facts.append(f"{_count(done['pending'], 'written recommendation')} waiting for a decision. Recommendations are advice "
                     "and never run by themselves.")
    sections.append({"key": "approval", "question": "Was human approval required?",
                     "answer": f"Yes, for {_count(len(held), 'action')}: it waits for the administrator before anything is changed."
                     if held else "No. These automatic actions are reversible, and the administrator can undo each one.",
                     "facts": facts, "refs": []})

    # 9. what changed
    real = [b for b in lifecycles if b["installed_at"]]
    facts = [f"{s['label']}: {s['text']}" for b in lifecycles for s in b["steps"][1:]]
    if real:
        b = real[0]
        answer = (f"A real inbound rule for {b['ip']} was added to this laptop's firewall {b['install_s']:.1f} s after the decision."
                  + {"removed": " It has been removed since.", "installed": " It is active now."}.get(b["status"], " Its removal was not confirmed."))
    elif any(b["status"] == "failed" for b in lifecycles):
        answer = "Nothing. The firewall rule could not be installed."
    else:
        answer = "Nothing outside the project database. " + ("The actions are simulated." if auto else "")
    sections.append({"key": "changed", "question": "What actually changed on the system?", "answer": answer.strip(),
                     "facts": facts, "refs": []})
    return {"incident_id": incident_id, "version": incident["version"], "severity": assessment["severity"] if assessment else None,
            "run_state": state, "sections": sections}
