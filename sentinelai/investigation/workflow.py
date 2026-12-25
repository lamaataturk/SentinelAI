"""Structured investigation workflow over one incident (Research Phase 2, phase 6; Phase 3, part F).

Deterministic and read-only: it takes stored messages (an IncidentUpdate version, its
Alert messages, human review decisions) and behavioural findings, and returns a record
for the analyst. It writes no message, so the immutable message log and incident
versioning are untouched, and no language model is involved: every statement is built
from fields that exist, and every statement says what KIND of knowledge it is:

    observed_fact           what the stored telemetry/alerts literally contain
    verified_detection      an existing detector (rules / RF / IDS) fired
    model_observation       a behavioural finding from the label-free baseline
    statistical_deviation   a robust z-score of one window feature
    hypothesis              a possible explanation to check; never a conclusion
    analyst_conclusion      a decision a human recorded

The workflow summary at the end is a hypothesis-kind statement with an explicit
uncertainty level: only a human writes an analyst_conclusion.

Hypotheses never name an attack, an ATT&CK technique or a kill-chain stage; those stay
with the incident's own candidate_techniques / stage_hypotheses (produced from detection
evidence by the Investigation Agent's mapper, not from anomaly scores), which the
"attack_indicators" section quotes with their source.

Duplicate alerts or findings (same ID) are counted once, so repeating evidence never
raises a count or a confidence. Missing alerts, a missing findings file and unavailable
telemetry are reported, never filled in.
"""
from __future__ import annotations

from collections import Counter

import numpy as np
import pandas as pd

from .evidence_links import LinkConfig, link_alerts_to_findings

WORKFLOW_VERSION = "investigation-workflow-2.0"
LEVEL_RANK = {"weak": 0, "moderate": 1, "strong": 2}
LINK_MARGIN_S = 3600      # a finding within one hour of the incident's span is "related in time"
PREVIEW = 20
TIMELINE_MAX_EVENTS = 200  # above this, alerts are grouped into 15-minute buckets
BUCKET_S = 900

STEPS = (
    "receive_incident", "retrieve_linked_alerts", "retrieve_linked_findings", "identify_missing_evidence",
    "build_timeline", "identify_repeated_behaviour", "identify_conflicting_evidence",
    "summarise_attack_indicators", "evidence_supported_hypotheses", "conclusion_with_uncertainty",
)

# Telemetry the evidence model knows about. Only NetFlow exists in the AIT NetFlow data; the
# others are listed so a later source can be switched on (available_telemetry=...) without
# changing the workflow, and so the workflow never invents values for them.
TELEMETRY_SOURCES = {
    "netflow": "flow 5-tuple, start/end time, bytes, packets, duration",
    "dns_query_logs": "DNS query names and answers",
    "http_logs": "HTTP methods, URLs, status codes, user agents",
    "process_telemetry": "process names, command lines, parent processes",
    "user_identity": "user accounts behind connections",
    "endpoint_logs": "host events (EDR / Sysmon / syslog)",
    "file_activity": "file reads, writes, hashes",
    "authentication_logs": "logins, failures, privilege changes",
    "packet_payloads": "packet contents",
}
DEFAULT_TELEMETRY = ("netflow",)

DATASET_GAPS = (
    "No packet payloads or DNS query names: DNS tunnelling/exfiltration can only be inferred from flow sizes and counts.",
    "No endpoint, authentication, WAF or firewall logs: process, user and access context are unknown.",
    "Host identities are per network; behaviour cannot be compared with the same host on another network.",
)


def _ts(value) -> pd.Timestamp:
    return pd.Timestamp(value).tz_convert("UTC") if pd.Timestamp(value).tzinfo else pd.Timestamp(value, tz="UTC")


def _iso(ts: pd.Timestamp) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _stmt(kind: str, text: str, refs=(), **extra) -> dict:
    refs = list(refs)
    return {"kind": kind, "statement": text, "evidence_refs": refs[:PREVIEW],
            "evidence_refs_total": len(refs), **extra}


def _unique(items, key):
    seen, out = set(), []
    for x in items:
        if x[key] not in seen:
            seen.add(x[key])
            out.append(x)
    return out


def _incident_hosts(incident: dict, alerts: list[dict]) -> set:
    """Internal hosts of the incident: entities.hosts when given, else alert sources."""
    hosts = set(incident.get("entities", {}).get("hosts") or [])
    if not hosts:
        hosts = set(incident.get("entities", {}).get("ips") or [])
    for a in alerts:
        hosts.update(ip for ip in (a.get("src_ip"), a.get("host_ip")) if ip)
    return hosts


def related_findings(incident: dict, alerts: list[dict], findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """(on incident hosts, on other hosts that talk to incident hosts), both near the incident in time."""
    hosts = _incident_hosts(incident, alerts)
    start = _ts(incident["start_time"]) - pd.Timedelta(seconds=LINK_MARGIN_S)
    end = _ts(incident["end_time"]) + pd.Timedelta(seconds=LINK_MARGIN_S)
    same, peers = [], []
    for f in findings:
        if f.get("network") != incident.get("network"):
            continue
        fs, fe = _ts(f["time_window"]["start"]), _ts(f["time_window"]["end"])
        if fe < start or fs > end:
            continue
        if f["source_host"] in hosts:
            same.append(f)
        elif {d["ip"] for d in f["destinations"]["top_hosts"]} & hosts:
            peers.append(f)
    return same, peers


def _timeline(alerts: list[dict], findings: list[dict], links_by_finding: dict) -> dict:
    events = []
    for f in findings:
        events.append({"time": f["time_window"]["start"], "end": f["time_window"]["end"], "type": "behavioral_finding",
                       "evidence_type": "model_observation", "finding_id": f["finding_id"], "host": f["source_host"],
                       "category": f["category"], "flows": f["supporting_flows"],
                       "linked_alerts": links_by_finding.get(f["finding_id"], 0)})
    if len(alerts) <= TIMELINE_MAX_EVENTS:
        for a in alerts:
            events.append({"time": a["first_seen"], "end": a.get("last_seen"), "type": "alert",
                           "evidence_type": "direct_evidence", "alert_id": a["message_id"], "detector": a.get("detector"),
                           "rules": list(a.get("rule_hits") or []), "host": a.get("src_ip") or a.get("host_ip"),
                           "dst": a.get("dst_ip"), "dst_port": a.get("dst_port")})
        grouped = False
    else:
        t = pd.to_datetime(pd.Series([a["first_seen"] for a in alerts]), utc=True, format="mixed")
        b = t.dt.floor(f"{BUCKET_S}s")
        frame = pd.DataFrame({"bucket": b, "detector": [a.get("detector") for a in alerts],
                              "host": [a.get("src_ip") or a.get("host_ip") for a in alerts],
                              "rules": ["+".join(a.get("rule_hits") or []) or "RF" for a in alerts],
                              "id": [a["message_id"] for a in alerts]})
        for bucket, g in frame.groupby("bucket", sort=True):
            events.append({"time": _iso(bucket), "end": _iso(bucket + pd.Timedelta(seconds=BUCKET_S)),
                           "type": "alert_bucket", "evidence_type": "direct_evidence", "alerts": int(len(g)),
                           "hosts": g["host"].value_counts().head(3).to_dict(),
                           "alert_types": g["rules"].value_counts().head(3).to_dict(),
                           "detectors": g["detector"].value_counts().to_dict(),
                           "alert_ids_preview": g["id"].head(5).tolist()})
        grouped = True
    events.sort(key=lambda e: (_ts(e["time"]), e["type"]))
    return {"grouped": grouped, "bucket_seconds": BUCKET_S if grouped else None, "events": events,
            "events_total": len(events),
            "order_note": "Times are flow start times; NetFlow export can delay or split long flows, so the order "
                          "of events less than a few seconds apart is not reliable."}


def _repeated(alerts: list[dict], findings: list[dict]) -> list[dict]:
    out = []
    if alerts:
        t = pd.to_datetime(pd.Series([a["first_seen"] for a in alerts]), utc=True, format="mixed").dt.floor(f"{BUCKET_S}s")
        key = pd.Series([f"{a.get('src_ip') or a.get('host_ip')} -> {'+'.join(a.get('rule_hits') or []) or 'RF'}"
                         f" (port {a.get('dst_port')})" for a in alerts])
        per = pd.DataFrame({"key": key, "bucket": t, "id": [a["message_id"] for a in alerts]})
        rep = per.groupby("key").agg(buckets=("bucket", "nunique"), alerts=("id", "size"),
                                     first=("bucket", "min"), last=("bucket", "max"))
        for k, r in rep[rep.buckets >= 2].sort_values("alerts", ascending=False).head(10).iterrows():
            ids = per.loc[per.key == k, "id"].tolist()
            out.append(_stmt("observed_fact", f"Repeated alert pattern {k}: {r.alerts} alerts in {r.buckets} separate "
                             f"15-minute periods between {_iso(r['first'])} and {_iso(r['last'])}.", ids))
    by_host = Counter(f["source_host"] for f in findings)
    for host, n in by_host.most_common():
        if n >= 2:
            fs = [f for f in findings if f["source_host"] == host]
            feats = Counter(f["behavior"]["deviations"][0]["feature"] for f in fs if f["behavior"]["deviations"])
            out.append(_stmt("model_observation", f"{host} has {n} separate behavioural findings near the incident; the "
                             f"most common top deviation is {feats.most_common(1)[0][0] if feats else 'n/a'}.",
                             [f"finding:{f['finding_id']}" for f in fs]))
    return out


def _conflicts(incident: dict, alerts: list[dict], findings: list[dict], links: list[dict]) -> list[dict]:
    out = []
    peer = [f for f in findings if f["category"] == "unusual_likely_benign"]
    if peer:
        out.append(_stmt("model_observation", f"{len(peer)} related finding(s) show a peer-wide pattern (the same deviation "
                         "on many hosts at once), which points to routine behaviour rather than this incident.",
                         [f"finding:{f['finding_id']}" for f in peer]))
    by_text: dict = {}
    for l in links:
        for c in l["conflicting"]:
            by_text.setdefault(c, []).append(f"alert:{l['alert_id']}")
    for text, refs in sorted(by_text.items(), key=lambda kv: -len(kv[1]))[:5]:
        out.append(_stmt("model_observation", f"{len(refs)} alert-finding link(s) have conflicting evidence: {text}.", refs))
    detectors = Counter(a.get("detector") for a in alerts)
    if detectors.get("rf") and detectors.get("rules") and not detectors.get("hybrid"):
        out.append(_stmt("verified_detection", "The Random Forest and the rules never fired on the same flow in this "
                         "incident: the two detectors see different parts of it.",
                         [a["message_id"] for a in alerts]))
    benign = incident.get("benign_explanations") or []
    for b in [benign] if isinstance(benign, str) else benign:
        out.append(_stmt("observed_fact", f"Stored benign explanation: {b}"))
    quiet = [f for f in findings if f["detection_overlap"]["alerted_flows"] == 0 and f["category"] == "insufficient_evidence"]
    if quiet and len(quiet) == len(findings):
        out.append(_stmt("model_observation", "Every related finding rests on a single window with few flows and no alert; "
                         "the behavioural evidence is thin.", [f"finding:{f['finding_id']}" for f in quiet]))
    return out


def _brief(item: dict, source: str) -> dict:
    """A mapper entry with its long evidence lists cut to a preview (totals kept)."""
    out = {"source": source}
    for k, v in item.items():
        if isinstance(v, list) and len(v) > 5:
            out[k] = v[:5]
            out[f"{k}_total"] = len(v)
        else:
            out[k] = v
    return out


def _indicators(incident: dict, alerts: list[dict]) -> dict:
    rules = Counter(r for a in alerts for r in (a.get("rule_hits") or []))
    ports = Counter(a.get("dst_port") for a in alerts)
    dsts = Counter(a.get("dst_ip") for a in alerts)
    srcs = Counter(a.get("src_ip") or a.get("host_ip") for a in alerts)
    return {
        "source": "verified detections and the incident's own mapper output (not behavioural findings)",
        "rules_fired": dict(rules.most_common(10)),
        "top_destination_ports": {str(k): v for k, v in ports.most_common(10) if k is not None},
        "top_destination_hosts": dict((k, v) for k, v in dsts.most_common(10) if k),
        "top_source_hosts": dict((k, v) for k, v in srcs.most_common(10) if k),
        "distinct_destination_ports": len([p for p in ports if p is not None]),
        "distinct_destination_hosts": len([d for d in dsts if d]),
        "candidate_techniques": [_brief(t, "incident.candidate_techniques") for t in incident.get("candidate_techniques") or []],
        "stage_hypotheses": [_brief(s, "incident.stage_hypotheses") for s in incident.get("stage_hypotheses") or []],
    }


def investigate_incident(incident: dict, alerts: list[dict], findings: list[dict] | None,
                         reviews: list[dict] | None = None, *, available_telemetry=DEFAULT_TELEMETRY,
                         link_cfg: LinkConfig = LinkConfig(), hubs: dict | None = None) -> dict:
    """Run the ten steps over one incident version. ``findings=None`` means no findings file.
    ``hubs``: network-wide hub hosts (evidence_links.network_hubs); without them they are
    estimated from this incident's alerts and the findings."""
    reviews = reviews or []
    findings_available = findings is not None
    alerts = _unique(alerts, "message_id")
    alerts.sort(key=lambda a: (a["first_seen"], a["message_id"]))
    findings = _unique(findings or [], "finding_id")
    alert_ids = [a["message_id"] for a in alerts]
    wanted = list(dict.fromkeys(incident["alert_ids"]))
    missing_alerts = sorted(set(wanted) - set(alert_ids))
    detectors = Counter(a.get("detector") for a in alerts)
    rules = Counter(r for a in alerts for r in (a.get("rule_hits") or []))
    src = Counter(a.get("src_ip") or a.get("host_ip") for a in alerts)
    scores = [a["rf_score"] for a in alerts if a.get("rf_score") is not None]

    # 1 receive incident / 2 linked alerts
    facts = [
        _stmt("observed_fact", f"Incident {incident['incident_id']} version {incident['version']} groups "
              f"{len(wanted)} alerts on network {incident['network']} between "
              f"{incident['start_time']} and {incident['end_time']}.", wanted),
        _stmt("observed_fact", "Most frequent alert source hosts: " + ", ".join(
            f"{h} ({n})" for h, n in src.most_common(5) if h) + ".", alert_ids),
    ]
    if missing_alerts:
        facts.append(_stmt("observed_fact", f"{len(missing_alerts)} of the incident's alerts "
                           "are not in the store and could not be read.", missing_alerts))
    detection = [_stmt("verified_detection", f"Detector '{d}' produced {n} of the alerts.",
                       [a["message_id"] for a in alerts if a.get("detector") == d]) for d, n in detectors.most_common()]
    detection += [_stmt("verified_detection", f"Rule {r} fired on {n} alerts.",
                        [a["message_id"] for a in alerts if r in (a.get("rule_hits") or [])]) for r, n in rules.most_common()]
    if scores:
        detection.append(_stmt("verified_detection", f"Random Forest scores of the alerts: median {np.median(scores):.2f}, "
                               f"max {max(scores):.2f} ({len(scores)} alerts carry a score).",
                               [a["message_id"] for a in alerts if a.get("rf_score") is not None]))

    # 3 linked findings: explicit alert<->finding links, plus findings on incident hosts / peers in time
    same, peers = related_findings(incident, alerts, findings)
    candidates = _unique(same + peers, "finding_id")
    linked = link_alerts_to_findings(alerts, [f for f in findings if f.get("network") == incident.get("network")],
                                     link_cfg, hubs=hubs, scope="this incident's alerts")
    links_by_finding = {k: v["links"] for k, v in linked["per_finding"].items() if v["links"]}
    by_id = {f["finding_id"]: f for f in findings}
    for fid in links_by_finding:
        if fid not in {c["finding_id"] for c in candidates}:
            candidates.append(by_id[fid])
    link_summary = []
    links_of: dict = {}
    for l in linked["links"]:
        links_of.setdefault(l["finding_id"], []).append(l)
    for fid, n in sorted(links_by_finding.items(), key=lambda kv: -kv[1]):
        ls = links_of[fid]
        rel = Counter(l["relation"] for l in ls)
        lvl = Counter(l["level"] for l in ls)
        link_summary.append({"finding_id": fid, "links": n, "by_relation": dict(rel), "by_level": dict(lvl),
                             "max_strength": max(l["strength"] for l in ls),
                             "supporting_example": ls[0]["supporting"], "conflicting_example": next(
                                 (l["conflicting"] for l in ls if l["conflicting"]), [])})

    # strongest alert-finding link per finding. Weak links (victim-side / distant same-host) agree with
    # the labels far less often than strong ones, so they are named as weak wherever they are used.
    best_level = {fid: max((l["level"] for l in ls), key=LEVEL_RANK.get) for fid, ls in links_of.items()}
    model_obs, deviations, unexplained = [], [], []
    for f in candidates:
        level = best_level.get(f["finding_id"])
        where = ("an incident host" if f in same else "a host that contacted an incident host" if f in peers
                 else f"a host linked to the incident's alerts by {level} link(s) only" if level == "weak"
                 else "a host linked to the incident's alerts")
        weak_note = " A weak link is a lead to check, not evidence that the finding is related."             if f not in same and f not in peers and level == "weak" else ""
        model_obs.append(_stmt(
            "model_observation",
            f"Behavioural finding {f['finding_id']} on {where} ({f['source_host']}), "
            f"{f['time_window']['start']} to {f['time_window']['end']}, {f['supporting_flows']} flows, "
            f"category '{f['category']}': {f['category_reason']}.{weak_note}",
            f["evidence_refs"], finding_id=f["finding_id"], category=f["category"], confidence=f["confidence"],
            linked_alerts=links_by_finding.get(f["finding_id"], 0), strongest_link=level))
        for d in f["behavior"]["deviations"]:
            deviations.append(_stmt("statistical_deviation",
                                    f"{f['source_host']}: {d['feature']} {d['direction']} (robust z {d['robust_z']}).",
                                    finding_id=f["finding_id"]))
        unalerted = f["supporting_flows"] - f["detection_overlap"]["alerted_flows"]
        if unalerted > 0 and f["category"] in ("overlaps_alerts", "unexplained_suspicious"):
            unexplained.append(_stmt("model_observation",
                                     f"{unalerted} flows of finding {f['finding_id']} on {f['source_host']} "
                                     "are not covered by any alert.", f["evidence_refs"], finding_id=f["finding_id"]))

    correlation = []
    hosts_with_findings = sorted({f["source_host"] for f in candidates})
    if len(hosts_with_findings) > 1:
        correlation.append(_stmt("model_observation",
                                 f"{len(hosts_with_findings)} hosts show behavioural findings within one hour of the incident: "
                                 + ", ".join(hosts_with_findings[:10]) + ". Co-occurrence in time does not show that one caused another.",
                                 [f"finding:{f['finding_id']}" for f in candidates]))
    if links_by_finding:
        correlation.append(_stmt("model_observation", f"{sum(links_by_finding.values())} alert-finding links "
                                 f"({dict(Counter(l['relation'] for l in linked['links']))}); "
                                 f"{linked['unmatched_alerts']} of {linked['alerts']} alerts have no linked finding.",
                                 [f"finding:{k}" for k in links_by_finding]))

    # 4 missing evidence (and explicit telemetry availability)
    telemetry = {k: {"available": k in available_telemetry, "provides": v} for k, v in TELEMETRY_SOURCES.items()}
    missing = list(DATASET_GAPS)
    missing += [f"{k} unavailable: {v['provides']} are unknown, not assumed." for k, v in telemetry.items() if not v["available"]]
    if missing_alerts:
        missing.append(f"{len(missing_alerts)} alerts referenced by the incident are not in the alert store.")
    if not findings_available:
        missing.append("No behavioural findings file: the label-free baseline was not run for this database.")
    elif not same:
        missing.append("No behavioural finding covers the incident's hosts and time: the baseline saw nothing unusual "
                       "beyond the alerts, or the behaviour resembles training traffic.")
    if any(f["category"] == "insufficient_evidence" for f in same):
        missing.append("Some related findings rest on a single window with few flows.")

    # 5 timeline / 6 repeated behaviour / 7 conflicts / 8 indicators
    timeline = _timeline(alerts, candidates, links_by_finding)
    repeated = _repeated(alerts, candidates)
    conflicts = _conflicts(incident, alerts, candidates, linked["links"])
    indicators = _indicators(incident, alerts)

    # 9 hypotheses (each with supporting and counter evidence)
    inc_start, inc_end = _ts(incident["start_time"]), _ts(incident["end_time"])
    before = [f for f in same if _ts(f["time_window"]["start"]) < inc_start]
    after = [f for f in same if _ts(f["time_window"]["end"]) > inc_end]
    hypotheses = []

    def hyp(text, refs, check, counter=()):
        hypotheses.append(_stmt("hypothesis", text, refs, status="to_check", check=check,
                                counter_evidence=list(counter)[:5]))

    if before:
        hyp("Unusual behaviour on incident hosts started before the first alert; "
            "the activity may have begun earlier than the incident window shows.",
            [r for f in before for r in f["evidence_refs"]], "Review the earliest supporting flows of the listed findings.",
            [f"{f['finding_id']} is {f['category']}" for f in before if f["category"] in ("insufficient_evidence", "unusual_likely_benign")])
    if after:
        hyp("Unusual behaviour on incident hosts continued after the last alert; "
            "the activity may not have stopped when the alerts did.",
            [r for f in after for r in f["evidence_refs"]],
            "Review flows after the incident end time for the same hosts and destinations.",
            [f"{f['finding_id']} is {f['category']}" for f in after if f["category"] in ("insufficient_evidence", "unusual_likely_benign")])
    if unexplained:
        hyp("Part of the unusual traffic around this incident is not explained by "
            "any existing detection; it may be related activity the rules do not cover, or benign.",
            [r for s in unexplained for r in s["evidence_refs"]],
            "Compare the unalerted flows' destinations and ports with the alerted ones.")
    if peers:
        hyp("Other hosts that contacted incident hosts also behaved unusually; "
            "they may be involved, or may be reacting to the same event.",
            [r for f in peers for r in f["evidence_refs"]],
            "Check whether the peer findings share destinations or timing with the alerts.")
    strong_direct = [s for s in link_summary if s["by_relation"].get("direct")]
    if strong_direct:
        hyp("The behavioural baseline independently flagged the same traffic the detectors alerted on; the alerted "
            "activity is unusual for this network, not only rule-matching.",
            [f"finding:{s['finding_id']}" for s in strong_direct],
            "Confirm the shared flows are the incident's main activity, not a side effect.",
            [f"{s['finding_id']}: {', '.join(s['conflicting_example'])}" for s in strong_direct if s["conflicting_example"]])

    # 10 conclusion with uncertainty (a summary for the analyst, kind hypothesis; never analyst_conclusion)
    notes = incident.get("uncertainty_notes") or []
    unc = [notes] if isinstance(notes, str) else [str(u) for u in notes]     # a string in stored IncidentUpdates
    for f in candidates:
        unc += [f"{f['finding_id']}: {u}" for u in f["uncertainty"] if not u.startswith("NetFlow only")]
    # Behavioural support needs a finding on an incident host or a link stronger than "weak"; weak links
    # alone are reported as such and never count as support.
    non_weak_links = any(lvl != "weak" for lvl in best_level.values())
    support = ("none" if not same and not links_by_finding else
               "sustained" if any(f["time_window"]["sustained"] for f in same) else
               "single-window" if same or non_weak_links else "weak links only")
    # NetFlow-only evidence never supports "low" uncertainty. "medium" needs two independent sources that
    # agree on the same flows (RF and a rule on one flow = hybrid alerts, or the label-free baseline
    # flagging alerted flows) and no missing alerts; one detector alone leaves it "high".
    corroborated = bool(detectors.get("hybrid")) or bool(strong_direct)
    level = "medium" if alerts and corroborated and not missing_alerts else "high"
    parts = [f"{len(alerts)} stored alerts ({', '.join(f'{d} {n}' for d, n in detectors.most_common())})"]
    if indicators["candidate_techniques"]:
        parts.append("mapper candidates " + ", ".join(f"{t.get('technique_id')} ({t.get('support')})"
                                                      for t in indicators["candidate_techniques"]))
    parts.append(f"LOF behavioural-finding support: {support}")
    conclusion = _stmt("hypothesis", "Workflow summary, to be confirmed by an analyst: " + "; ".join(parts) + ".",
                       [f"incident:{incident['incident_id']}"], status="workflow_summary", uncertainty=level,
                       uncertainty_reasons=(["NetFlow only: no payload, DNS names, endpoint or authentication data"]
                                            + ([] if corroborated else ["one detector only, not corroborated by a second source"])
                                            + (["some incident alerts are missing from the store"] if missing_alerts else [])
                                            + (["LOF behavioural findings unavailable (no findings file; Isolation Forest anomaly "
                                                  "signals are reported separately)"] if not findings_available else [])
                                            + (["related findings are thin (single window / few flows)"]
                                               if candidates and all(f["category"] == "insufficient_evidence" for f in candidates) else [])))
    conclusions = [_stmt("analyst_conclusion", f"Analyst decision '{r['decision']}' on {r['recommendation_ref']}"
                         + (f": {r['comment']}" if r.get("comment") else "") + ".", [r["review_id"]])
                   for r in _unique(reviews, "review_id") if r.get("incident_id") == incident["incident_id"]]

    return {
        "incident_id": incident["incident_id"], "incident_version": incident["version"],
        "workflow_version": WORKFLOW_VERSION, "steps": list(STEPS),
        "observed_facts": facts,
        "verified_detection_evidence": detection,
        "linked_alerts": {"referenced": len(wanted), "stored": len(alerts), "missing": len(missing_alerts),
                          "missing_preview": missing_alerts[:PREVIEW], "by_detector": dict(detectors)},
        "linked_findings": {"available": findings_available, "on_incident_hosts": len(same),
                            "on_peer_hosts": len(peers), "linked_by_alerts": link_summary[:PREVIEW],
                            "links_by_relation": linked["links_by_relation"], "links_by_level": linked["links_by_level"],
                            "rejected_candidates": linked["rejected"], "unmatched_alerts": linked["unmatched_alerts"],
                            "hub_hosts": linked["hubs"].get(incident.get("network"), []),
                            "link_model": {"version": linked["version"], "config": linked["config_fingerprint"]}},
        "model_observations": model_obs,
        "statistical_deviations": deviations[:3 * PREVIEW],
        "unexplained_observations": unexplained,
        "cross_host_and_time": correlation,
        "timeline": timeline,
        "repeated_behaviour": repeated,
        "conflicting_evidence": conflicts,
        "attack_indicators": indicators,
        "hypotheses": hypotheses,
        "missing_evidence": missing,
        "telemetry": telemetry,
        "confidence": {"incident_confidence": incident.get("confidence"), "behavioral_support": support,
                       "uncertainty": unc[:PREVIEW]},
        "conclusion": conclusion,
        "analyst_conclusions": conclusions or [_stmt("analyst_conclusion", "No analyst decision recorded yet.")],
        "related_finding_ids": [f["finding_id"] for f in candidates],
    }
