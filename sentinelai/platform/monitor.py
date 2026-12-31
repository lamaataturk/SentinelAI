"""The Live Monitor's read model: one snapshot of a run, and what is new since a cursor.

Everything is read from what the agents, the capture and the firewall step stored. A value that was
not recorded is None ("not recorded" on screen), never estimated. This module also holds the ONE
definition of what is real and what is simulated (run_state, block_lifecycle) that every page uses.
"""
from __future__ import annotations

import json
import sqlite3
import time
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from sentinelai.platform.live_store import query_flows
from sentinelai.platform.metadata import message_count
from sentinelai.platform.sessions import capture_state, heartbeat_of, live_status
from sentinelai.platform.sqlite_access import connect_readonly, table_exists
from sentinelai.response.containment import action_states, copied_to_firewall
from sentinelai.response.lab_firewall import firewall_state

MAX_EVENTS = 400            # events sent at once
MAX_FLOWS = 300
MAX_DEVICES = 24
QUIET_S = 120               # a device without traffic for this long is shown as inactive
ACTIVE_THREAT_S = 300       # an incident source stays an active threat this long after its last alert
AGENTS = ("capture", "detection", "investigation", "response", "reporting")
FAILS_IN = {"Alert": "investigation", "IncidentUpdate": "response", "Assessment": "reporting",
            "ReportRequest": "reporting", "ContainmentAction": "response", "review": "investigation"}
RULE_TEXT = {"R-DNS-LARGE-QUERY": ("Unusually large DNS messages", "win5_dns_avg_bytes",
                                   "average DNS message size over the last 5 minutes", "bytes"),
             "R-DNS-VOLUME-HIGH": ("Very many DNS queries", "win5_dns_count", "DNS queries in the last 5 minutes", "queries"),
             "R-MANY-PORTS-5MIN": ("Many ports tried (port scan)", "win5_distinct_dst_ports",
                                   "different ports in the last 5 minutes", "ports")}
METHOD = {"rules": "Rule", "rf": "Random Forest", "hybrid": "Random Forest + rule", "ids": "IDS", "context": "Host context"}
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


def epoch(value) -> float | None:
    if value is None or isinstance(value, (int, float)):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def iso(value: float | None) -> str | None:
    return None if value is None else datetime.fromtimestamp(value, timezone.utc).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------- what is real
def run_state(service) -> dict:
    """source: where the traffic comes from. enforcement: whether anything outside the database changed."""
    db, mode = service.settings.db_path, service.settings.mode
    status = live_status(db)
    events = firewall_state(db)["events"]
    kind = (status or {}).get("source_kind")
    demonstration = mode == "demo" or service.data_source == "fixtures"
    if demonstration:
        source = ("demo", "Synthetic demo data")
    elif mode == "lab":
        source = ("lab", "Synthetic lab flows")
    elif kind == "capture":
        source = ("capture", "Real packet capture")
    elif status:
        source = ("replay", "Replay of recorded AIT flows")
    elif service.data_source == "agents" and Path(db).is_file():
        source = ("batch", "Recorded AIT flows (batch run)")
    else:
        source = ("none", "No session yet")
    respond = ((status or {}).get("context") or {}).get("respond")
    if events or (kind == "capture" and respond == "firewall"):
        enforcement = ("real", "Real firewall on this laptop",
                       "Blocks of the watched device are real inbound rules in this laptop's own firewall. "
                       "Every other action is simulated.")
    else:
        enforcement = ("simulated", "Simulated actions only", "No real firewall, host or network is changed.")
    return {"source": {"kind": source[0], "label": source[1]},
            "enforcement": {"kind": enforcement[0], "label": enforcement[1], "detail": enforcement[2]},
            "capture": capture_state(status) if kind == "capture" else ("none" if not status else "replay"),
            "demonstration": demonstration}


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:].rstrip(".") + "."


def _verification(service, ip: str, installed: float, removed: float | None) -> dict:
    """Did the block stop the traffic? Packets are captured before the firewall drops them, so attempts stay
    visible. What a working block changes is that this laptop no longer answers them."""
    flows = [f for f in service.captured_flows() if f["src_ip"] == ip]
    before = [f for f in flows if f["end_ms"] / 1000 <= installed]
    # one second of grace: a connection that was open while the rule was added proves nothing
    after = [f for f in flows if f["start_ms"] / 1000 >= installed + 1 and (removed is None or f["end_ms"] / 1000 < removed)]
    if not after:
        return {"state": "not_measured", "text": "No traffic from this address since the rule was installed, so its "
                                                 "effect was not measured."}
    if any(f["answered"] is None for f in after):
        single = sum(f["packets"] == 1 for f in after)
        return {"state": "not_measured", "text": f"{len(after)} attempts after the rule, {single} of them a single "
                "unanswered packet. This older session did not record replies, so this is a sign, not a check."}
    ports = {(f["dst_port"], f["protocol_name"]) for f in before if f["answered"]}
    checked = [f for f in after if (f["dst_port"], f["protocol_name"]) in ports]
    answered = sum(bool(f["answered"]) for f in after)
    if answered:
        return {"state": "not_effective", "text": f"{answered} of {len(after)} attempts after the rule were still "
                                                  "answered. The rule is installed but does not stop this traffic."}
    if len(checked) < 3:
        return {"state": "not_measured", "text": f"{len(after)} attempts after the rule, none answered. Too few went to "
                                                 "a service that had answered before to call the block verified."}
    return {"state": "verified", "text": f"{len(checked)} attempts after the rule went to a service that had answered "
                                         "before. None was answered any more."}


def block_lifecycle(service, state: dict, events: list[dict], capture: str) -> dict:
    """One block_ip action, step by step. A step is done only when its own record exists."""
    first, latest, ip = state["first"], state["latest"], state["first"]["target"]["value"]
    # A proposed block counts from its approval; a waiting or declined one never reached a firewall.
    applied = next((m for m in state["history"] if m["operation"] == "apply"), None)
    decided = epoch((applied or first)["created_at"])
    real = copied_to_firewall(first)
    own = [e for e in events if e["ip"] == ip and (epoch(e["at"]) or 0) >= decided]
    installed = next((e for e in own if e["event"] == "blocked"), None)
    removed = next((e for e in reversed(own) if e["event"] == "unblocked"), None)
    if removed and installed and epoch(removed["at"]) < epoch(own[-1]["at"]) and own[-1]["event"] == "blocked":
        removed = None
    failed = next((e for e in reversed(own) if e["event"] == "failed"), None)
    undone = next((m for m in state["history"] if m["operation"] == "revert"), None)
    steps = [{"key": "decision", "label": "Agent decision", "state": "done", "at": first["created_at"],
              "text": f"{first['producer'].replace('_', ' ').title()}, rule {first['catalogue_rule']}"}]
    if applied is None:
        ended = capture not in ("running", "stopping", "none", "replay")
        status = "removed" if undone else ("expired" if ended else "waiting")
        steps.append({"key": "approval", "label": "Administrator approval", "state": "waiting" if status == "waiting" else "done",
                      "at": undone["created_at"] if undone else None,
                      "text": {"waiting": "The evidence is weak, so the block is only proposed. Nothing is blocked.",
                               "removed": "Declined. Nothing was blocked.",
                               "expired": "The capture ended before anybody decided. Nothing was blocked."}[status]})
    elif not real:
        steps += [{"key": "requested", "label": "Block requested", "state": "simulated", "at": first["created_at"],
                   "text": "Simulated blocklist only. No firewall was asked to do anything."}]
        status = "removed" if undone else "simulated"
    else:
        steps.append({"key": "requested", "label": "Block requested", "state": "done", "at": (applied or first)["created_at"],
                      "text": "Passed to the capture process, which owns this laptop's firewall."})
        if installed:
            steps.append({"key": "installed", "label": "Firewall rule installed", "state": "done", "at": installed["at"],
                          "text": _sentence(installed["detail"])})
            check = _verification(service, ip, epoch(installed["at"]), epoch(removed["at"]) if removed else None)
            steps.append({"key": "verified", "label": "Traffic enforcement", "state": check["state"], "at": None,
                          "text": check["text"]})
            status = "removed" if removed else ("installed" if capture in ("running", "stopping") else "unconfirmed")
        elif failed:
            steps.append({"key": "installed", "label": "Firewall rule failed", "state": "failed", "at": failed["at"],
                          "text": _sentence(failed["detail"])})
            status = "failed"
        elif undone:
            status = "removed"
        elif capture in ("running", "stopping"):
            steps.append({"key": "installed", "label": "Firewall rule", "state": "waiting", "at": None,
                          "text": "Waiting for the capture process to confirm it."})
            status = "requested"
        else:
            steps.append({"key": "installed", "label": "Firewall rule", "state": "failed", "at": None,
                          "text": "The capture ended before it confirmed a rule."})
            status = "failed"
    if applied is not None and (removed or undone):
        who = f"Undone by {undone['analyst'] or 'an analyst'}. " if undone else ""
        steps.append({"key": "removed", "label": "Block removed" if removed or not real else "Undo requested",
                      "state": "done", "at": removed["at"] if removed else undone["created_at"],
                      "text": who + (_sentence(removed["detail"]) if removed else "The simulated entry was withdrawn.")})
    elif status == "unconfirmed":
        steps.append({"key": "removed", "label": "Removal not confirmed", "state": "failed", "at": None,
                      "text": "The capture stopped reporting while the rule was active. It may still be in Windows "
                              "Firewall: run python scripts/run_capture.py --clear-firewall as Administrator."})
    text = {"installed": "Firewall rule applied", "removed": "Block removed", "failed": "Firewall rule failed",
            "requested": "Containment requested", "simulated": "Blocked on the simulated layer",
            "waiting": "Waiting for approval", "expired": "Not blocked, the capture ended",
            "unconfirmed": "Removal not confirmed"}[status]
    if applied is None and undone:
        text = "Block declined"
    return {"action_id": state["action_id"], "ip": ip, "real": real, "status": status, "status_text": text,
            "incident_id": first["incident_id"], "incident_version": first["incident_version"], "severity": first["severity"],
            "rule": first["catalogue_rule"], "reason": first["reason"], "initiated_by": first["producer"],
            "undone_by": undone["analyst"] if undone else None, "evidence_refs": first["evidence_refs"],
            "can_undo": latest["operation"] != "revert" and status in ("installed", "requested", "simulated"), "waiting": status == "waiting", "requires_confirmation": first["requires_confirmation"], "applied": applied is not None,
            "decided_at": (applied or first)["created_at"], "installed_at": installed["at"] if installed else None,
            "install_s": round(epoch(installed["at"]) - decided, 3) if installed else None, "steps": steps}


def blocks(service, capture: str | None = None) -> list[dict]:
    events = firewall_state(service.settings.db_path)["events"]
    capture = capture or run_state(service)["capture"]
    states = action_states([m for m in service._messages("ContainmentAction") if m["action"] == "block_ip"])
    return [block_lifecycle(service, s, events, capture) for s in reversed(states.values())]


# ---------------------------------------------------------------------- numbers
def evidence_level(incident: dict, assessment: dict | None) -> dict:
    """How sure the evidence is, in words that never call suspicious traffic an attack."""
    rule = (assessment or {}).get("policy_rule_id")
    if rule == "SEV-CRITICAL-ASSET-EXPLOIT":
        return {"level": "confirmed", "text": "Attack confirmed by reviewed log evidence"}
    if any(t["support"] == "strong" for t in incident["candidate_techniques"] + incident["stage_hypotheses"]):
        return {"level": "supported", "text": "Attack evidence reviewed or independently supported"}
    if rule == "SEV-CORROBORATED-SCAN":
        return {"level": "corroborated", "text": "Suspicious, two detectors agree. Not a confirmed attack"}
    return {"level": "suspicious", "text": "Suspicious activity only. Not a confirmed attack"}


def _percentile(values: list[float]) -> dict | None:
    v = sorted(x for x in values if x is not None)
    if not v:
        return None
    return {"n": len(v), "median": round(v[len(v) // 2], 3), "max": round(v[-1], 3), "last": round(values[-1], 3)}


def _stages(db) -> dict:
    conn = connect_readonly(db)
    out = {"flow": {}, "message": {}, "report": []}
    if conn is None:
        return out
    with closing(conn):
        if not table_exists(conn, "stage_timings"):
            return out
        for kind, item, stage, wall, event, ref in conn.execute(
                "SELECT item_kind, item_id, stage, wall_ts, event_ts, ref FROM stage_timings"):
            if kind == "flow":
                out["flow"].setdefault(ref, {"event": event})[stage] = wall       # keyed by the alert
            elif kind == "message":
                out["message"][item] = wall
            else:
                out["report"].append((wall, item, ref))
    out["report"].sort()
    return out


def timings(service, stages: dict, lifecycles: list[dict]) -> dict:
    """The five steps of the chain, each from the two records that mark its start and end."""
    written = stages["message"]
    capture_to_score, score_to_alert = [], []
    flows = [f for f in service.captured_flows() if f["scored_at"]]
    if flows:
        capture_to_score = [f["scored_at"] - f["start_ms"] / 1000 for f in flows]
    for alert, f in stages["flow"].items():
        if not flows and f.get("detection") and f.get("event") and f.get("scheduled"):
            capture_to_score.append(f["detection"] - f["scheduled"])
        if f.get("detection") and alert in written:
            score_to_alert.append(max(0.0, written[alert] - f["detection"]))
    updates = {(u["incident_id"], u["version"]): u for u in service._messages("IncidentUpdate")}
    to_decision = []
    for m in service._messages("ContainmentAction"):
        if m["producer"] != "response_agent" or m["action"] == "log_only" or m["message_id"] not in written:
            continue
        update = updates.get((m["incident_id"], m["incident_version"]))
        seen = [written[a] for a in (update or {}).get("alert_ids", []) if a in written]
        if seen and written[m["message_id"]] >= max(seen):
            to_decision.append(written[m["message_id"]] - max(seen))
    install = [b["install_s"] for b in reversed(lifecycles) if b["install_s"] is not None]
    return {"capture_to_scoring": _percentile(capture_to_score), "scoring_to_alert": _percentile(score_to_alert),
            "alert_to_decision": _percentile(to_decision), "decision_to_firewall": _percentile(install)}


def _packets(service, status: dict | None) -> int | None:
    counted = status["capture"].get("packets", 0) if (status or {}).get("source_kind") == "capture" and "capture" in status else None
    if counted is None:                       # older runs kept the counter only in their final summary
        try:
            path = Path(service.settings.db_path).parent / "capture_summary.json"
            counted = json.loads(path.read_text(encoding="utf-8"))["capture"].get("packets")
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            return None
    return counted


def flow_rate(status: dict | None, flows: list[dict], state: str) -> dict:
    """Flows per second: over the last 10 s while capturing, otherwise over the time in which traffic arrived."""
    if state == "running" and "flows_per_s_now" in (status or {}):
        return {"value": status["flows_per_s_now"], "basis": "last 10 s"}
    if len(flows) >= 2:
        span = (flows[-1]["start_ms"] - flows[0]["start_ms"]) / 1000
        if span > 0:
            return {"value": round(len(flows) / span, 2), "basis": f"over {span:.0f} s of traffic"}
    value = (status or {}).get("flows_per_s")
    return {"value": value, "basis": "average of the run" if value is not None else "not recorded"}


# ---------------------------------------------------------------------- events
def alert_event(a: dict, incidents: dict, severities: dict) -> dict:
    rules = a.get("rules") or {}
    reasons = []
    for rule in a["rule_hits"]:
        title, feature, words, unit = RULE_TEXT.get(rule, (rule, None, "", ""))
        value, limit = (rules.get("values") or {}).get(feature), (rules.get("thresholds") or {}).get(rule)
        reasons.append(f"{title}: {words} {value:,.0f} {unit}, limit {limit:,.0f}" if None not in (value, limit) else title)
    incident = incidents.get(a["message_id"])
    if a["detector"] in ("rf", "hybrid"):
        reasons.append(f"Random Forest score {a['rf_score']:.2f} is over its threshold")
    return {"alert_id": a["message_id"], "src_ip": a["src_ip"] or a["host_ip"], "dst_ip": a["dst_ip"],
            "dst_port": a["dst_port"], "protocol": PROTOCOLS.get(a["protocol"], a["protocol"]),
            "behaviour": " + ".join(RULE_TEXT.get(r, (r,))[0] for r in a["rule_hits"])
            or a.get("signature") or "Flow looks like an attack to the Random Forest",
            "rules": a["rule_hits"], "method": METHOD.get(a["detector"], a["detector"]), "rf_score": a["rf_score"],
            "why": "; ".join(reasons) or a["summary"], "first_seen": a["first_seen"], "incident_id": incident,
            "severity": severities.get(incident),
            "flow_id": next((r[5:] for r in a["evidence_refs"] if r.startswith("flow:")), None)}


def _describe(m: dict) -> str:
    kind = m["message_type"]
    if kind == "IncidentUpdate":
        techniques = ", ".join(f"{t['technique_id']} ({t['support']})" for t in m["candidate_techniques"]
                               if t["support"] != "unmapped")
        n = len(m["alert_ids"])
        return (f"{m['incident_id']} version {m['version']}: {n} related alert{'' if n == 1 else 's'}, "
                + (f"possible {techniques}" if techniques else "no technique mapped"))
    if kind == "Assessment":
        return f"{m['severity']} for version {m['incident_version']}: {m['severity_reasons'][0] if m['severity_reasons'] else m['policy_rule_id']}"
    if kind == "ContainmentAction":
        target = m["target"]["value"] or "no target"
        verb = {"apply": "", "hold": "waiting for approval: ", "revert": "undone: "}[m["operation"]]
        return f"{verb}{m['action'].replace('_', ' ')}, {target}"
    return f"Report requested for {m.get('incident_id')}"


def _events(service, cursor: dict, incidents: dict, severities: dict) -> tuple[list[dict], dict]:
    """Everything stored after the cursor, oldest first. Each event has a stable id, so none is shown twice."""
    db, new = service.settings.db_path, dict(cursor)
    out = []
    for f in query_flows(db, "WHERE rowid > ? AND scored_at IS NOT NULL ORDER BY rowid", (cursor["f"],), MAX_FLOWS):
        new["f"] = f["seq"]
        out.append({"id": f"f{f['seq']}", "kind": "flow", "at": f["scored_at"], "stored_at": f["scored_at"],
                    "flow": {k: f[k] for k in ("flow_id", "src_ip", "dst_ip", "dst_port", "protocol_name", "bytes",
                                               "packets", "flagged", "rf_score", "rule_hits", "answered")}})
    conn = connect_readonly(db)
    if conn is None:
        return out, new
    with closing(conn):
        if table_exists(conn, "messages"):
            timed = table_exists(conn, "stage_timings")
            wall = ("(SELECT wall_ts FROM stage_timings WHERE item_kind = 'message' AND item_id = message_id "
                    "AND stage = 'written')" if timed else "NULL")
            for seq, body, stored in conn.execute(f"SELECT rowid, body, {wall} FROM messages WHERE rowid > ? "
                                                  "ORDER BY rowid LIMIT ?", (cursor["m"], MAX_EVENTS)):
                m = json.loads(body)
                new["m"] = seq
                event = {"id": f"m{seq}", "kind": m["message_type"], "at": stored or epoch(m["created_at"]),
                         "stored_at": stored, "message_id": m["message_id"],
                         "incident_id": m.get("incident_id") or incidents.get(m["message_id"])}
                if m["message_type"] == "Alert":
                    event["alert"] = alert_event(m, incidents, severities)
                    event["text"] = event["alert"]["behaviour"]
                else:
                    event.update(text=_describe(m), severity=m.get("severity"), action=m.get("action"),
                                 operation=m.get("operation"), target=(m.get("target") or {}).get("value"),
                                 by=m.get("analyst") or m["producer"])
                out.append(event)
        if table_exists(conn, "lab_firewall"):
            for seq, ip, event, detail, at in conn.execute(
                    "SELECT seq, ip, event, detail, at FROM lab_firewall WHERE seq > ? ORDER BY seq", (cursor["w"],)):
                new["w"] = seq
                out.append({"id": f"w{seq}", "kind": "firewall", "at": epoch(at), "stored_at": epoch(at), "ip": ip,
                            "event": event, "text": {"blocked": f"Real firewall rule installed for {ip}",
                                                     "unblocked": f"Real firewall rule removed for {ip}"}.get(
                                event, f"Firewall change failed for {ip}"), "detail": detail})
        if table_exists(conn, "stage_timings"):
            for seq, item, at, ref in conn.execute("SELECT rowid, item_id, wall_ts, ref FROM stage_timings WHERE rowid > ? "
                                                   "AND item_kind = 'report' ORDER BY rowid", (cursor["r"],)):
                new["r"] = seq
                out.append({"id": f"r{seq}", "kind": "report", "at": at, "stored_at": at, "incident_id": ref,
                            "report_id": item, "text": f"Report written for {ref}"})
    out.sort(key=lambda e: e["at"] or 0)
    return out, new


def parse_cursor(text: str | None) -> tuple[str | None, dict]:
    zero = {"m": 0, "f": 0, "w": 0, "r": 0}
    try:
        session, *parts = (text or "").split("|")
        values = [int(p) for p in parts]
        if len(values) == 4 and min(values) >= 0:
            return session, dict(zip(zero, values))
    except ValueError:
        pass
    return None, zero


def format_cursor(session: str | None, c: dict) -> str:
    return "|".join([session or "", *(str(c[k]) for k in ("m", "f", "w", "r"))])


# ---------------------------------------------------------------------- the picture
def _network(service, alerts, incident_of, lifecycles, state, supported) -> tuple[list[dict], list[dict], str | None]:
    context = (live_status(service.settings.db_path) or {}).get("context") or {}
    flows = service.captured_flows()
    pairs: dict[tuple, dict] = {}
    for f in flows:
        p = pairs.setdefault((f["src_ip"], f["dst_ip"]), {"flows": 0, "bytes": 0, "alerts": 0, "last": 0.0, "ports": Counter()})
        p["flows"] += 1
        p["bytes"] += f["bytes"] or 0
        p["last"] = max(p["last"], f["end_ms"] / 1000)
        p["ports"][f"{f['dst_port']}/{f['protocol_name']}"] += 1
    for a in alerts:
        src, dst = a["src_ip"] or a["host_ip"], a["dst_ip"] or a["host_ip"]
        if not src or not dst:
            continue
        p = pairs.setdefault((src, dst), {"flows": 0, "bytes": 0, "alerts": 0, "last": 0.0, "ports": Counter()})
        p["alerts"] += 1
        p["last"] = max(p["last"], epoch(a["last_seen"]) or 0)
        if not flows and a["dst_port"] is not None:
            p["ports"][str(a["dst_port"])] += 1
    monitored = context.get("monitored_ip")
    if monitored is None and pairs:            # older session: the address most traffic went to
        inbound = Counter()
        for (_, dst), p in pairs.items():
            inbound[dst] += p["flows"] or p["alerts"]
        monitored = inbound.most_common(1)[0][0]
    top = sorted(pairs.items(), key=lambda kv: (-kv[1]["alerts"], -kv[1]["flows"]))
    devices: dict[str, dict] = {}
    status_of = {}
    for b in reversed(lifecycles):
        status_of[b["ip"]] = b
    if monitored and flows:
        devices[monitored] = None
    for (src, dst), _ in top:
        for ip in (src, dst):
            if len(devices) < MAX_DEVICES:
                devices.setdefault(ip, None)
    raised, related, last_alert = Counter(), {}, {}
    now, running = time.time(), state["capture"] in ("running", "stopping")
    for a in alerts:
        src = a["src_ip"] or a["host_ip"]
        raised[src] += 1
        last_alert[src] = max(last_alert.get(src, 0), epoch(a["last_seen"]) or 0)
        if incident_of.get(a["message_id"]):
            related.setdefault(src, set()).add(incident_of[a["message_id"]])
    for ip in devices:
        mine = [(k, p) for k, p in pairs.items() if ip in k]
        block = status_of.get(ip)
        last = max((p["last"] for _, p in mine), default=0)
        ports = Counter()
        for _, p in mine:                      # update(), not sum(): a scan has thousands of pairs
            ports.update(p["ports"])
        level, text = ("normal", "Normal traffic")
        if raised[ip]:
            level, text = ("threat", "Active threat" if running else "Threat, not contained") if related.get(ip, set()) & supported else (
                "suspicious", "Suspicious, not confirmed")
            if running and now - last_alert[ip] > ACTIVE_THREAT_S:
                level, text = "inactive", "Threat earlier, quiet now"
        elif running and now - last > QUIET_S and ip != monitored:
            level, text = "inactive", "Inactive"
        held = bool(block and block["status"] in ("installed", "simulated", "unconfirmed"))
        if held:
            level, text = "contained", {"installed": "Contained by the firewall", "simulated": "Contained (simulated)",
                                        "unconfirmed": "Rule not confirmed as removed"}[block["status"]]
        elif block and block["status"] == "waiting" and raised[ip]:
            text = "Suspicious, block waits for approval"
        elif block and block["status"] == "removed" and block["applied"]:
            ended = max((epoch(s["at"]) or 0 for s in block["steps"] if s["at"]), default=0)
            if last_alert.get(ip, 0) <= ended + 5:           # nothing new since the block was lifted
                level, text = "contained", "Previously contained"
        devices[ip] = {"ip": ip, "monitored": ip == monitored, "level": level, "state_text": text, "held": held, "block": block["status"] if block else None,
                       "block_real": bool(block and block["real"]), "flows": sum(p["flows"] for _, p in mine) if flows else None,
                       "bytes": sum(p["bytes"] for _, p in mine) if flows else None, "alerts": raised[ip],
                       "incidents": sorted(related.get(ip, [])), "last_seen": last or None,
                       "ports": [p for p, _ in ports.most_common(5)]}
    links = [{"src": s, "dst": d, "flows": p["flows"], "alerts": p["alerts"], "last": p["last"],
              "ports": [x for x, _ in p["ports"].most_common(3)]} for (s, d), p in top if s in devices and d in devices]
    return list(devices.values()), links[:60], monitored


def processing_times(service, stages: dict) -> dict:
    """Seconds each agent needed for one item: from the moment its input was stored until its output was."""
    written, out = stages["message"], {"capture": None}
    out["detection"] = _percentile([f["detection"] - f["ingest"] for f in stages["flow"].values()
                                    if f.get("detection") and f.get("ingest")])
    updates = {(u["incident_id"], u["version"]): u for u in service._messages("IncidentUpdate")}
    spent = []
    for u in updates.values():
        done = written.get(u["message_id"])
        seen = [written[a] for a in u["alert_ids"] if a in written and done and written[a] <= done]
        if seen:
            spent.append(done - max(seen))
    out["investigation"] = _percentile(spent)
    out["response"] = _percentile([written[a["message_id"]] - written[u["message_id"]] for a in service._messages("Assessment")
                                   if (u := updates.get((a["incident_id"], a["incident_version"]))) and
                                   a["message_id"] in written and u["message_id"] in written])
    out["reporting"] = _percentile([wall - written[item] for wall, item, _ in stages["report"] if item in written])
    return out


def _agents(service, status, state, stats, last: dict, lifecycles, spent: dict) -> dict:
    """Per agent: what it last read, what it wrote and why, from its newest stored message."""
    error = (status or {}).get("dispatcher_last_error")
    alert, update, assessment, action, report = (last.get(k) for k in
                                                 ("Alert", "IncidentUpdate", "Assessment", "ContainmentAction", "report"))
    context = (status or {}).get("context") or {}
    agents = {
        "capture": {"name": "Network Capture", "count": stats["flows"], "unit": "flows",
                    "input": f"Packets on {context.get('interface')}" if context.get("interface") else "Network packets",
                    "output": f"{stats['flows'] or 0:,} flow records" + (f" from {stats['packets']:,} packets" if stats["packets"] else ""),
                    "reason": "Packets of one connection become one flow record. Payloads are never stored.",
                    "evidence": [], "last_at": heartbeat_of(status)},
        "detection": {"name": "Detection Agent", "count": stats["alerts"], "unit": "alerts", "evidence": []},
        "investigation": {"name": "Investigation Agent", "count": stats["incidents"], "unit": "incidents", "evidence": []},
        "response": {"name": "Response Agent", "count": stats["assessments"], "unit": "assessments", "evidence": []},
        "reporting": {"name": "Reporting Agent", "count": stats["reports"], "unit": "reports", "evidence": []}}
    if alert:
        agents["detection"].update(
            input=f"Flow {alert['flow_id'] or 'not recorded'}",
            output=f"Alert: {alert['src_ip']} to {alert['dst_ip']}:{alert['dst_port']}, {alert['behaviour']}",
            reason=alert["why"], evidence=[f"flow:{alert['flow_id']}"] if alert["flow_id"] else [],
            last_at=last["Alert_at"], message_id=alert["alert_id"])
    if update:
        techniques = [t for t in update["candidate_techniques"] if t["support"] != "unmapped"]
        reason = {0: "One alert, nothing to link yet."}.get(len(update["alert_ids"]) - 1,
                                                            "Alerts are grouped when they share a host and are close in time.")
        if techniques:
            reason += " Hypothesis: " + ", ".join(f"{t['technique_id']} {t['name']} ({t['support']} evidence)" for t in techniques)
        agents["investigation"].update(
            input=f"{len(update['alert_ids'])} alert{'' if len(update['alert_ids']) == 1 else 's'}", output=_describe(update), reason=reason,
            evidence=[f"alert:{a}" for a in update["alert_ids"][-5:]], last_at=epoch(update["created_at"]),
            message_id=update["message_id"], incident_id=update["incident_id"])
    if assessment:
        block = lifecycles[0] if lifecycles else None
        agents["response"].update(
            input=f"{assessment['incident_id']} version {assessment['incident_version']}",
            output=f"Severity {assessment['severity']}" + (f"; {_describe(action)}" if action else ""),
            reason=(block or {}).get("reason") or " ".join(assessment["severity_reasons"]),
            evidence=(block or {}).get("evidence_refs", assessment["evidence_refs"])[:6],
            last_at=epoch((action or assessment)["created_at"]), message_id=assessment["message_id"],
            incident_id=assessment["incident_id"])
    if report:
        agents["reporting"].update(
            input=f"Assessment of {report['incident_id']}", output=f"Report {report['request_id']}",
            reason="A new assessment asks for a report. One incident gets at most one report every few seconds.",
            evidence=[f"incident:{report['incident_id']}"], last_at=report["at"], report_id=report["request_id"],
            incident_id=report["incident_id"])
    for a in agents.values():
        for key in ("input", "output", "reason", "last_at"):
            a.setdefault(key, None)
        a["error"] = None
    for name, seconds in spent.items():
        agents[name]["processing_s"] = seconds
    if (status or {}).get("error"):
        agents["capture"]["error"] = status["error"]
    if error:
        agents[FAILS_IN.get(error.get("message_type"), "investigation")]["error"] = error["error"]
    return agents


def snapshot(service, cursor: str | None = None, *, session: str | None = None) -> dict:
    """The whole Live Monitor picture, plus the events after `cursor` (all recent ones without a cursor)."""
    db = service.settings.db_path
    status = live_status(db)
    state = run_state(service)
    known, position = parse_cursor(cursor)
    first = cursor is None or known != (session or "")
    if first:
        position = parse_cursor(None)[1]
    alerts, updates = service.alerts(), service._messages("IncidentUpdate")
    assessments, requests = service._messages("Assessment"), service._messages("ReportRequest")
    latest: dict[str, dict] = {}
    for u in updates:
        if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
            latest[u["incident_id"]] = u
    incident_of = {a: i for i, u in latest.items() for a in u["alert_ids"]}
    severities = {a["incident_id"]: a["severity"] for a in assessments}
    lifecycles = blocks(service, state["capture"])
    stages = _stages(db)
    reports = [(wall, item, ref) for wall, item, ref in stages["report"]]
    if not reports:
        for r in requests:
            path = service._report_path(r["message_id"])
            if path.is_file():
                reports.append((path.stat().st_mtime, r["message_id"], r["incident_id"]))
        reports.sort()
    flows = service.captured_flows()
    total = (status or {}).get("flows_processed")
    if total is None and not status:
        total = len(service.flow_ids) if service.flow_ids is not None else None
    chain = timings(service, stages, lifecycles)
    for b in lifecycles:
        u = next((x for x in updates if x["incident_id"] == b["incident_id"] and x["version"] == b["incident_version"]), None)
        done = epoch(b["decided_at"])
        seen = [stages["message"][a] for a in (u or {}).get("alert_ids", []) if stages["message"].get(a, 1e18) <= done + .5]
        b["response_s"] = round(max(0.0, done - max(seen)), 3) if seen else None
    contained = [b for b in lifecycles if b["status"] in ("installed", "simulated")]
    stats = {"packets": _packets(service, status), "flows": max(total or 0, len(flows)) if total is not None or flows else None,
             "flow_rate": flow_rate(status, flows, state["capture"]), "alerts": len(alerts), "incidents": len(latest),
             "incident_versions": len(updates), "assessments": len(assessments), "reports": len(reports),
             "blocked_real": sum(b["real"] for b in contained), "blocked_simulated": sum(not b["real"] for b in contained),
             "blocked_ever": sum(b["installed_at"] is not None for b in lifecycles),
             "detection_s": None, "response_s": None}
    alert_latency = [stages["message"][a] - (f.get("scheduled") or f["ingest"]) for a, f in stages["flow"].items()
                     if a in stages["message"] and (f.get("scheduled") or f.get("ingest"))]
    stats["detection_s"], stats["response_s"] = _percentile(alert_latency), chain["alert_to_decision"]
    by_incident = {}
    for b in lifecycles:
        by_incident.setdefault(b["incident_id"], b)
    in_incident = Counter(incident_of.values())
    current = {(a["incident_id"], a["incident_version"]): a for a in assessments}
    incidents = []
    for i, u in latest.items():
        a = current.get((i, u["version"]))
        members = set(u["alert_ids"])
        sources = Counter(x["src_ip"] or x["host_ip"] for x in alerts if x["message_id"] in members)
        targets = Counter(x["dst_ip"] for x in alerts if x["message_id"] in members and x["dst_ip"])
        ports = Counter(f"{x['dst_port']}/{PROTOCOLS.get(x['protocol'], x['protocol'])}" for x in alerts
                        if x["message_id"] in members and x["dst_port"] is not None)
        block = by_incident.get(i)
        latency = [stages["message"][x] - (stages["flow"][x].get("scheduled") or stages["flow"][x]["ingest"]) for x in u["alert_ids"]
                   if x in stages["message"] and x in stages["flow"] and
                   (stages["flow"][x].get("scheduled") or stages["flow"][x].get("ingest"))]
        incidents.append({
            "incident_id": i, "targets": [t for t, _ in targets.most_common(3)], "ports": [p for p, _ in ports.most_common(3)],
            "ports_total": len(ports), "detection_s": (_percentile(latency) or {}).get("median"),
            "response_s": block["response_s"] if block else None, "block": block and {
                k: block[k] for k in ("applied", "status", "status_text", "real", "installed_at", "decided_at", "undone_by", "install_s")}, "version": u["version"], "status": u["status"], "alerts": in_incident[i],
            "severity": a["severity"] if a else severities.get(i), "source": sources.most_common(1)[0][0] if sources else None,
            "start": u["start_time"], "end": u["end_time"],
            "techniques": [{"id": t["technique_id"], "name": t["name"], "support": t["support"]}
                           for t in u["candidate_techniques"] if t["support"] != "unmapped"],
            "evidence": evidence_level(u, a), "response": by_incident[i]["status_text"] if i in by_incident else "Logged and watched" if a else "Not assessed yet",
            "report_id": next((item for _, item, ref in reversed(reports) if ref == i), None)})
    incidents.sort(key=lambda x: x["end"], reverse=True)
    # Red needs more than alerts or a weak hypothesis: a severity above Low. The rest is orange.
    supported = {i["incident_id"] for i in incidents if i["severity"] not in (None, "Low", "Informational")}
    devices, links, monitored = _network(service, alerts, incident_of, lifecycles, state, supported)
    stats["threats_active"] = sum(d["level"] == "threat" for d in devices) if state["capture"] in ("running", "stopping") else 0
    last = {"IncidentUpdate": updates[-1] if updates else None, "Assessment": assessments[-1] if assessments else None,
            "ContainmentAction": next((m for m in reversed(service._messages("ContainmentAction"))
                                       if m["action"] != "log_only"), None),
            "Alert": alert_event(alerts[-1], incident_of, severities) if alerts else None,
            "Alert_at": (stages["message"].get(alerts[-1]["message_id"]) or epoch(alerts[-1]["created_at"])) if alerts else None,
            "report": {"at": reports[-1][0], "request_id": reports[-1][1], "incident_id": reports[-1][2]} if reports else None}
    events, position = _events(service, position, incident_of, severities)
    if first and position["m"] >= MAX_EVENTS:  # a long history: only its end is shown, so the middle is not read
        with closing(connect_readonly(db)) as conn:
            position = {**position, "m": max(position["m"], conn.execute("SELECT MAX(rowid) FROM messages").fetchone()[0] - MAX_EVENTS)}
    if first:                                  # history: the newest ones only, they are shown but not announced
        rest = [e for e in events if e["kind"] != "flow"]
        events = rest[-60:]
        while True:                            # run the cursor to the end of long histories
            more, position = _events(service, position, incident_of, severities)
            if not more:
                break
            events = (events + [e for e in more if e["kind"] != "flow"])[-60:]
    context = (status or {}).get("context") or {}
    return {
        "session": session, "mode": service.settings.mode, **state, "server_time": time.time(), "initial": first,
        "status": {"state": state["capture"], "network": (status or {}).get("network"), "interface": context.get("interface"),
                   "monitored_ip": monitored, "monitored_recorded": bool(context.get("monitored_ip")),
                   "watched": context.get("watched") or [], "respond": context.get("respond"),
                   "blockable": context.get("blockable") or [], "detection": context.get("detection"),
                   "block_after": context.get("block_after"), "heartbeat": heartbeat_of(status),
                   "started": (status or {}).get("started"), "elapsed_s": (status or {}).get("elapsed_s"),
                   "last_traffic": epoch((status or {}).get("last_event")) if status else None,
                   "errors": (status or {}).get("dispatcher_errors", 0) + (status or {}).get("flow_store_errors", 0)},
        "stats": stats, "timings": chain, "devices": devices, "links": links,
        "agents": _agents(service, status, state, stats, last, lifecycles, processing_times(service, stages)),
        "incidents": incidents[:30],
        "blocks": lifecycles[:20], "events": events, "cursor": format_cursor(session, position)}


def attack_history(sessions: list[tuple[str | None, object]]) -> dict:
    """Every stored incident of the given sessions, newest first, and one line per session. Only reads.
    A session that did not change since the last look is not read again."""
    attacks, lines = [], []
    for name, service in sessions:
        db = service.settings.db_path
        status = live_status(db)
        capture = capture_state(status)
        key = (message_count(db), len(firewall_state(db)["events"]), capture, None if capture != "running" else int(time.time()))
        cached = getattr(service, "_history_cache", None)
        if cached is None or cached[0] != key:
            snap = snapshot(service, session=name)
            began = snap["status"]["started"]
            if began is None and snap["status"]["heartbeat"]:
                began = snap["status"]["heartbeat"] - (snap["status"]["elapsed_s"] or 0)
            line = {"session": name, "state": snap["capture"], "source": snap["source"], "demonstration": snap["demonstration"],
                    "started_at": began or min((epoch(i["start"]) for i in snap["incidents"]), default=None),
                    "ended_at": None if snap["capture"] in ("running", "stopping") else snap["status"]["heartbeat"],
                    "flows": snap["stats"]["flows"], "alerts": snap["stats"]["alerts"], "incidents": snap["stats"]["incidents"],
                    "blocked": snap["stats"]["blocked_ever"], "device": next((d["ip"] for d in snap["devices"] if not d["monitored"]), None)}
            items = [{**i, "session": name, "source_kind": snap["source"], "demonstration": snap["demonstration"],
                      "live": snap["capture"] in ("running", "stopping")} for i in snap["incidents"]]
            cached = service._history_cache = (key, line, items)
        lines.append(cached[1])
        attacks += cached[2]
    attacks.sort(key=lambda i: i["end"], reverse=True)
    return {"attacks": attacks, "sessions": sorted(lines, key=lambda x: x["started_at"] or 0, reverse=True)}


def recording(service, limit: int = 3000) -> dict:
    """Every stored event of a finished session in its real order, for the clearly labelled replay."""
    latest: dict[str, dict] = {}
    for u in service._messages("IncidentUpdate"):
        latest[u["incident_id"]] = u
    incident_of = {a: i for i, u in latest.items() for a in u["alert_ids"]}
    severities = {a["incident_id"]: a["severity"] for a in service._messages("Assessment")}
    position, events = parse_cursor(None)[1], []
    while len(events) < limit:
        more, position = _events(service, position, incident_of, severities)
        if not more:
            break
        events += more
    if not any(e["kind"] == "flow" for e in events):       # an older capture: its saved flows, without scores
        flagged = {next((r[5:] for r in a["evidence_refs"] if r.startswith("flow:")), None): a for a in service.alerts()}
        for f in service.captured_flows():
            alert = flagged.get(f["flow_id"])
            events.append({"id": f"f{f['seq']}", "kind": "flow", "at": f["end_ms"] / 1000, "stored_at": None, "flow": {
                **{k: f[k] for k in ("flow_id", "src_ip", "dst_ip", "dst_port", "protocol_name", "bytes", "packets", "answered")},
                "flagged": alert is not None, "rf_score": alert["rf_score"] if alert else None,
                "rule_hits": alert["rule_hits"] if alert else []}})
    if service.settings.mode == "demo":                    # its reports were written when it was loaded, not in the scenario
        done = {r["message_id"]: r for r in service._messages("ReportRequest") if service._report_path(r["message_id"]).is_file()}
        events = [e for e in events if e["kind"] != "report"]      # one event per report, right after its request
        events += [{"id": f"r{e['id']}", "kind": "report", "at": e["at"], "stored_at": None, "incident_id": e["incident_id"],
                    "report_id": e["message_id"], "text": f"Report written for {e['incident_id']}"}
                   for e in events if e["kind"] == "ReportRequest" and e["message_id"] in done]
    order = {"flow": 0, "Alert": 1}
    events.sort(key=lambda e: (e["at"] or 0, order.get(e["kind"], 2)))
    stored = message_count(service.settings.db_path) + len(service.captured_flows())
    return {"events": events[:limit], "total": max(len(events), stored)}


class ChangeWatch:
    """Cheap test for "did the database change": SQLite's data_version on one open read-only connection.

    keep_open=False looks at the file's time instead: Windows cannot replace a file that is open, and the
    demo database is replaced by "Reset Demo Mode"."""

    def __init__(self, db_path, keep_open: bool = True):
        self.db_path, self.conn, self.seen, self.keep_open = str(db_path), None, None, keep_open

    def changed(self) -> bool:
        if not self.keep_open:
            try:
                stat = Path(self.db_path).stat()
            except OSError:
                return False
            changed, self.seen = (stat.st_mtime_ns, stat.st_size) != self.seen, (stat.st_mtime_ns, stat.st_size)
            return changed
        try:
            if self.conn is None:
                path = Path(self.db_path)
                if not path.is_file():
                    return False
                # used by one stream at a time, but from different worker threads
                self.conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False)
                self.seen = None
            version = self.conn.execute("PRAGMA data_version").fetchone()[0]
        except sqlite3.Error:                  # e.g. the file is being written: look again next time
            self.close()
            return False
        changed, self.seen = version != self.seen, version
        return changed

    def close(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None
