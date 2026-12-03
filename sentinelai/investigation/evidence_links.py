"""Alert <-> behavioural-finding correlation (Research Phase 3, part D).

An explicit, deterministic model of how a stored Alert relates to a behavioural finding.
It reads only runtime fields (alert IDs, hosts, ports, times, flow references) and never
a label. Every link says WHY it exists (supporting evidence), what speaks AGAINST it
(conflicting evidence), how strong it is, and every candidate pair that was considered
and rejected carries its rejection reasons.

Relations, strongest first:

    direct            the finding's supporting flows contain the alert's flow
                      (same flow ID: the two describe the same traffic)
    same_host_time    the alert's source host is the finding's host and the alert falls
                      inside the finding's time span (+- time_margin_s)
    target_host_time  the finding's host is the alert's DESTINATION in that time span
                      (the host that behaved unusually was the one being contacted). Always
                      "weak" at most: flow data does not show that the contact caused the
                      behaviour, and AIT labels mark only attacker-side flows, so these links
                      cannot be validated (decided on santos, the validation network)

Hosts are compared only inside one network: AIT networks reuse private addresses, so an
IP on one network says nothing about the same IP on another (a cross-network pair is
rejected with that reason, never linked).

A "hub" is a host contacted by a large share of the network's active sources in the
evidence (a DNS server, a gateway). A target_host_time link through a hub is rejected:
every host talks to it, so the link is not specific.

Evidence types kept apart (they are never merged into one confidence):

    direct_evidence      the alert itself (a detector fired on this flow)
    correlated_evidence  a link between an alert and a finding, with its strength
    model_observation    the behavioural finding (label-free baseline)
    hypothesis           written by the workflow, to check
    analyst_conclusion   recorded by a human
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass

import numpy as np
import pandas as pd

from .behavior import service_group

EVIDENCE_LINKS_VERSION = "evidence-links-1.0"
RELATIONS = ("direct", "same_host_time", "target_host_time")
EVIDENCE_TYPES = ("direct_evidence", "correlated_evidence", "model_observation", "hypothesis",
                  "analyst_conclusion")


@dataclass(frozen=True)
class LinkConfig:
    time_margin_s: int = 900          # one window either side of the finding's span
    hub_share: float = 0.25           # contacted by >= 25% of the sources in the evidence ...
    hub_min_sources: int = 5          # ... and by at least 5 sources
    strong: float = 0.70
    moderate: float = 0.40
    min_strength: float = 0.25        # below this a candidate is rejected ("too weak")
    preview: int = 20

    def fingerprint(self) -> str:
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()[:12]


def _epoch(values) -> np.ndarray:
    ts = pd.to_datetime(pd.Series(list(values), dtype=object), utc=True, format="mixed")
    return ((ts - pd.Timestamp(0, tz="UTC")) // pd.Timedelta(seconds=1)).to_numpy(dtype=np.int64)


def alert_table(alerts: list[dict]) -> pd.DataFrame:
    """Stored Alert messages -> one row per unique alert (duplicates by message_id dropped)."""
    seen, rows = set(), []
    for a in alerts:
        if a["message_id"] in seen:
            continue
        seen.add(a["message_id"])
        flow = next((r[5:] for r in a.get("evidence_refs") or [] if r.startswith("flow:")), None)
        rows.append({"alert_id": a["message_id"], "network": a.get("network"),
                     "src": a.get("src_ip") or a.get("host_ip"), "dst": a.get("dst_ip"),
                     "dst_port": a.get("dst_port"), "protocol": a.get("protocol"),
                     "first_seen": a.get("first_seen"), "detector": a.get("detector"),
                     "rules": tuple(a.get("rule_hits") or ()), "flow_id": flow})
    t = pd.DataFrame(rows, columns=["alert_id", "network", "src", "dst", "dst_port", "protocol",
                                    "first_seen", "detector", "rules", "flow_id"])
    t["t"] = _epoch(t["first_seen"]) if len(t) else np.array([], dtype=np.int64)
    ports = pd.to_numeric(t["dst_port"], errors="coerce").fillna(-1).astype(int)
    protos = pd.to_numeric(t["protocol"], errors="coerce").fillna(-1).astype(int)
    t["service"] = service_group(ports, protos) if len(t) else []
    return t


def hub_hosts(alerts: pd.DataFrame, findings: list[dict], cfg: LinkConfig = LinkConfig()) -> dict[str, set]:
    """Per network: destinations reached by a large share of the sources seen in the evidence."""
    srcs: dict = defaultdict(lambda: defaultdict(set))
    for net, s, d in alerts[["network", "src", "dst"]].itertuples(index=False):
        if s and d:
            srcs[net][d].add(s)
    for f in findings:
        for d in f["destinations"]["top_hosts"]:
            srcs[f["network"]][d["ip"]].add(f["source_host"])
    hubs = {}
    for net, by_dst in srcs.items():
        sources = set().union(*by_dst.values()) if by_dst else set()
        need = max(cfg.hub_min_sources, cfg.hub_share * len(sources))
        hubs[net] = {d for d, s in by_dst.items() if len(s) >= need}
    return hubs


def network_hubs(alerts: list[dict], findings: list[dict], cfg: LinkConfig = LinkConfig()) -> dict[str, set]:
    """Hub hosts from all of the evidence (Alert messages and findings), per network."""
    return hub_hosts(alert_table(alerts), list({f["finding_id"]: f for f in findings}.values()), cfg)


def _level(strength: float, cfg: LinkConfig) -> str:
    return "strong" if strength >= cfg.strong else "moderate" if strength >= cfg.moderate else "weak"


def _score(relation: str, a, f: dict, fs: int, fe: int, finding_dsts: set, hubs: set,
           cfg: LinkConfig) -> tuple[float, list[str], list[str]]:
    sup, con = [], []
    if relation == "direct":
        sup.append("the finding's supporting flows contain this alert's flow (same flow ID)")
        s = 1.0
    else:
        inside = fs <= a.t < fe
        if relation == "same_host_time":
            sup.append(f"alert source {a.src} is the finding's host")
            s = 0.40
        else:
            sup.append(f"alert destination {a.dst} is the finding's host (the host was contacted)")
            s = 0.20
        if inside:
            sup.append("alert time is inside the finding's time span")
            s += 0.25
        else:
            sup.append(f"alert time is within {cfg.time_margin_s // 60} min of the finding's span")
            s += 0.10
        services = f.get("services") or {}
        if a.service in services:
            sup.append(f"same service group ({a.service})")
            s += 0.15
        elif services:
            con.append(f"service mismatch: alert {a.service}, finding {', '.join(sorted(services))}")
            s -= 0.15
        if relation == "same_host_time" and a.dst in finding_dsts:
            sup.append(f"alert destination {a.dst} is among the finding's top destinations")
            s += 0.10
        if relation == "same_host_time" and a.dst in hubs:
            con.append(f"alert destination {a.dst} is a hub contacted by many hosts")
            s -= 0.05
    if f.get("category") == "unusual_likely_benign":
        con.append("the finding's pattern is peer-wide (seen on many hosts at once)")
        s -= 0.20
    if f.get("category") == "insufficient_evidence":
        con.append("the finding rests on one window with few flows")
        s -= 0.10
    if relation == "target_host_time":
        # the finding describes the CONTACTED host's own behaviour; that the contact caused it is not
        # shown by flow data, so this relation never rises above "weak" (decided on santos, Phase 3 D)
        con.append("victim-side link: the finding is the contacted host's own behaviour, a causal link is not shown")
        s = min(s, cfg.moderate - 0.01)
    return round(min(1.0, max(0.0, float(s))), 3), sup, con


def link_alerts_to_findings(alerts: list[dict], findings: list[dict], cfg: LinkConfig = LinkConfig(),
                            *, keep_pairs: bool = True, hubs: dict[str, set] | None = None,
                            scope: str = "the alert store") -> dict:
    """Correlate stored Alert messages with behavioural findings. Label-free.

    Returns accepted links (one per alert-finding pair, best relation), rejection counts with
    reasons (and a sample), unmatched alerts / findings, and per-finding summaries.

    ``hubs`` ({network: hosts}) should be computed once over ALL of a network's alerts and
    findings (network_hubs) when only a subset is linked here (one incident, one finding);
    otherwise they are computed from the given evidence.
    """
    at = alert_table(alerts)
    findings = list({f["finding_id"]: f for f in findings}.values())      # duplicates do not count twice
    hubs = hub_hosts(at, findings, cfg) if hubs is None else hubs
    by_flow = dict(zip(at["flow_id"], at.index)) if len(at) else {}
    by_id = dict(zip(at["alert_id"], at.index)) if len(at) else {}
    groups_src = {k: v.to_numpy() for k, v in at.groupby(["network", "src"]).groups.items()} if len(at) else {}
    groups_dst = {k: v.to_numpy() for k, v in at.groupby(["network", "dst"]).groups.items()} if len(at) else {}
    t_all = at["t"].to_numpy() if len(at) else np.array([], dtype=np.int64)
    networks = set(at["network"]) if len(at) else set()
    rows = [_Row(r) for r in at.to_dict("records")]

    links, rejected, rejected_sample = [], Counter(), []
    per_finding = {}
    linked_alerts: set = set()

    def reject(reason, finding_id, alert_id=None, relation=None):
        rejected[reason] += 1
        if len(rejected_sample) < 200:
            rejected_sample.append({"finding_id": finding_id, "alert_id": alert_id, "relation": relation,
                                    "reason": reason})

    for f in findings:
        net, host = f["network"], f["source_host"]
        fs = int(pd.Timestamp(f["time_window"]["start"]).timestamp())
        fe = int(pd.Timestamp(f["time_window"]["end"]).timestamp())
        lo, hi = fs - cfg.time_margin_s, fe + cfg.time_margin_s
        dsts = {d["ip"] for d in f["destinations"]["top_hosts"]}
        net_hubs = hubs.get(net, set())
        best: dict[int, tuple] = {}

        direct_ids = set(f.get("alert_refs") or [])
        for aid in direct_ids:
            i = by_id.get(aid)
            if i is None:
                reject(f"alert referenced by the finding is not in {scope}", f["finding_id"], aid, "direct")
                continue
            if rows[i].network != net:
                reject("different network: the same IP on another network is a different host", f["finding_id"],
                       aid, "direct")
                continue
            best[int(i)] = ("direct",)
        for ref in f.get("evidence_refs") or []:
            i = by_flow.get(ref[5:])
            if i is not None and rows[i].network == net:
                best[int(i)] = ("direct",)

        other_nets = [n for n in networks if n != net and ((n, host) in groups_src or (n, host) in groups_dst)]
        for n in other_nets:
            reject("different network: the same IP on another network is a different host", f["finding_id"],
                   None, f"ip seen on {n}")

        for relation, groups in (("same_host_time", groups_src), ("target_host_time", groups_dst)):
            idx = groups.get((net, host))
            if idx is None:
                continue
            near = idx[(t_all[idx] >= lo) & (t_all[idx] < hi)]
            if len(idx) - len(near):
                rejected[f"{relation}: outside the finding's time span +- margin"] += int(len(idx) - len(near))
            for i in near:
                best.setdefault(int(i), (relation,))

        accepted = Counter()
        for i, (relation,) in best.items():
            row = rows[i]
            if relation == "target_host_time" and (row.src in net_hubs or host in net_hubs):
                reject("target_host_time through a hub host (not specific)", f["finding_id"], row.alert_id, relation)
                continue
            strength, sup, con = _score(relation, row, f, fs, fe, dsts, net_hubs, cfg)
            if strength < cfg.min_strength:
                reject(f"{relation}: too weak (< {cfg.min_strength})", f["finding_id"], row.alert_id, relation)
                continue
            accepted[relation] += 1
            linked_alerts.add(row.alert_id)
            if keep_pairs:
                links.append({"alert_id": row.alert_id, "finding_id": f["finding_id"], "network": net,
                              "relation": relation, "evidence_type": "direct_evidence" if relation == "direct"
                              else "correlated_evidence", "strength": strength, "level": _level(strength, cfg),
                              "supporting": sup, "conflicting": con})
        per_finding[f["finding_id"]] = {"links": int(sum(accepted.values())), "by_relation": dict(accepted)}

    unmatched_alerts = [a for a in at["alert_id"] if a not in linked_alerts]
    unmatched_findings = [k for k, v in per_finding.items() if v["links"] == 0]
    return {
        "version": EVIDENCE_LINKS_VERSION, "config": asdict(cfg), "config_fingerprint": cfg.fingerprint(),
        "alerts": int(len(at)), "findings": len(findings),
        "links": links,
        "links_by_relation": dict(Counter(l["relation"] for l in links)),
        "links_by_level": dict(Counter(l["level"] for l in links)),
        "per_finding": per_finding,
        "rejected": dict(rejected), "rejected_sample": rejected_sample,
        "hubs": {k: sorted(v) for k, v in hubs.items()},
        "unmatched_alerts": len(unmatched_alerts), "unmatched_alert_ids_preview": unmatched_alerts[:cfg.preview],
        "unmatched_findings": len(unmatched_findings), "unmatched_finding_ids_preview": unmatched_findings[:cfg.preview],
    }


class _Row:
    """Attribute access to one alert-table row (namedtuple-like, cheap)."""
    __slots__ = ("alert_id", "network", "src", "dst", "service", "t", "detector", "rules")

    def __init__(self, s):
        for k in self.__slots__:
            setattr(self, k, s[k])
