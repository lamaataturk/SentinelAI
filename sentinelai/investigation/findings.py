"""Behavioural findings: group anomalous host windows into evidence-backed findings and
say how each relates to the existing detections (Research Phase 2, phases 2-3).

Runtime inputs carry NO labels:
* the flow feature table of one network (labels dropped by the caller),
* a fitted window scorer and its threshold (sentinelai/investigation/behavior.py),
* which flows the Detection Agent alerted on (alert IDs / detector / rule hits),
* optionally the incidents that contain those alerts.

A finding is one source host's run of anomalous 15-minute windows (gaps of at most one
quiet window are bridged). It keeps every supporting flow ID, every overlapping alert ID
and the robust deviations that made the windows unusual. It never carries a severity, an
ATT&CK technique or a kill-chain stage, and its category is a statement about evidence
relationships, not a verdict:

    explained_by_alerts     >= 80% of supporting flows are already alerted
    overlaps_alerts         some (> 5%) supporting flows are alerted
    unexplained_suspicious  (almost) no alert, enough evidence, not a peer-wide pattern
    unusual_likely_benign   (almost) no alert, and the same deviation pattern appears on a
                            large share of the network's hosts at the same time
                            (recurring peer behaviour, e.g. local discovery chatter)
    insufficient_evidence   (almost) no alert, one window and only a few flows

All cut-offs are in FindingsConfig and were fixed before evaluation.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

import numpy as np
import pandas as pd

from . import behavior as B

CATEGORIES = ("explained_by_alerts", "overlaps_alerts", "unexplained_suspicious",
              "unusual_likely_benign", "insufficient_evidence")


@dataclass(frozen=True)
class FindingsConfig:
    window_s: int = B.WINDOW_S
    max_gap_windows: int = 1           # bridge one quiet window inside a run
    explained_overlap: float = 0.80
    overlap_min: float = 0.05
    min_flows: int = 20                # below this, a single window is "insufficient"
    peer_share: float = 0.25           # signature on >= 25% of active hosts -> peer-wide
    sustained_windows: int = 2
    top_features: int = 3

    def fingerprint(self) -> str:
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()[:12]


def _iso(epoch_s) -> str:
    return pd.Timestamp(int(epoch_s), unit="s", tz="UTC").strftime("%Y-%m-%dT%H:%M:%SZ")


def alert_id_for_flow(flow_id: str) -> str:
    """The Detection Agent's alert ID for a flow alert (sentinelai/detection/agent.py)."""
    return "alert-" + hashlib.sha256(str(flow_id).encode()).hexdigest()[:16]


def _runs(starts: np.ndarray, window_s: int, max_gap: int) -> list[list[int]]:
    runs, cur = [], [0]
    for i in range(1, len(starts)):
        if starts[i] - starts[cur[-1]] <= (max_gap + 1) * window_s:
            cur.append(i)
        else:
            runs.append(cur); cur = [i]
    runs.append(cur)
    return runs


def build_findings(flows: pd.DataFrame, windows: pd.DataFrame, flow_window: np.ndarray,
                   scores: np.ndarray, zscores: np.ndarray, threshold: float, *,
                   alerted: np.ndarray, detectors: np.ndarray | None = None,
                   rule_hits: list | None = None, incidents_by_alert: dict | None = None,
                   model_info: dict | None = None, cfg: FindingsConfig = FindingsConfig(),
                   feature_columns=B.WINDOW_FEATURES) -> list[dict]:
    """Findings for one network. ``alerted`` is a boolean per flow (row-aligned with flows)."""
    if "label" in flows.columns or "label_raw" in flows.columns:
        raise ValueError("findings are built without labels: drop label/label_raw first")
    anomalous = scores >= threshold
    svc = B.service_group(flows["dst_port"], flows["protocol"])
    flows = flows.assign(_svc=svc, _alerted=np.asarray(alerted, bool), _win=flow_window)
    if detectors is not None:
        flows["_detector"] = detectors
    if rule_hits is not None:
        flows["_rules"] = [",".join(h) if h else "" for h in rule_hits]

    # signature of each anomalous window: dominant service + top deviating feature + sign
    top_j = np.argmax(np.abs(zscores), axis=1)
    dom_svc = flows.groupby("_win")["_svc"].agg(lambda s: s.value_counts().index[0])
    sig = {int(w): (dom_svc.get(int(w), "?"), feature_columns[top_j[w]], int(np.sign(zscores[w, top_j[w]])))
           for w in np.flatnonzero(anomalous)}
    active_hosts = windows.groupby("window_start")["src_ip"].nunique()
    sig_hosts: dict = {}
    for w, s in sig.items():
        sig_hosts.setdefault((windows.at[w, "window_start"], s), set()).add(windows.at[w, "src_ip"])

    by_win = {w: g for w, g in flows.groupby("_win") if anomalous[w]}
    out = []
    an = windows[anomalous].sort_values(["src_ip", "window_start"])
    for host, hw in an.groupby("src_ip"):
        ids = hw["window_id"].to_numpy()
        for run in _runs(hw["window_start"].to_numpy(), cfg.window_s, cfg.max_gap_windows):
            wids = ids[run]
            f = pd.concat([by_win[w] for w in wids])
            peak = int(wids[np.argmax(scores[wids])])
            n, n_alerted = len(f), int(f["_alerted"].sum())
            overlap = n_alerted / n if n else 0.0
            # peer prevalence: in the peak window's time slot, share of active hosts with the same signature
            ws = windows.at[peak, "window_start"]
            peers = len(sig_hosts.get((ws, sig[peak]), ()))
            peer_share = peers / max(1, int(active_hosts.get(ws, 1)))
            sustained = len(wids) >= cfg.sustained_windows
            if overlap >= cfg.explained_overlap:
                cat, why = "explained_by_alerts", f"{overlap:.0%} of supporting flows are already alerted"
            elif overlap > cfg.overlap_min:
                cat, why = "overlaps_alerts", f"{overlap:.0%} of supporting flows are alerted; the rest are not"
            elif len(wids) == 1 and n < cfg.min_flows:
                cat, why = "insufficient_evidence", f"one window and {n} flows"
            elif peer_share >= cfg.peer_share and peers > 1:
                cat, why = ("unusual_likely_benign",
                            f"the same deviation appears on {peers} of {int(active_hosts.get(ws, 1))} active hosts "
                            "in the same window (peer-wide pattern)")
            else:
                cat, why = "unexplained_suspicious", (
                    f"no detection covers it ({n_alerted} of {n} flows alerted) and the pattern is specific to this host")

            alert_ids = sorted(alert_id_for_flow(x) for x in f.loc[f["_alerted"], "flow_id"])
            incidents = sorted({inc for a in alert_ids for inc in (incidents_by_alert or {}).get(a, ())})
            dst = f["dst_ip"].value_counts()
            ports = f["dst_port"].value_counts()
            start, end = int(windows.at[int(wids[0]), "window_start"]), int(windows.at[int(wids[-1]), "window_start"]) + cfg.window_s
            uncertainty = []
            if not sustained:
                uncertainty.append("seen in a single 15-minute window only")
            if peer_share >= cfg.peer_share and peers > 1:
                uncertainty.append("similar behaviour on other hosts at the same time")
            if float(np.max(np.abs(zscores[peak]))) < 3:
                uncertainty.append("no single feature stands out (all robust |z| < 3): the density model flags "
                                   "the combination of features, so the listed deviations explain it only weakly")
            if float(scores[peak]) < 1.25 * threshold:
                uncertainty.append("anomaly score close to the threshold")
            uncertainty.append("NetFlow only: no payload, DNS query, endpoint or authentication evidence")
            confidence = ("low" if cat in ("insufficient_evidence", "unusual_likely_benign") or len(uncertainty) >= 4
                          else "medium" if not sustained else "high")
            fid = "fnd-" + hashlib.sha256(f"{flows['network'].iat[0]}|{host}|{start}".encode()).hexdigest()[:12]
            out.append({
                "finding_id": fid,
                "kind": "behavioral_anomaly",            # never a verified alert
                "network": str(flows["network"].iat[0]),
                "source_host": host,
                "time_window": {"start": _iso(start), "end": _iso(end), "windows": int(len(wids)),
                                "sustained": bool(sustained)},
                "destinations": {"distinct_hosts": int(dst.size),
                                 "top_hosts": [{"ip": k, "flows": int(v)} for k, v in dst.head(5).items()],
                                 "distinct_ports": int(ports.size),
                                 "top_ports": [{"port": int(k), "flows": int(v)} for k, v in ports.head(5).items()]},
                "services": {k: int(v) for k, v in f["_svc"].value_counts().items()},
                "supporting_flows": n,
                "behavior": {"peak_window_start": _iso(windows.at[peak, "window_start"]),
                             "peak_window_features": {c: float(windows.at[peak, c]) for c in feature_columns},
                             "deviations": B.explain_window(zscores[peak], feature_columns, cfg.top_features)},
                "anomaly_score": {"peak": round(float(scores[peak]), 3), "threshold": round(float(threshold), 3)},
                "evidence_refs": [f"flow:{x}" for x in f["flow_id"]],
                "alert_refs": alert_ids,
                "detection_overlap": {
                    "alerted_flows": n_alerted, "share": round(overlap, 4),
                    "by_detector": ({k: int(v) for k, v in f.loc[f["_alerted"], "_detector"].value_counts().items()}
                                    if "_detector" in f else {}),
                    "rules": ({k: int(v) for k, v in f.loc[f["_alerted"] & (f.get("_rules", "") != ""), "_rules"]
                               .value_counts().items()} if "_rules" in f else {}),
                },
                "incident_refs": incidents,
                "category": cat,
                "category_reason": why,
                "peer_hosts_same_pattern": int(peers),
                "confidence": confidence,
                "uncertainty": uncertainty,
                "investigation_status": "unreviewed",
                "model": {"behavior_version": B.BEHAVIOR_VERSION, "findings_config": cfg.fingerprint(),
                          **(model_info or {})},
            })
    return out


def summarize(findings: list[dict]) -> dict:
    cats = pd.Series([f["category"] for f in findings]).value_counts()
    return {"findings": len(findings), "by_category": {c: int(cats.get(c, 0)) for c in CATEGORIES},
            "supporting_flows": int(sum(f["supporting_flows"] for f in findings)),
            "sustained": int(sum(f["time_window"]["sustained"] for f in findings))}


def detection_context(flows: pd.DataFrame, alerts: list[dict], incident_updates: list[dict] | None = None) -> dict:
    """What the Detection and Investigation Agents stored, aligned to the flow table (no labels).

    Returns ``alerted`` / ``detectors`` / ``rule_hits`` per flow row (for build_findings), the
    incidents each alert belongs to (latest version of each incident, open or not), and the
    stored alerts whose flow is not in the table (reported, never dropped silently).
    """
    pos = {fid: i for i, fid in enumerate(flows["flow_id"].astype(str))}
    alerted = np.zeros(len(flows), bool)
    detectors = np.full(len(flows), "", dtype=object)
    hits: list = [()] * len(flows)
    missing, seen = [], set()
    for a in alerts:
        if a["message_id"] in seen:
            continue
        seen.add(a["message_id"])
        flow = next((r[5:] for r in a.get("evidence_refs") or [] if r.startswith("flow:")), None)
        i = pos.get(flow)
        if i is None:
            missing.append(a["message_id"])
            continue
        alerted[i] = True
        detectors[i] = a.get("detector") or ""
        hits[i] = tuple(a.get("rule_hits") or ())
    latest: dict = {}
    for u in incident_updates or []:
        if u["incident_id"] not in latest or u["version"] > latest[u["incident_id"]]["version"]:
            latest[u["incident_id"]] = u
    incidents_by_alert: dict = {}
    for u in latest.values():
        for aid in u["alert_ids"]:
            incidents_by_alert.setdefault(aid, []).append(u["incident_id"])
    return {"alerted": alerted, "detectors": detectors, "rule_hits": hits,
            "incidents_by_alert": incidents_by_alert, "alerts_without_flow": missing,
            "incident_versions": {k: v["version"] for k, v in latest.items()}}
