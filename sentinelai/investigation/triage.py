"""Evidence-weighted incident triage: how much of this incident is likely attack?

Problem (measured, docs/evaluation/investigation_agent_evaluation.md §4-§5): most open
incidents on the test networks hold only benign alerts, every incident is rated Low by
the severity policy (correctly: flow evidence cannot prove a stage), and an analyst has
no ranked view of which incidents to open first. The workflow's "uncertainty" is
binary in practice (medium/high).

Approach: turn each alert into a *calibrated* probability that its flow is attack
activity, and summarise the incident from those probabilities. No incident-level model
is trained: AIT gives ~150 incidents in total, far too few to fit and test one. The
alert-level calibrations are fitted on non-test networks only, with out-of-sample
scores, and they are checked on the test networks.

Per alert, the probability comes from, in order:
1. ``alert["context"]["score"]`` when the contextual Detection policy produced it
   (already isotonic-calibrated on santos, sentinelai/detection/context.py);
2. otherwise the stage-one calibration in ``configs/incident_triage.json``: an isotonic
   curve of P(attack | RF score), one for alerts with a rule hit and one without
   (fitted by scripts/fit_alert_calibration.py on the three non-test networks, every
   score out of sample);
3. IDS alerts and alerts without an RF score get no probability; they are counted and
   reported as "not estimated", never guessed.

Per incident:
* expected attack share = mean alert probability; interval = 5th-95th percentile of a
  cluster bootstrap over (source host, 15-minute window) groups, because alerts in one
  burst are not independent evidence;
* expected attack alerts = sum of probabilities;
* assessment: ``likely_attack`` (estimate >= 0.5), ``likely_benign_noise`` (interval
  upper bound < 0.10) or ``uncertain``; priority 1 / 3 / 2. The cut-offs mirror the
  label-proxy definitions already used in the evaluation (attack-majority / benign)
  and were fixed before the test incidents were scored.

Every number is an estimate from models (statement kind ``model_estimate``) and is
reported next to the observed facts it is computed from. The triage never changes an
incident, a severity, or an alert; it is advisory input for the Response Agent and the
analyst.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

TRIAGE_VERSION = "sentinelai-triage-1.0"
DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "configs" / "incident_triage.json"
CLUSTER_S = 900
BOOTSTRAP = 200
LIKELY_ATTACK = 0.5
LIKELY_BENIGN_UPPER = 0.10
FLOW_DETECTORS = {"rf", "rules", "hybrid", "context"}


class IsotonicCurve:
    """A fitted isotonic regression stored as its knots (JSON, no pickle)."""

    def __init__(self, x, y):
        self.x = np.asarray(x, dtype=float)
        self.y = np.asarray(y, dtype=float)
        if self.x.ndim != 1 or self.x.shape != self.y.shape or len(self.x) < 2:
            raise ValueError("an isotonic curve needs matching x/y knots (at least two)")
        if np.any(np.diff(self.x) < 0) or np.any(np.diff(self.y) < -1e-12):
            raise ValueError("isotonic knots must be non-decreasing")

    def __call__(self, values) -> np.ndarray:
        return np.clip(np.interp(np.asarray(values, dtype=float), self.x, self.y), 0.0, 1.0)


def load_triage_config(path=DEFAULT_CONFIG) -> dict:
    cfg = json.loads(Path(path).read_text())
    for key in ("with_rule", "without_rule"):
        if key not in cfg.get("curves", {}):
            raise ValueError(f"triage config lacks the {key!r} calibration curve")
    return cfg


class IncidentTriage:
    """Stateless scorer. ``assess(incident, alerts)`` returns a JSON-ready dict."""

    def __init__(self, config: dict | str | Path | None = None):
        if config is None:
            config = DEFAULT_CONFIG
        cfg = config if isinstance(config, dict) else load_triage_config(config)
        self.config = cfg
        self.curves = {k: IsotonicCurve(v["x"], v["y"]) for k, v in cfg["curves"].items()}

    # -------------------------------------------------------------- per alert
    def alert_probability(self, alert: dict) -> tuple[float | None, str]:
        context = alert.get("context")
        if isinstance(context, dict) and isinstance(context.get("score"), (int, float)):
            return float(context["score"]), "context_model"
        if alert.get("detector") not in FLOW_DETECTORS or alert.get("rf_score") is None:
            return None, "not_estimated"
        curve = self.curves["with_rule" if alert.get("rule_hits") else "without_rule"]
        return float(curve([alert["rf_score"]])[0]), "stage_one_calibration"

    # -------------------------------------------------------------- per incident
    def assess(self, incident: dict, alerts: list[dict]) -> dict:
        ids = set(incident.get("alert_ids", []))
        alerts = [a for a in alerts if a.get("message_id") in ids]
        rows, sources = [], Counter()
        for a in alerts:
            p, source = self.alert_probability(a)
            sources[source] += 1
            if p is None:
                continue
            host = a.get("src_ip") or a.get("host_ip") or "unknown"
            ts = pd.Timestamp(a["first_seen"]).timestamp()
            rows.append((a["message_id"], p, f"{host}|{int(ts // CLUSTER_S)}", a.get("detector")))
        base = {
            "version": TRIAGE_VERSION,
            "incident_id": incident.get("incident_id"),
            "incident_version": incident.get("version"),
            "kind": "model_estimate",
            "alerts": len(alerts),
            "alerts_estimated": len(rows),
            "probability_sources": dict(sources),
            "calibrated_on": self.config.get("calibrated_on"),
        }
        if not rows:
            return {**base, "assessment": "not_estimated", "priority": 2,
                    "expected_attack_share": None, "expected_attack_alerts": None,
                    "reasons": [{"kind": "observed_fact",
                                 "text": "No alert in this incident carries a calibrated score (IDS-only or unscored).",
                                 "evidence_refs": [f"incident:{incident.get('incident_id')}"]}]}

        ids_, p, clusters, detectors = zip(*rows)
        p = np.asarray(p)
        estimate = float(p.mean())
        codes, uniq = pd.factorize(pd.Series(clusters))
        sums = np.bincount(codes, weights=p)
        counts = np.bincount(codes).astype(float)
        if len(uniq) > 1:
            rng = np.random.default_rng(0)                       # deterministic interval
            draw = rng.integers(0, len(uniq), size=(BOOTSTRAP, len(uniq)))
            shares = sums[draw].sum(axis=1) / counts[draw].sum(axis=1)
            low, high = (float(v) for v in np.percentile(shares, [5, 95]))
        else:
            low = high = estimate
        if estimate >= LIKELY_ATTACK:
            assessment, priority = "likely_attack", 1
        elif high < LIKELY_BENIGN_UPPER:
            assessment, priority = "likely_benign_noise", 3
        else:
            assessment, priority = "uncertain", 2

        order = np.argsort(-p)
        strongest = [{"alert_id": ids_[i], "probability": round(float(p[i]), 4), "detector": detectors[i]}
                     for i in order[:3]]
        det = Counter(detectors)
        n_hosts = len({c.split("|")[0] for c in clusters})
        reasons = [
            {"kind": "observed_fact",
             "text": f"{len(alerts)} alerts from {n_hosts} source host(s) in {len(uniq)} host/15-minute group(s); "
                     f"detectors: " + ", ".join(f"{k} {v}" for k, v in sorted(det.items())) + ".",
             "evidence_refs": [f"incident:{incident.get('incident_id')}"]},
            {"kind": "model_estimate",
             "text": f"Expected share of attack activity among the estimated alerts: {estimate:.0%} "
                     f"(90% interval {low:.0%}-{high:.0%}, bootstrap over host/time groups); "
                     f"about {p.sum():,.0f} of {len(p):,} alerts.",
             "evidence_refs": [f"alert:{s['alert_id']}" for s in strongest]},
        ]
        if assessment == "likely_benign_noise":
            reasons.append({"kind": "hypothesis",
                            "text": "Most likely detector noise: even the upper end of the interval is below 10%. "
                                    "Check before closing: confirm the hosts' usual DNS/HTTPS behaviour.",
                            "evidence_refs": [f"incident:{incident.get('incident_id')}"]})
        elif assessment == "likely_attack":
            reasons.append({"kind": "hypothesis",
                            "text": "Most alerts look like attack activity to the calibrated models; "
                                    "open this incident first and confirm with host or IDS evidence.",
                            "evidence_refs": [f"alert:{s['alert_id']}" for s in strongest]})
        else:
            reasons.append({"kind": "hypothesis",
                            "text": "The models cannot separate attack from benign activity here; "
                                    "start from the strongest alerts listed.",
                            "evidence_refs": [f"alert:{s['alert_id']}" for s in strongest]})
        return {**base,
                "assessment": assessment,
                "priority": priority,
                "expected_attack_share": {"estimate": round(estimate, 4), "low": round(low, 4), "high": round(high, 4)},
                "expected_attack_alerts": round(float(p.sum()), 1),
                "clusters": int(len(uniq)),
                "strongest_alerts": strongest,
                "reasons": reasons,
                "limitations": ["Probabilities are calibrated on the three non-test AIT networks and assume "
                                "similar base rates; they are estimates, not verdicts.",
                                "NetFlow only: a high estimate does not prove a Kill Chain stage."]}


def fit_curve(scores, labels) -> dict:
    """Isotonic fit -> JSON knots (used by scripts/fit_alert_calibration.py)."""
    from sklearn.isotonic import IsotonicRegression
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(np.asarray(scores, float),
                                                                         np.asarray(labels, int))
    return {"x": [float(v) for v in iso.X_thresholds_], "y": [float(v) for v in iso.y_thresholds_],
            "n": int(len(labels)), "positives": int(np.sum(labels))}
