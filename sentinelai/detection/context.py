"""Contextual second-stage detection: is this flow suspicious *given what the host
and its peers were doing just before it*?

Why this exists (measured, docs/research/agent_intelligence_upgrade.md §2):
the deployed alert policy is "RF OR rules". The rules add explainable reasons, but on
the test networks they add ~184,000 false positives (F1 0.854 -> 0.698), mostly the
DNS-size rule firing on hosts whose ordinary DNS is large. Those false positives become
the 121 benign-only incidents the Investigation Agent cannot tell apart. A flow-level
model cannot see that a "large DNS" host has looked like this all day, or that a
high-scoring flow is a one-off on a quiet host. Both are statements about context.

The second stage (stacked generalisation) sees, per flow:

* the Random Forest probability and the three rule decisions (what stage one says);
* past-only behaviour of the same source host: how many of its flows in the previous
  15 / 60 minutes stage one already found suspicious, their mean score, and in how many
  separate 5-minute windows of the last hour (persistence vs a one-off);
* past-only DNS context: the flow's DNS size relative to the host's own previous hour,
  and relative to the other hosts of the network in the previous 15 minutes.

Everything is computed from flows that started strictly before the current one, on the
same network; labels are never read (``context_features`` refuses label columns), and
IP addresses are only grouping keys, never model inputs.

Training protocol (scripts/research_contextual_detection.py):
* stage-one scores on the training networks are cross-fitted (an RF trained on one
  training network scores the other), so the second stage learns from scores that look
  like scores on an unseen network, not from in-sample scores;
* calibration (isotonic) and the threshold are chosen on the validation network only;
* the test networks are read once, after the decision file is written.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sentinelai.detection.rules import RULE_DEFINITIONS, _rule_matrix

CONTEXT_MODEL_VERSION = "sentinelai-context-1.0"

# Window lengths (seconds). Chosen before any experiment as round values matching the
# investigation layer (15-minute host windows, 1-hour baselines); not tuned.
SHORT_WINDOW_S = 900
LONG_WINDOW_S = 3600
BIN_S = 300

LABEL_COLUMNS = ("label", "label_raw")

RULE_FEATURES = [f"rule_{rule_id}" for rule_id in RULE_DEFINITIONS]
HOST_FEATURES = [
    "host_prior_flows_15m",
    "host_prior_suspicious_15m",
    "host_prior_mean_score_15m",
    "host_prior_flows_60m",
    "host_prior_suspicious_60m",
    "host_suspicious_windows_60m",
]
DNS_FEATURES = [
    "dns_size_vs_own_hour",
    "dns_size_vs_peers",
]
STAGE_ONE_FEATURES = ["rf_score", *RULE_FEATURES]

# Feature sets compared in the experiment. "full" is the configuration declared as the
# primary candidate before the validation network was scored.
FEATURE_SETS = {
    "stage_one": STAGE_ONE_FEATURES,
    "host_context": STAGE_ONE_FEATURES + HOST_FEATURES,
    "full": STAGE_ONE_FEATURES + HOST_FEATURES + DNS_FEATURES,
}
CONTEXT_FEATURES = FEATURE_SETS["full"]

# Human-readable names used in alert explanations.
FEATURE_TEXT = {
    "rf_score": "Random Forest score of this flow",
    "host_prior_flows_15m": "flows from this host in the previous 15 minutes",
    "host_prior_suspicious_15m": "of those, flows the Random Forest already scored as suspicious",
    "host_prior_mean_score_15m": "mean Random Forest score of the host's flows in the previous 15 minutes",
    "host_prior_flows_60m": "flows from this host in the previous hour",
    "host_prior_suspicious_60m": "suspicious-scored flows from this host in the previous hour",
    "host_suspicious_windows_60m": "separate 5-minute windows in the previous hour with a suspicious-scored flow",
    "dns_size_vs_own_hour": "DNS size relative to this host's own previous hour (ratio)",
    "dns_size_vs_peers": "DNS size relative to the network's other hosts in the previous 15 minutes (robust z)",
    **{f"rule_{rule_id}": f"rule {rule_id} fired" for rule_id in RULE_DEFINITIONS},
}


def _epoch(values) -> np.ndarray:
    ts = pd.to_datetime(pd.Series(values), utc=True, format="mixed")
    if ts.isna().any():
        raise ValueError("start_time contains invalid timestamps")
    # Resolution-independent (pandas may store ns, us or s): seconds since the epoch.
    return (ts - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds().to_numpy(dtype=float)


def _window_sums(key: np.ndarray, t: np.ndarray, values: list[np.ndarray], width: float):
    """For rows sorted by (key, t): sums of each value over rows with the same key and
    start time in [t - width, t) (strictly earlier; same-time flows are not "past")."""
    # Composite coordinate: keys are spaced further apart than any time span.
    span = float(t.max() - t.min()) + 2 * width + 10.0 if len(t) else 1.0
    coord = key.astype(np.float64) * span + (t - (t.min() if len(t) else 0.0))
    lo = np.searchsorted(coord, coord - width, side="left")
    hi = np.searchsorted(coord, coord, side="left")
    out = []
    for v in values:
        c = np.concatenate([[0.0], np.cumsum(v, dtype=np.float64)])
        out.append(c[hi] - c[lo])
    return out


def context_features(frame: pd.DataFrame, rf_scores, *, rf_threshold: float,
                     rule_thresholds=None) -> pd.DataFrame:
    """Label-free context features, one row per input row, in input order.

    frame needs network, src_ip, start_time and the rule input columns. rf_scores are
    the stage-one probabilities for the same rows. Labels are refused, not ignored.
    """
    present = [c for c in LABEL_COLUMNS if c in frame.columns]
    if present:
        raise ValueError(f"context_features must not see label columns: {present}")
    required = {"network", "src_ip", "start_time", "win5_dns_count", "win5_dns_avg_bytes"}
    missing = sorted(required - set(frame.columns))
    if missing:
        raise ValueError(f"context_features input missing fields: {missing}")
    scores = np.asarray(rf_scores, dtype=float)
    if scores.shape != (len(frame),) or not np.isfinite(scores).all():
        raise ValueError("rf_scores must be one finite score per row")
    n = len(frame)
    out = pd.DataFrame(index=frame.index)
    out["rf_score"] = scores
    rules = _rule_matrix(frame, rule_thresholds)
    for i, name in enumerate(RULE_FEATURES):
        out[name] = rules[:, i].astype(float)
    if n == 0:
        for name in HOST_FEATURES + DNS_FEATURES:
            out[name] = np.zeros(0)
        return out[CONTEXT_FEATURES]

    t = _epoch(frame["start_time"].to_numpy())
    network = frame["network"].astype(str).to_numpy()
    host = frame["src_ip"].astype(str).to_numpy()
    key = pd.factorize(pd.Series(network) + "|" + pd.Series(host))[0].astype(np.int64)
    order = np.lexsort((t, key))
    k, ts = key[order], t[order]
    suspicious = (scores[order] >= rf_threshold).astype(float)
    ones = np.ones(n)

    n15, s15, sum15 = _window_sums(k, ts, [ones, suspicious, scores[order]], SHORT_WINDOW_S)
    n60, s60 = _window_sums(k, ts, [ones, suspicious], LONG_WINDOW_S)

    # Persistence: separate 5-minute bins of the previous hour holding a suspicious flow.
    bins = np.floor(ts / BIN_S).astype(np.int64)
    sus_rows = suspicious > 0
    pairs = pd.DataFrame({"k": k[sus_rows], "b": bins[sus_rows]}).drop_duplicates()
    bin_coord = np.sort(pairs["k"].to_numpy(np.float64) * 1e9 + pairs["b"].to_numpy(np.float64))
    me = k.astype(np.float64) * 1e9 + bins
    windows = (np.searchsorted(bin_coord, me, side="left")
               - np.searchsorted(bin_coord, me - LONG_WINDOW_S // BIN_S, side="left"))

    # DNS size against the host's own previous hour (mean over its DNS-active flows).
    dns_avg = pd.to_numeric(frame["win5_dns_avg_bytes"], errors="coerce").fillna(0.0).to_numpy(float)[order]
    dns_active = (pd.to_numeric(frame["win5_dns_count"], errors="coerce").fillna(0.0).to_numpy(float)[order] > 0)
    dn60, dsum60 = _window_sums(k, ts, [dns_active.astype(float), np.where(dns_active, dns_avg, 0.0)], LONG_WINDOW_S)
    own_mean = np.divide(dsum60, dn60, out=np.zeros(n), where=dn60 > 0)
    vs_own = np.where(dns_active & (dn60 > 0), dns_avg / (own_mean + 1.0), 1.0)

    # DNS size against peers: per network and 15-minute bin, the hosts' median DNS size;
    # the flow is compared with the median / MAD over hosts of the PREVIOUS bin.
    vs_peers = np.zeros(n)
    net_sorted = network[order]
    peer_bin = np.floor(ts / SHORT_WINDOW_S).astype(np.int64)
    if dns_active.any():
        host_bin = (pd.DataFrame({"net": net_sorted[dns_active], "k": k[dns_active],
                                  "b": peer_bin[dns_active], "x": dns_avg[dns_active]})
                    .groupby(["net", "b", "k"])["x"].median().reset_index())
        stats = host_bin.groupby(["net", "b"])["x"].agg(
            med="median", mad=lambda x: float(np.median(np.abs(x - np.median(x))))).reset_index()
        stats["b"] = stats["b"] + 1                     # the statistics of bin b serve bin b + 1
        look = pd.DataFrame({"net": net_sorted, "b": peer_bin}).merge(stats, on=["net", "b"], how="left")
        med, mad = look["med"].to_numpy(float), look["mad"].to_numpy(float)
        ok = dns_active & np.isfinite(med)
        vs_peers[ok] = (dns_avg[ok] - med[ok]) / (1.4826 * mad[ok] + 1.0)

    values = {
        "host_prior_flows_15m": n15, "host_prior_suspicious_15m": s15,
        "host_prior_mean_score_15m": np.divide(sum15, n15, out=np.zeros(n), where=n15 > 0),
        "host_prior_flows_60m": n60, "host_prior_suspicious_60m": s60,
        "host_suspicious_windows_60m": windows.astype(float),
        "dns_size_vs_own_hour": vs_own, "dns_size_vs_peers": vs_peers,
    }
    inverse = np.empty(n, dtype=np.int64)
    inverse[order] = np.arange(n)
    for name, v in values.items():
        out[name] = np.asarray(v, dtype=float)[inverse]
    return out[CONTEXT_FEATURES]


@dataclass
class ContextModel:
    """Second-stage classifier + isotonic calibrator + threshold, with provenance."""

    model: object
    calibrator: object
    threshold: float
    feature_columns: list[str]
    rf_threshold: float
    rule_thresholds: dict
    provenance: dict = field(default_factory=dict)
    version: str = CONTEXT_MODEL_VERSION

    def probability(self, features: pd.DataFrame) -> np.ndarray:
        missing = [c for c in self.feature_columns if c not in features.columns]
        if missing:
            raise ValueError(f"context features missing: {missing}")
        raw = self.model.predict_proba(features[self.feature_columns].to_numpy(float))[:, 1]
        return np.clip(self.calibrator.predict(raw), 0.0, 1.0)

    def explain(self, row: pd.Series, top: int = 3) -> list[dict]:
        """Which context values most moved this flow's score, by single-feature
        substitution with a neutral value (no history, no rule, median score).
        A local, model-agnostic attribution; it describes the model, not the attack."""
        base = row[self.feature_columns].astype(float).to_frame().T
        p0 = float(self.probability(base)[0])
        neutral = {**{c: 0.0 for c in self.feature_columns}, "dns_size_vs_own_hour": 1.0, "rf_score": 0.5}
        effects = []
        for col in self.feature_columns:
            probe = base.copy()
            probe[col] = neutral.get(col, 0.0)
            if float(probe[col].iloc[0]) == float(base[col].iloc[0]):
                continue
            effect = p0 - float(self.probability(probe)[0])
            if effect == 0.0:
                continue
            effects.append({"feature": col, "description": FEATURE_TEXT.get(col, col),
                            "value": round(float(base[col].iloc[0]), 4), "effect": round(effect, 4)})
        effects.sort(key=lambda e: abs(e["effect"]), reverse=True)
        return effects[:top]

    def explain_batch(self, features: pd.DataFrame, top: int = 3) -> list[list[dict]]:
        """explain() for many rows at once (one model call per feature, not per row)."""
        if len(features) == 0:
            return []
        base = features[self.feature_columns].astype(float)
        p0 = self.probability(base)
        neutral = {**{c: 0.0 for c in self.feature_columns}, "dns_size_vs_own_hour": 1.0, "rf_score": 0.5}
        cols, effects = [], []
        for col in self.feature_columns:
            probe = base.copy()
            probe[col] = neutral.get(col, 0.0)
            effect = p0 - self.probability(probe)
            effect[base[col].to_numpy() == neutral.get(col, 0.0)] = 0.0
            cols.append(col)
            effects.append(effect)
        effects = np.vstack(effects).T                       # rows x features
        values = base.to_numpy()
        out = []
        for i in range(len(base)):
            idx = [j for j in np.argsort(-np.abs(effects[i]), kind="stable") if effects[i, j] != 0.0][:top]
            out.append([{"feature": cols[j], "description": FEATURE_TEXT.get(cols[j], cols[j]),
                         "value": round(float(values[i, j]), 4), "effect": round(float(effects[i, j]), 4)}
                        for j in idx])
        return out

    def fingerprint(self) -> str:
        blob = json.dumps({"version": self.version, "features": self.feature_columns,
                           "threshold": round(self.threshold, 6), "rf_threshold": self.rf_threshold,
                           "rules": self.rule_thresholds, "provenance": self.provenance}, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]

    def save(self, path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"kind": "sentinelai_context_model", **self.__dict__}, path)
        return path


def load_context_model(path) -> ContextModel:
    """Load a bundle written by ContextModel.save (a pickle: only load your own files)."""
    bundle = joblib.load(path)
    if not isinstance(bundle, dict) or bundle.get("kind") != "sentinelai_context_model":
        raise ValueError(f"{path} is not a SentinelAI context model bundle")
    bundle = {k: v for k, v in bundle.items() if k != "kind"}
    model = ContextModel(**bundle)
    if not 0.0 <= float(model.threshold) <= 1.0:
        raise ValueError("context model threshold must be in [0, 1]")
    if set(model.feature_columns) - set(CONTEXT_FEATURES):
        raise ValueError("context model uses unknown features")
    return model
