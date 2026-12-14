"""Learned alert-group linking: replaces correlation Rules 3-5 with a pairwise model.

What stays deterministic (and why):
* Rule 1, burst merging, and Rule 2, the routine filter: aggregation and noise control that
  must stay explainable and identical between runs.
* Candidate generation: two groups can only be linked when they share a host or IP and are
  at most ``window_s`` apart. A link is therefore always backed by shared evidence; the model
  never joins activity that has nothing in common.

What is learned: whether a candidate pair belongs to the same activity. Features describe
the pair, never identities: time gap, how many groups the shared entity touches (a DNS
server shared by everyone is weak evidence; a host shared by two groups is strong), alert
types, scores, rule mix, Kill Chain order. IPs are grouping keys only.

Training target (research script, labels from AIT step labels on the training networks):
1 if both groups are attack activity or both are benign, 0 if one is and the other is not.
Linking is union-find over candidate pairs with probability >= threshold; the threshold is
chosen on the validation network. Each link keeps its shared entity, gap and probability,
so the incident still explains why every group belongs to it.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from .correlation import entities, group_stage

LINKER_VERSION = "sentinelai-linker-1.0"
DEFAULT_WINDOW_S = 72 * 3600
DEFAULT_PER_ENTITY = 8

LINK_FEATURES = [
    "log_gap", "overlap", "same_host", "same_type", "n_shared", "shared_has_host", "log_min_degree",
    "log_max_degree", "rf_mean_a", "rf_mean_b", "rf_diff", "rf_max_min", "ports_rule_a", "ports_rule_b",
    "dns_rule_a", "dns_rule_b", "rf_only_a", "rf_only_b", "log_count_a", "log_count_b", "log_dur_a",
    "log_dur_b", "stage_known", "stage_forward", "persistent_a", "persistent_b",
]


def group_profiles(groups: pd.DataFrame, alerts: pd.DataFrame, group_of_alert: pd.Series,
                   alert_messages: dict) -> pd.DataFrame:
    """Per-group statistics the pair features need (label-free)."""
    a = alerts[["alert_id"]].assign(group_id=group_of_alert.values)
    rows = []
    for aid, gid in zip(a["alert_id"], a["group_id"]):
        m = alert_messages.get(aid) or {}
        hits = m.get("rule_hits") or []
        rows.append((gid, m.get("rf_score") if m.get("rf_score") is not None else np.nan,
                     float("R-MANY-PORTS-5MIN" in hits), float(any(h.startswith("R-DNS") for h in hits)),
                     float(m.get("detector") == "rf" and not hits)))
    s = pd.DataFrame(rows, columns=["group_id", "rf", "ports", "dns", "rf_only"]).groupby("group_id").agg(
        rf_mean=("rf", "mean"), rf_max=("rf", "max"), ports_rule=("ports", "max"), dns_rule=("dns", "max"),
        rf_only=("rf_only", "mean"))
    out = groups.merge(s, left_on="group_id", right_index=True, how="left")
    out[["rf_mean", "rf_max"]] = out[["rf_mean", "rf_max"]].fillna(0.0)
    out[["ports_rule", "dns_rule", "rf_only"]] = out[["ports_rule", "dns_rule", "rf_only"]].fillna(0.0)
    out["stage"] = [group_stage(r) for r in out.to_dict("records")]
    out["ents"] = [entities(r) for r in out.to_dict("records")]
    return out


def candidate_pairs(prof: pd.DataFrame, window_s: int = DEFAULT_WINDOW_S,
                    per_entity: int = DEFAULT_PER_ENTITY) -> pd.DataFrame:
    """Earlier/later group pairs that share an entity, the later starting within window_s of the
    earlier one's end. Per entity only the ``per_entity`` most recent earlier groups are kept."""
    prof = prof[~prof["routine"]].sort_values(["first_ts", "group_id"], kind="stable")
    degree = defaultdict(int)
    for ents in prof["ents"]:
        for e in ents:
            degree[e] += 1
    recent: dict[str, list[int]] = defaultdict(list)
    pairs: dict[tuple, set] = defaultdict(set)
    idx = prof.index.to_numpy()
    first, last = prof["first_ts"].to_numpy(), prof["last_ts"].to_numpy()
    pos = {i: k for k, i in enumerate(idx)}
    for k, (i, ents) in enumerate(zip(idx, prof["ents"])):
        for e in ents:
            for j in recent[e]:
                if first[k] - last[pos[j]] <= window_s:
                    pairs[(j, i)].add(e)
            recent[e] = (recent[e] + [i])[-per_entity:]
    rows = [(a, b, sorted(sh), min(degree[e] for e in sh), max(degree[e] for e in sh)) for (a, b), sh in pairs.items()]
    return pd.DataFrame(rows, columns=["a", "b", "shared", "min_degree", "max_degree"])


def pair_features(prof: pd.DataFrame, pairs: pd.DataFrame) -> pd.DataFrame:
    A, B = prof.loc[pairs["a"]].reset_index(drop=True), prof.loc[pairs["b"]].reset_index(drop=True)
    gap = (B["first_ts"] - A["last_ts"]).to_numpy(float)
    sa, sb = A["stage"], B["stage"]
    known = sa.notna() & sb.notna()
    f = pd.DataFrame({
        "log_gap": np.log1p(np.clip(gap, 0, None)), "overlap": (gap < 0).astype(float),
        "same_host": (A["host"].to_numpy() == B["host"].to_numpy()).astype(float),
        "same_type": (A["short"].to_numpy() == B["short"].to_numpy()).astype(float),
        "n_shared": pairs["shared"].map(len).astype(float).to_numpy(),
        "shared_has_host": pairs["shared"].map(lambda s: any(e.startswith("host:") for e in s)).astype(float).to_numpy(),
        "log_min_degree": np.log1p(pairs["min_degree"].to_numpy(float)),
        "log_max_degree": np.log1p(pairs["max_degree"].to_numpy(float)),
        "rf_mean_a": A["rf_mean"].to_numpy(float), "rf_mean_b": B["rf_mean"].to_numpy(float),
        "rf_diff": np.abs(A["rf_mean"].to_numpy(float) - B["rf_mean"].to_numpy(float)),
        "rf_max_min": np.minimum(A["rf_max"].to_numpy(float), B["rf_max"].to_numpy(float)),
        "ports_rule_a": A["ports_rule"].to_numpy(float), "ports_rule_b": B["ports_rule"].to_numpy(float),
        "dns_rule_a": A["dns_rule"].to_numpy(float), "dns_rule_b": B["dns_rule"].to_numpy(float),
        "rf_only_a": A["rf_only"].to_numpy(float), "rf_only_b": B["rf_only"].to_numpy(float),
        "log_count_a": np.log1p(A["count"].to_numpy(float)), "log_count_b": np.log1p(B["count"].to_numpy(float)),
        "log_dur_a": np.log1p((A["last_ts"] - A["first_ts"]).to_numpy(float)),
        "log_dur_b": np.log1p((B["last_ts"] - B["first_ts"]).to_numpy(float)),
        "stage_known": known.astype(float).to_numpy(),
        "stage_forward": (known & (sb.fillna(0) >= sa.fillna(0))).astype(float).to_numpy(),
        "persistent_a": A["baseline_persistent"].astype(float).to_numpy(),
        "persistent_b": B["baseline_persistent"].astype(float).to_numpy(),
    })
    return f[LINK_FEATURES]


@dataclass
class LearnedLinker:
    model: object
    threshold: float
    window_s: int = DEFAULT_WINDOW_S
    per_entity: int = DEFAULT_PER_ENTITY
    strong_probability: float = 0.9
    provenance: dict = field(default_factory=dict)
    version: str = LINKER_VERSION

    def score(self, prof: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
        pairs = candidate_pairs(prof, self.window_s, self.per_entity)
        if pairs.empty:
            return pairs, np.zeros(0)
        return pairs, self.model.predict_proba(pair_features(prof, pairs).to_numpy(float))[:, 1]

    def link(self, prof: pd.DataFrame, threshold: float | None = None):
        """(groups with incident_id, links). Same output shape as correlation.link_groups +
        join_long_gaps, plus a ``probability`` column on links."""
        tau = self.threshold if threshold is None else threshold
        pairs, p = self.score(prof)
        parent = {i: i for i in prof.index}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        chosen = []
        if len(pairs):
            order = np.argsort(-p, kind="stable")
            for k in order:
                if p[k] < tau:
                    break
                a, b = int(pairs.at[k, "a"]), int(pairs.at[k, "b"])
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[rb] = ra
                    chosen.append((a, b, pairs.at[k, "shared"], float(p[k])))
        g = prof.copy()
        roots = {i: find(i) for i in g.index}
        root_first = g.groupby(pd.Series(roots))["first_ts"].min().sort_values(kind="stable")
        names = {r: f"inc-{n:06d}" for n, r in enumerate(root_first.index, start=1)}
        g["incident_id"] = [names[roots[i]] for i in g.index]
        links = []
        for a, b, shared, prob in chosen:
            A, B = g.loc[a], g.loc[b]
            gap = max(int(B["first_ts"] - A["last_ts"]), 0)
            order = ("unknown" if pd.isna(A["stage"]) or pd.isna(B["stage"]) else
                     "out_of_order" if B["stage"] < A["stage"] else "in_order")
            links.append({"incident_id": B["incident_id"], "alert_id": B["first_alert"], "linked_to": A["first_alert"],
                          "shared_entity": shared[0], "gap_seconds": gap,
                          "strength": "strong" if prob >= self.strong_probability and order != "out_of_order" else "weak",
                          "order": order, "long_gap": gap > 2700, "probability": round(prob, 4)})
        links = pd.DataFrame(links, columns=["incident_id", "alert_id", "linked_to", "shared_entity", "gap_seconds",
                                             "strength", "order", "long_gap", "probability"])
        keep = [c for c in prof.columns if c not in ("stage", "ents", "rf_mean", "rf_max", "ports_rule", "dns_rule", "rf_only")]
        return g[keep + ["incident_id"]], links

    def save(self, path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"kind": "sentinelai_linker", **self.__dict__}, path)
        return path


def load_linker(path) -> LearnedLinker:
    bundle = joblib.load(path)
    if not isinstance(bundle, dict) or bundle.get("kind") != "sentinelai_linker":
        raise ValueError(f"{path} is not a SentinelAI linker bundle")
    return LearnedLinker(**{k: v for k, v in bundle.items() if k != "kind"})


def safe_log(x: float) -> float:
    return math.log1p(max(x, 0.0))
