"""Label-free behavioural baselines over AIT NetFlow features (Research Phase 2).

Nothing here reads ``label`` or ``label_raw``: every scorer is fitted on feature
columns only, so a baseline can be learned from contaminated training networks and
applied at runtime. Experiments that use labels (evaluation, contamination studies)
live in ``scripts/research_robust_baselines.py``.

Two units of analysis:

* **flow**: one row of the feature table. Features are the contract's numeric
  columns except ``dst_port`` / ``protocol``, which are used for stratification
  (service groups) instead of as magnitudes (a port number is a category).
* **host window**: one source host in one 15-minute tumbling window of one network.
  Window features summarise that host's flows, plus two lightweight graph features
  (share of destinations / ports the host had never contacted earlier in the same
  capture). Windows are retrospective (a window includes all flows that start in
  it), which suits investigation, not real-time blocking.

Scorers share one interface: ``fit(X, groups)`` / ``score(X, groups)`` / ``explain``.
``groups`` is an array of stratum labels (e.g. the service group) or None for one
global baseline. A stratum unseen in training falls back to the global model.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.covariance import MinCovDet
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor

BEHAVIOR_VERSION = "behavior-1.0"
WINDOW_S = 900                      # 15-minute host windows
SEED = 42

FLOW_FEATURES = [
    "duration_s", "bytes", "packets", "bytes_per_packet",
    "win5_conn_count", "win5_distinct_dst_ports", "win5_distinct_dst_hosts",
    "win5_dns_count", "win5_dns_avg_bytes",
]

# Local service-discovery / name-resolution ports seen in AIT (multicast or broadcast
# chatter of every workstation): mDNS 5353, LLMNR 5355, SSDP 1900, NetBIOS 137/138.
LOCAL_DISCOVERY_PORTS = {5353, 5355, 1900, 137, 138}


def service_group(dst_port, protocol) -> np.ndarray:
    """Coarse service stratum per flow: dns, local_discovery, other_udp, tcp."""
    port = np.asarray(dst_port, dtype=np.int64)
    proto = np.asarray(protocol, dtype=np.int64)
    out = np.where(proto == 6, "tcp", "other_udp").astype(object)
    out[np.isin(port, list(LOCAL_DISCOVERY_PORTS))] = "local_discovery"
    out[port == 53] = "dns"
    return out


def protocol_group(protocol) -> np.ndarray:
    return np.where(np.asarray(protocol) == 6, "tcp", "udp").astype(object)


def flow_matrix(frame: pd.DataFrame, columns=FLOW_FEATURES) -> np.ndarray:
    """log1p of the non-negative flow features (heavy tails -> roughly symmetric)."""
    return np.log1p(frame[list(columns)].to_numpy(dtype=float).clip(min=0))


# --------------------------------------------------------------------------- windows
WINDOW_FEATURES = [
    "flows", "distinct_dst_ports", "distinct_dst_hosts", "bytes_total", "packets_total",
    "mean_bytes_per_flow", "mean_duration_s", "dns_flows", "local_discovery_flows",
    "udp_share", "new_dst_host_share", "new_dst_port_share",
]
GRAPH_FEATURES = ["new_dst_host_share", "new_dst_port_share"]


def host_windows(frame: pd.DataFrame, window_s: int = WINDOW_S, offset_s: int = 0) -> tuple[pd.DataFrame, np.ndarray]:
    """Aggregate flows into (network, src_ip, window) rows.

    Windows are tumbling, ``window_s`` long, with boundaries at ``offset_s`` + k * window_s
    seconds after the epoch (offset 0 = the Phase 2 windows).

    Returns (windows, window_index_per_flow). ``new_dst_*_share`` counts destinations
    (hosts / ports) this source had not contacted in any EARLIER window of the same
    network: past-only, computed without labels.
    """
    t = (pd.to_datetime(frame["start_time"], utc=True) - pd.Timestamp(0, tz="UTC")) // pd.Timedelta(seconds=1)
    win = ((t - offset_s) // window_s) * window_s + offset_s
    svc = service_group(frame["dst_port"], frame["protocol"])
    work = pd.DataFrame({
        "network": frame["network"].astype(str).to_numpy(),
        "src_ip": frame["src_ip"].astype(str).to_numpy(),
        "window_start": win.to_numpy(),
        "dst_ip": frame["dst_ip"].astype(str).to_numpy(),
        "dst_port": frame["dst_port"].to_numpy(),
        "bytes": frame["bytes"].to_numpy(dtype=float),
        "packets": frame["packets"].to_numpy(dtype=float),
        "duration_s": frame["duration_s"].to_numpy(dtype=float),
        "dns": (svc == "dns").astype(int),
        "local": (svc == "local_discovery").astype(int),
        "udp": (frame["protocol"].to_numpy() == 17).astype(int),
    })
    keys = ["network", "src_ip", "window_start"]
    g = work.groupby(keys, sort=True)
    windows = g.agg(
        flows=("bytes", "size"), distinct_dst_ports=("dst_port", "nunique"),
        distinct_dst_hosts=("dst_ip", "nunique"), bytes_total=("bytes", "sum"),
        packets_total=("packets", "sum"), mean_duration_s=("duration_s", "mean"),
        dns_flows=("dns", "sum"), local_discovery_flows=("local", "sum"), udp_share=("udp", "mean"),
    ).reset_index()
    windows["mean_bytes_per_flow"] = windows["bytes_total"] / windows["flows"]

    # past-only novelty of destinations (lightweight communication-graph feature)
    for col, out in (("dst_ip", "new_dst_host_share"), ("dst_port", "new_dst_port_share")):
        first = work.groupby(["network", "src_ip", col])["window_start"].min().rename("first_window")
        pairs = work[keys + [col]].drop_duplicates().join(first, on=["network", "src_ip", col])
        pairs["is_new"] = pairs["window_start"] == pairs["first_window"]
        share = pairs.groupby(keys)["is_new"].mean().rename(out)
        windows = windows.join(share, on=keys)
    # the very first window of a host has nothing before it: every destination is
    # "new" by construction, which says nothing about behaviour -> mark as 0
    first_win = windows.groupby(["network", "src_ip"])["window_start"].transform("min")
    windows.loc[windows["window_start"] == first_win, GRAPH_FEATURES] = 0.0

    windows["window_id"] = np.arange(len(windows))
    idx = work[keys].merge(windows[keys + ["window_id"]], on=keys, how="left")["window_id"].to_numpy()
    return windows, idx


def window_matrix(windows: pd.DataFrame, columns=WINDOW_FEATURES) -> np.ndarray:
    X = windows[list(columns)].to_numpy(dtype=float).clip(min=0)
    share = [i for i, c in enumerate(columns) if c.endswith("_share")]
    out = np.log1p(X)
    out[:, share] = X[:, share]        # shares are already in [0, 1]
    return out


# --------------------------------------------------------------------------- scorers
def _strata(groups, n):
    return np.full(n, "all", dtype=object) if groups is None else np.asarray(groups, dtype=object)


@dataclass
class _Stratified:
    """Fits one model per stratum (plus a global fallback)."""
    min_rows: int = 200
    models: dict = field(default_factory=dict)

    def _fit_one(self, X):  # pragma: no cover - abstract
        raise NotImplementedError

    def _score_one(self, model, X):  # pragma: no cover - abstract
        raise NotImplementedError

    def fit(self, X, groups=None):
        g = _strata(groups, len(X))
        self.models = {"__global__": self._fit_one(X)}
        for s in np.unique(g):
            if s != "all" and (g == s).sum() >= self.min_rows:
                self.models[s] = self._fit_one(X[g == s])
        return self

    def score(self, X, groups=None):
        g = _strata(groups, len(X))
        out = np.empty(len(X))
        for s in np.unique(g):
            k = g == s
            out[k] = self._score_one(self.models.get(s, self.models["__global__"]), X[k])
        return out


@dataclass
class RobustZ(_Stratified):
    """Median / MAD profile; score = max |robust z| over features."""
    floor: float = 0.05     # minimum scale on the log1p axis (MAD is 0 for constant features)

    def _fit_one(self, X):
        med = np.median(X, axis=0)
        mad = 1.4826 * np.median(np.abs(X - med), axis=0)
        return med, np.maximum(mad, self.floor)

    def zscores(self, X, groups=None):
        g = _strata(groups, len(X))
        Z = np.empty_like(X, dtype=float)
        for s in np.unique(g):
            k = g == s
            med, scale = self.models.get(s, self.models["__global__"])
            Z[k] = (X[k] - med) / scale
        return Z

    def _score_one(self, model, X):
        med, scale = model
        return np.max(np.abs((X - med) / scale), axis=1)


@dataclass
class QuantileTail(_Stratified):
    """Empirical two-sided tail probability per feature; score = -log10(min tail p)."""

    def _fit_one(self, X):
        return np.sort(X, axis=0)

    def _score_one(self, model, X):
        n = len(model)
        p = np.empty_like(X, dtype=float)
        for j in range(X.shape[1]):
            lo = np.searchsorted(model[:, j], X[:, j], side="right") / n
            hi = 1 - np.searchsorted(model[:, j], X[:, j], side="left") / n
            p[:, j] = np.minimum(lo, hi)
        return -np.log10(np.maximum(p.min(axis=1), 1.0 / (n + 1)))


@dataclass
class RobustCovariance(_Stratified):
    """Minimum Covariance Determinant on a subsample; score = Mahalanobis distance.

    Many NetFlow features are discrete with ties, which makes the MCD scatter singular;
    a tiny jitter (sd 0.01 on the log1p axis) is added to the FIT sample only.
    """
    max_rows: int = 20000

    def _fit_one(self, X):
        rng = np.random.default_rng(SEED)
        S = X[rng.choice(len(X), min(len(X), self.max_rows), replace=False)]
        S = S + rng.normal(0, 0.01, S.shape)
        return MinCovDet(random_state=SEED).fit(S)

    def _score_one(self, model, X):
        return np.sqrt(model.mahalanobis(X))


@dataclass
class IForest(_Stratified):
    n_estimators: int = 200

    def _fit_one(self, X):
        return IsolationForest(n_estimators=self.n_estimators, random_state=SEED, n_jobs=-1).fit(X)

    def _score_one(self, model, X):
        return -model.score_samples(X)


@dataclass
class LocalDensity(_Stratified):
    """Local Outlier Factor (novelty mode) on a subsample; score = -score_samples."""
    max_rows: int = 20000
    n_neighbors: int = 35

    def _fit_one(self, X):
        rng = np.random.default_rng(SEED)
        S = X[rng.choice(len(X), min(len(X), self.max_rows), replace=False)]
        S = S + rng.normal(0, 0.01, S.shape)     # ties make k-distances 0
        return LocalOutlierFactor(n_neighbors=self.n_neighbors, novelty=True, n_jobs=-1).fit(S)

    def _score_one(self, model, X):
        return -model.score_samples(X)


def iterative_trim(make, X, groups=None, rounds=3, trim=0.05):
    """Label-free iterative outlier removal: refit after dropping the top `trim` share.

    Returns (model, kept_mask_history). Dropped rows are NOT called attacks; they are
    only excluded from the estimate of "usual" behaviour.
    """
    keep = np.ones(len(X), dtype=bool)
    history = [keep.copy()]
    model = make().fit(X, groups)
    for _ in range(rounds):
        s = model.score(X, groups)
        kept = np.flatnonzero(keep)
        n_drop = int(round(trim * len(kept)))
        # exactly the top `trim` share of the rows still kept (stable order breaks ties)
        drop = kept[np.argsort(-s[kept], kind="stable")[:n_drop]]
        keep = keep.copy()
        keep[drop] = False
        history.append(keep.copy())
        model = make().fit(X[keep], None if groups is None else np.asarray(groups)[keep])
    return model, history


def explain_window(z_row: np.ndarray, columns=WINDOW_FEATURES, top: int = 3) -> list[dict]:
    """Top deviating features of one window as plain records (robust z, direction)."""
    order = np.argsort(-np.abs(z_row))[:top]
    return [{"feature": columns[i], "robust_z": round(float(z_row[i]), 2),
             "direction": "higher than usual" if z_row[i] > 0 else "lower than usual"} for i in order]
