"""Host-window behavioural profiles and a label-free anomaly model over them (experiment).

Why (docs/research/advanced_ml_experiment_plan.md): the flow-level Isolation Forest is fitted
on training networks where 28% of flows are attacks, so it learns scans and exfiltration as
normal (recall 0.37; DNS exfiltration 0.00). Attacks produce many flows but come from few
hosts: only 5.5% / 8% of 15-minute source-host windows on the training networks contain an
attack. This module changes only the unit of analysis, from one flow to one source host's
behaviour in a window; the model family, preprocessing and threshold policy stay those of the
flow experiment.

Rules kept from the investigation anomaly experiment:
* fit() takes no labels; validation labels are used only to choose one threshold, offline.
* label columns are refused by profile building, so runtime scoring cannot see them.
* the host address is a grouping key only, never a model input (it identifies a network).
* outputs are behavioural findings, never ATT&CK techniques, stages or severity.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from sentinelai.contracts.features import LABEL_COLUMNS

WINDOW = "15min"
PROFILE_FEATURES = [
    "flows",                 # flows the host started in the window
    "distinct_dst_hosts",
    "distinct_dst_ports",
    "top_dst_share",         # share of flows to its most contacted destination
    "dns_share",             # share of flows to port 53
    "dns_mean_bytes",        # mean bytes of its DNS flows (0 if none)
    "mean_bytes",
    "std_log_bytes",
    "mean_packets",
    "mean_duration_s",
    "udp_share",
    "single_packet_share",   # share of one-packet flows (probes)
    "interarrival_cv",       # coefficient of variation of gaps between flow starts (regularity)
]
REQUIRED = ["src_ip", "dst_ip", "dst_port", "start_time", "bytes", "packets", "duration_s", "protocol"]
MODEL_PARAMETERS = {"n_estimators": 100, "max_samples": 256, "contamination": "auto", "random_state": 42,
                    "n_jobs": -1}


def host_window_profiles(flows: pd.DataFrame, window: str = WINDOW) -> pd.DataFrame:
    """One row per (network, src_ip, window): behaviour computed from that window's flows only.

    Label columns are refused: profiles feed runtime scoring and must never carry ground truth.
    """
    leaked = [c for c in flows.columns if c in LABEL_COLUMNS]
    if leaked:
        raise ValueError(f"profile input must not contain label columns: {leaked}")
    missing = [c for c in REQUIRED if c not in flows.columns]
    if missing:
        raise ValueError(f"missing flow columns: {missing}")
    df = flows[REQUIRED + [c for c in ("network", "flow_id") if c in flows.columns]].copy()
    if "network" not in df.columns:
        df["network"] = "unknown"
    for c in ("bytes", "packets", "duration_s", "dst_port", "protocol"):
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df = df.dropna(subset=["bytes", "packets", "duration_s", "dst_port", "protocol", "start_time"])
    df = df[(df["bytes"] >= 0) & (df["packets"] >= 0) & (df["duration_s"] >= 0)]
    df["time"] = pd.to_datetime(df["start_time"], utc=True, format="ISO8601", errors="coerce")
    df = df.dropna(subset=["time"]).sort_values(["network", "src_ip", "time"], kind="stable")
    df["window"] = df["time"].dt.floor(window)
    df["is_dns"] = (df["dst_port"] == 53).astype(float)
    df["is_udp"] = (df["protocol"] == 17).astype(float)
    df["one_packet"] = (df["packets"] <= 1).astype(float)
    df["log_bytes"] = np.log1p(df["bytes"])
    df["dns_bytes"] = df["bytes"].where(df["is_dns"] == 1)
    df["gap"] = df.groupby(["network", "src_ip", "window"])["time"].diff().dt.total_seconds()
    keys = ["network", "src_ip", "window"]
    g = df.groupby(keys, sort=False)
    out = g.agg(flows=("bytes", "size"), distinct_dst_hosts=("dst_ip", "nunique"),
                distinct_dst_ports=("dst_port", "nunique"), dns_share=("is_dns", "mean"),
                dns_mean_bytes=("dns_bytes", "mean"), mean_bytes=("bytes", "mean"),
                std_log_bytes=("log_bytes", "std"), mean_packets=("packets", "mean"),
                mean_duration_s=("duration_s", "mean"), udp_share=("is_udp", "mean"),
                single_packet_share=("one_packet", "mean"), gap_mean=("gap", "mean"), gap_std=("gap", "std"),
                first_seen=("time", "min"), last_seen=("time", "max"))
    top = df.groupby(keys + ["dst_ip"], sort=False).size().groupby(level=[0, 1, 2]).max()
    out["top_dst_share"] = top.reindex(out.index).to_numpy() / out["flows"].to_numpy()
    out["interarrival_cv"] = (out["gap_std"] / out["gap_mean"]).replace([np.inf, -np.inf], np.nan)
    out = out.drop(columns=["gap_mean", "gap_std"]).fillna({"dns_mean_bytes": 0.0, "std_log_bytes": 0.0,
                                                            "interarrival_cv": 0.0})
    if "flow_id" in df.columns:
        out["flow_ids"] = g["flow_id"].agg(list)
    return out.reset_index()


class HostBehaviourModel:
    """Log-transform and robust-scale host-window profiles, then fit an Isolation Forest."""

    def __init__(self, *, parameters=None, window: str = WINDOW):
        self.parameters = dict(MODEL_PARAMETERS if parameters is None else parameters)
        self.window = window
        self.scaler = RobustScaler(quantile_range=(25.0, 75.0))
        self.model = IsolationForest(**self.parameters)
        self.threshold = None
        self.validation_scores = None
        self.training_networks: tuple = ()
        self.training_median = None

    @staticmethod
    def _matrix(profiles: pd.DataFrame) -> np.ndarray:
        missing = [c for c in PROFILE_FEATURES if c not in profiles.columns]
        if missing:
            raise ValueError(f"missing profile features: {missing}")
        x = profiles[PROFILE_FEATURES].to_numpy(dtype=float)
        if not np.isfinite(x).all() or (x < 0).any():
            raise ValueError("profile features must be finite and nonnegative")
        return np.log1p(x)

    def fit(self, profiles: pd.DataFrame, *, networks) -> "HostBehaviourModel":
        """Fit without labels on the configured training networks only."""
        networks = tuple(sorted(set(map(str, networks))))
        if not networks:
            raise ValueError("training network names are required")
        if set(profiles["network"].astype(str)) - set(networks):
            raise ValueError("profiles contain networks outside the training networks")
        x = self._matrix(profiles)
        self.scaler.fit(x)
        self.model.fit(self.scaler.transform(x))
        self.training_networks = networks
        self.training_median = dict(zip(PROFILE_FEATURES, np.median(profiles[PROFILE_FEATURES].to_numpy(float), axis=0)))
        return self

    def anomaly_scores(self, profiles: pd.DataFrame) -> np.ndarray:
        return -self.model.score_samples(self.scaler.transform(self._matrix(profiles)))

    def fit_validation_threshold(self, profiles: pd.DataFrame, labels, *, quantiles=None) -> dict:
        """One cutoff on the validation network (labels offline): best F1, then precision, then higher."""
        scores = self.anomaly_scores(profiles)
        y = np.asarray(labels, dtype=np.int8)
        if len(y) != len(scores) or not set(np.unique(y)) <= {0, 1}:
            raise ValueError("validation labels must align with the profiles and be binary")
        qs = np.linspace(0.50, 0.9995, 500) if quantiles is None else np.asarray(quantiles)
        best = None
        for t in np.unique(np.quantile(scores, qs)):
            p = scores >= t
            tp, fp, fn = int((p & (y == 1)).sum()), int((p & (y == 0)).sum()), int((~p & (y == 1)).sum())
            prec = tp / (tp + fp) if tp + fp else 0.0
            rec = tp / (tp + fn) if tp + fn else 0.0
            f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
            key = (f1, prec, float(t))
            if best is None or key > best[0]:
                best = (key, {"threshold": float(t), "f1": f1, "precision": prec, "recall": rec})
        self.threshold = best[1]["threshold"]
        self.validation_scores = np.sort(scores)
        return best[1]

    def percentile(self, scores) -> np.ndarray:
        if self.validation_scores is None:
            raise ValueError("model has no validation calibration")
        return np.searchsorted(self.validation_scores, scores, side="right") / len(self.validation_scores)

    def explain(self, profile_row: pd.Series, top: int = 3) -> list[dict]:
        """The profile features furthest from the training median (robust units). Not causation."""
        x = self.scaler.transform(np.log1p(profile_row[PROFILE_FEATURES].to_numpy(float).reshape(1, -1)))[0]
        order = np.argsort(-np.abs(x))[:top]
        return [{"feature": PROFILE_FEATURES[i], "value": float(profile_row[PROFILE_FEATURES[i]]),
                 "training_median": float(self.training_median[PROFILE_FEATURES[i]]),
                 "robust_deviation": float(x[i]), "direction": "above" if x[i] > 0 else "below"} for i in order]

    def bundle(self, *, experiment_config: dict) -> dict:
        if self.threshold is None:
            raise ValueError("choose a validation threshold before saving")
        return {"kind": "host_behaviour_iforest", "parameters": self.parameters, "window": self.window,
                "features": PROFILE_FEATURES, "scaler": self.scaler, "model": self.model,
                "threshold": self.threshold, "validation_scores": self.validation_scores,
                "training_networks": self.training_networks, "training_median": self.training_median,
                "experiment_config": experiment_config}

    @classmethod
    def load(cls, path) -> "HostBehaviourModel":
        b = joblib.load(path)
        if b.get("kind") != "host_behaviour_iforest" or b.get("features") != PROFILE_FEATURES:
            raise ValueError("not a host behaviour bundle for these profile features")
        m = cls(parameters=b["parameters"], window=b["window"])
        m.scaler, m.model, m.threshold = b["scaler"], b["model"], b["threshold"]
        m.validation_scores, m.training_networks = b["validation_scores"], tuple(b["training_networks"])
        m.training_median = b["training_median"]
        return m


def bundle_sha256(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def group_signals(signals: list[dict], window_minutes: int = 15, sustained_min: int = 5) -> list[dict]:
    """Group flow-level anomaly signals into behavioural findings.

    A finding = same incident version, source host, target service and time bucket. Every
    unique evidence reference is retained. The historical `pattern` value 'sustained' means
    five or more flows inside one bucket; cross-bucket persistence is reported separately.
    Model output only: findings carry no technique, stage, severity, or attack classification.
    """
    services = {53: "DNS", 80: "HTTP", 443: "HTTPS", 22: "SSH", 25: "SMTP", 587: "SMTP", 5353: "mDNS",
                67: "DHCP", 68: "DHCP", 137: "NetBIOS", 138: "NetBIOS", 123: "NTP", 1194: "OpenVPN"}
    groups: dict[tuple, dict] = {}
    for s in signals:
        t = pd.Timestamp(s["observed_at"])
        window = t.floor(f"{window_minutes}min")
        port = s.get("dst_port")
        svc = services.get(int(port), "other") if port is not None else "unknown"
        version = int(s.get("incident_version", 0))
        key = (s["incident_id"], version, s.get("src_ip") or "unknown", svc, window)
        f = groups.setdefault(key, {"incident_id": key[0], "incident_version": version,
                                    "src_ip": key[2], "service": svc,
                                    "window_start": window.isoformat().replace("+00:00", "Z"),
                                    "signals": 0, "destinations": set(), "evidence_refs": [],
                                    "destination_ports": set(), "protocols": set(), "alert_refs": set(),
                                    "model_ids": set(), "source_ids": set(), "telemetry_origins": set(),
                                    "verification_statuses": set(), "correlation_statuses": set(),
                                    "first_seen": s["observed_at"], "last_seen": s["observed_at"],
                                    "max_score": s["anomaly_score"], "deviations": Counter(), "_seen": set()})
        if port is not None:
            f["destination_ports"].add(int(port))
        if s.get("protocol") is not None:
            f["protocols"].add(str(s["protocol"]))
        for field, output in (("matched_alert_id", "alert_refs"), ("model_id", "model_ids"),
                              ("source_id", "source_ids"), ("telemetry_origin", "telemetry_origins"),
                              ("telemetry_verification", "verification_statuses"),
                              ("correlation_status", "correlation_statuses")):
            if s.get(field):
                f[output].add(str(s[field]))
        if s["evidence_ref"] in f["_seen"]:      # the same signal twice is one observation
            continue
        f["_seen"].add(s["evidence_ref"])
        f["signals"] += 1
        if s.get("dst_ip"):
            f["destinations"].add(s["dst_ip"])
        f["evidence_refs"].append(s["evidence_ref"])
        f["first_seen"] = min(f["first_seen"], s["observed_at"])
        f["last_seen"] = max(f["last_seen"], s["observed_at"])
        f["max_score"] = max(f["max_score"], s["anomaly_score"])
        for d in (s.get("feature_deviations") or []):
            f["deviations"][d["feature"]] += 1
    out = []
    for f in groups.values():
        del f["_seen"]
        f["destinations"] = sorted(f["destinations"])
        for field in ("destination_ports", "protocols", "alert_refs", "model_ids", "source_ids",
                      "telemetry_origins", "verification_statuses", "correlation_statuses"):
            f[field] = sorted(f[field])
        f["dominant_deviation"] = f.pop("deviations").most_common(1)[0][0] if f["signals"] else None
        f["pattern"] = "sustained" if f["signals"] >= sustained_min else ("isolated" if f["signals"] == 1 else "repeated")
        f["pattern_basis"] = "flow_count_within_time_bucket"
        f["detection_overlap"] = "direct_alert_match" if f["alert_refs"] else "no_direct_alert_match"
        f["classification"] = ("anomaly_overlaps_alert" if f["alert_refs"] else
                                "incident_correlated_without_direct_alert_match")
        f["observation_class"] = "model_generated_statistical_deviation"
        f["investigation_status"] = "unreviewed"
        f["what_happened"] = (f"{f['signals']} anomalous NetFlow records from {f['src_ip']} to service {f['service']} "
                              f"across {len(f['destinations'])} observed destination(s) in this time bucket.")
        f["why_unusual"] = (f"The model's most represented top-three feature deviation was "
                            f"{f['dominant_deviation'] or 'unavailable'}; maximum anomaly score "
                            f"was {f['max_score']:.4f}.")
        f["next_step"] = ("Inspect the linked alert and cited flows." if f["alert_refs"] else
                          "Inspect the cited flows and determine whether another alert explains this behavior.")
        f["uncertainty"] = ("Anomaly score is not a probability or proof of attack; absence of a direct alert match "
                            "does not establish novel malicious activity.")
        f["support"] = "anomaly_only"
        f["inference_use"] = "no_attack_mapping"
        out.append(f)
    # Recurrence across adjacent buckets is separate from the number of flows in one bucket.
    series: dict[tuple, list[dict]] = {}
    for finding in out:
        series.setdefault((finding["incident_id"], finding["incident_version"],
                           finding["src_ip"], finding["service"]), []).append(finding)
    for items in series.values():
        items.sort(key=lambda f: f["window_start"])
        episodes: list[list[dict]] = []
        for finding in items:
            start = pd.Timestamp(finding["window_start"])
            if not episodes or start - pd.Timestamp(episodes[-1][-1]["window_start"]) > pd.Timedelta(minutes=window_minutes):
                episodes.append([])
            episodes[-1].append(finding)
        for episode in episodes:
            episode_start, episode_end = episode[0]["window_start"], episode[-1]["window_start"]
            digest = hashlib.sha256("|".join((episode[0]["incident_id"], str(episode[0]["incident_version"]),
                                                episode[0]["src_ip"], episode[0]["service"], episode_start)).encode()).hexdigest()[:20]
            for finding in episode:
                finding["episode_id"] = f"episode-{digest}"
                finding["finding_id"] = f"finding-{digest}-{finding['window_start']}"
                finding["episode_start"] = episode_start
                finding["episode_end"] = episode_end
                finding["adjacent_windows"] = len(episode)
                finding["temporal_persistence"] = "multiple_adjacent_windows" if len(episode) > 1 else "single_window"
    return sorted(out, key=lambda f: (f["incident_id"], f["first_seen"], f["finding_id"]))
