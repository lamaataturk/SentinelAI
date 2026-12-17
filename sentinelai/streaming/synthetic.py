"""SYNTHETIC AIT-shaped flows for tests and for trying the live pipeline without the data set.

Nothing here comes from AIT. The records have the normalised flow columns of
sentinelai/data/features.py and imitate the AIT story in miniature: routine web, mail and
DNS traffic of a few dozen clients, then an outside host scans the web server, attacks it
over HTTP, and the web server leaks data over DNS (about 20 DNS flows of roughly 520 bytes
every 5 minutes). Results measured on it say how the code behaves, never how SentinelAI
performs on AIT.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

T0_MS = 1_642_464_000_000.0          # 2022-01-18 00:00:00 UTC (a made-up capture start)
ATTACKER = "172.17.130.196"
WEB = "10.0.1.20"
RESOLVER = "192.168.1.53"
ATTACK_LABELS = {"service_scan", "wpscan", "upload_rce_shell", "check_id", "data exfiltration"}


def synthetic_flows(hours: float = 6.0, clients: int = 30, seed: int = 7, network: str = "synth",
                    attack_at_h: float = 2.0) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    span = hours * 3600_000
    rows = []

    def add(t, src, dst, dport, proto, nbytes, pkts, dur_ms, label):
        rows.append((t, src, dst, int(dport), proto, int(nbytes), int(pkts), float(dur_ms), label))

    client_ips = [f"10.0.2.{i + 10}" for i in range(clients)]
    for ip in client_ips:                       # routine traffic, a few flows a minute per client
        n = rng.poisson(hours * 60 * rng.uniform(0.6, 1.6))
        for t in np.sort(rng.uniform(0, span, n)):
            kind = rng.random()
            if kind < 0.35:
                add(t, ip, RESOLVER, 53, "UDP", rng.integers(70, 260), 2, rng.uniform(5, 40), "DNS")
            elif kind < 0.85:
                add(t, ip, f"198.51.100.{rng.integers(1, 60)}", rng.choice([80, 443]), "TCP",
                    rng.integers(800, 90_000), rng.integers(6, 120), rng.uniform(50, 8000), "HTTPS")
            else:
                add(t, ip, "10.0.1.25", rng.choice([25, 993]), "TCP", rng.integers(1500, 20_000),
                    rng.integers(8, 40), rng.uniform(100, 3000), "mail")
    for t in np.arange(0, span, 60_000):        # the web server's own updates and lookups
        add(t + rng.uniform(0, 59_000), WEB, RESOLVER, 53, "UDP", rng.integers(80, 200), 2, 20, "DNS")
    a0 = attack_at_h * 3600_000
    for k, port in enumerate(rng.choice(np.arange(1, 10_000), 400, replace=False)):   # service scan
        add(a0 + k * 300 + rng.uniform(0, 200), ATTACKER, WEB, port, "TCP", 60, 1, 1, "service_scan")
    for k in range(120):                                                              # web attack
        label = "wpscan" if k < 80 else ("upload_rce_shell" if k < 90 else "check_id")
        add(a0 + 15 * 60_000 + k * 9_000, ATTACKER, WEB, 80, "TCP", rng.integers(900, 9000),
            rng.integers(6, 30), rng.uniform(100, 2000), label)
    exfil_start = a0 + 45 * 60_000
    for t in np.arange(exfil_start, min(span, exfil_start + 2.5 * 3600_000), 15_000):   # DNS exfiltration
        add(t + rng.uniform(0, 3000), WEB, RESOLVER, 53, "UDP", rng.integers(480, 560), 2, 30,
            "data exfiltration")

    rows.sort(key=lambda r: r[0])
    df = pd.DataFrame(rows, columns=["t", "src_ip", "dst_ip", "dst_port", "protocol_name", "bytes", "packets",
                                     "dur_ms", "label_raw"])
    start = T0_MS + df["t"].round(3)
    return pd.DataFrame({
        "flow_id": [f"f-{network}-synthetic-{i:07d}" for i in range(len(df))],
        "network": network, "source_file": "synthetic.csv", "protocol_name": df["protocol_name"],
        "start_ms": start, "end_ms": start + df["dur_ms"],
        "src_ip": df["src_ip"], "dst_ip": df["dst_ip"],
        "src_port": rng.integers(1024, 65535, len(df)).astype("int64"),
        "dst_port": df["dst_port"].astype("int64"),
        "bytes": df["bytes"].astype("int64"), "packets": df["packets"].astype("int64"),
        "label_raw": df["label_raw"],
    })


def synthetic_labels(flows: pd.DataFrame) -> pd.Series:
    """Evaluation / training only: 1 for the injected attack flows."""
    return flows["label_raw"].isin(ATTACK_LABELS).astype(int)


def train_synthetic_bundle(path, flows: pd.DataFrame | None = None, seed: int = 0, trees: int = 40):
    """A small Random Forest bundle trained on synthetic flows (tests and the no-data demo only)."""
    from sklearn.ensemble import RandomForestClassifier

    from sentinelai.data.features import compute_features
    from sentinelai.detection.data import FEATURE_COLUMNS
    from sentinelai.detection.rules import RULE_DEFINITIONS
    from sentinelai.detection.training import save_model_bundle

    flows = synthetic_flows(seed=seed + 100) if flows is None else flows
    table = compute_features(flows)
    y = synthetic_labels(flows).to_numpy()
    model = RandomForestClassifier(n_estimators=trees, max_depth=8, random_state=seed, n_jobs=1)
    model.fit(table[FEATURE_COLUMNS].astype(float), y)
    tuned = {r: float(d["threshold"]) for r, d in RULE_DEFINITIONS.items()}
    save_model_bundle(model, {"threshold": 0.5}, path, columns=FEATURE_COLUMNS, rule_thresholds=tuned)
    return path
