"""Attack Simulation Lab: SYNTHETIC NetFlow records for three controlled scenarios.

Only raw flow records are generated (the normalised columns of sentinelai/data/features.py:
flow_id, network, start/end time, IPs, ports, bytes, packets, protocol). Nothing here writes a
label, an alert, a score, a severity, an ATT&CK technique or a response: the existing feature
pipeline, Random Forest, rules and agents decide all of that.

Every record is SYNTHETIC: network "lab", flow IDs "f-lab-synthetic-<run>-<n>", and only
private addresses (10.77.<run>.x) that belong to no real device. No packet is ever sent.

Scenarios (each also contains a background of ordinary client traffic):
* normal    ordinary web, mail and DNS traffic of a few clients
* port_scan one internal host connects to ~200 different TCP ports of one server in ~80 s
* dns       one host sends ~120 unusually large DNS queries to the resolver within ~3 minutes
"""
from __future__ import annotations

import numpy as np
import pandas as pd

NETWORK = "lab"
SOURCE_LABEL = "SYNTHETIC (Attack Simulation Lab generator, not captured traffic)"
SPAN_MS = 240_000                      # each run covers 4 minutes of event time

SCENARIOS = {
    "normal": {"title": "Normal network traffic",
               "description": "Ordinary web, mail and DNS traffic of 20 clients for 4 minutes."},
    "port_scan": {"title": "Port-scanning behaviour",
                  "description": "Normal traffic plus one internal host probing about 200 TCP ports "
                                 "of one server (single-packet connection attempts)."},
    "dns": {"title": "Unusual DNS behaviour",
            "description": "Normal traffic plus one host sending about 120 large DNS queries "
                           "(480-900 bytes each) to the resolver in 3 minutes."},
}


def _subnet(run_number: int) -> str:
    """Private addresses unique to one run, so each run is its own small network segment."""
    return f"10.77.{(run_number % 250) + 1}"


def generate_flows(scenario: str, run_number: int, start_ms: float, seed: int | None = None) -> pd.DataFrame:
    """Flow records for one scenario run, in start-time order, starting at start_ms (epoch ms)."""
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; choose one of {sorted(SCENARIOS)}")
    rng = np.random.default_rng(seed)
    net = _subnet(run_number)
    resolver, web, mail = f"{net}.53", f"{net}.5", f"{net}.25"
    clients = [f"{net}.{i}" for i in range(100, 120)]
    rows: list[tuple] = []

    def add(t, src, dst, dport, proto, nbytes, packets, dur_ms):
        rows.append((start_ms + float(t), src, dst, int(dport), proto, int(nbytes), int(packets), float(dur_ms)))

    for _ in range(300):                                   # background: ordinary traffic
        t, client = rng.uniform(0, SPAN_MS), clients[rng.integers(len(clients))]
        kind = rng.random()
        if kind < 0.3:
            add(t, client, resolver, 53, "UDP", rng.integers(70, 200), 2, rng.uniform(1, 30))
        elif kind < 0.9:
            add(t, client, web, rng.choice([80, 443]), "TCP", rng.integers(2_000, 80_000),
                rng.integers(10, 90), rng.uniform(200, 6_000))
        else:
            add(t, client, mail, 993, "TCP", rng.integers(2_000, 20_000), rng.integers(10, 40),
                rng.uniform(300, 3_000))

    if scenario == "port_scan":
        scanner = f"{net}.66"
        ports = rng.choice(np.arange(1, 5_000), 200, replace=False)
        for k, port in enumerate(ports):
            add(5_000 + k * 400 + rng.uniform(0, 100), scanner, web, port, "TCP", 60, 1, 1)
    elif scenario == "dns":
        host = f"{net}.131"
        for k in range(120):
            add(5_000 + k * 1_500 + rng.uniform(0, 300), host, resolver, 53, "UDP",
                rng.integers(480, 900), 2, rng.uniform(1, 20))

    rows.sort(key=lambda r: r[0])
    df = pd.DataFrame(rows, columns=["start_ms", "src_ip", "dst_ip", "dst_port", "protocol_name",
                                     "bytes", "packets", "dur_ms"])
    return pd.DataFrame({
        "flow_id": [f"f-{NETWORK}-synthetic-{run_number:04d}-{i:05d}" for i in range(len(df))],
        "network": NETWORK,
        "start_ms": df["start_ms"].round(3),
        "end_ms": (df["start_ms"] + df["dur_ms"]).round(3),
        "src_ip": df["src_ip"], "dst_ip": df["dst_ip"],
        "src_port": rng.integers(1024, 65535, len(df)).astype("int64"),
        "dst_port": df["dst_port"].astype("int64"),
        "bytes": df["bytes"].astype("int64"), "packets": df["packets"].astype("int64"),
        "protocol_name": df["protocol_name"],
    })
