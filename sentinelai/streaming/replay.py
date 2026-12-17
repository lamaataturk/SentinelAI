"""Replay recorded AIT Netflow records as a live stream.

The AIT data set holds Netflow (Tstat) records, one per finished connection, not raw
packets. Nothing here captures traffic: FlowReplayer takes the recorded flow records and
emits them one at a time in start-time order, each with its event timestamp, at real
speed (speed=1) or faster (speed=60 replays one hour of capture in one minute). With
speed=None it emits as fast as the pipeline can take them (no timing, for tests).

Two sources, both yielding the normalised flow table of sentinelai/data/features.py
(the input of FlowFeatureExtractor):

* the original archive data/raw/ait/downloads/<network>_netflows.zip (exact record
  times; the same reader as scripts/build_features.py, invalid-time records left out),
* Habiba's feature file data/processed/features_<network>.csv.gz, when the archive is
  not available. Its start/end times are rounded to the millisecond, so a few window
  features of flows that started within the same millisecond can differ from the
  file; the live run counts and reports those differences instead of hiding them.

Timing model: a flow is emitted when the replay clock reaches its START time, because the
5-minute window features are defined in start-time order. A real Netflow exporter only
sends a record when the flow ends (or at its active timeout), so in a real deployment the
end-to-end latency adds the flow's duration or the exporter timeout on top of what the
replay measures.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from sentinelai.data.features import read_network_zip

PROTOCOL_NAME = {6: "TCP", 17: "UDP"}
FLOW_COLUMNS = ["flow_id", "network", "start_ms", "end_ms", "src_ip", "dst_ip", "src_port", "dst_port",
                "bytes", "packets", "protocol_name"]


@dataclass
class ReplayEvent:
    flow: dict                 # one normalised flow record (FLOW_COLUMNS)
    event_ts: float            # flow start, seconds since the epoch (event time)
    scheduled_wall: float      # wall clock (time.time()) at which the replay clock reached event_ts
    emitted_wall: float        # wall clock at which the record was handed to the pipeline


def flows_from_feature_table(table: pd.DataFrame) -> pd.DataFrame:
    """Feature-contract rows -> normalised flow records (the inputs the feature code reads)."""
    start = pd.to_datetime(table["start_time"], utc=True, format="mixed")
    end = pd.to_datetime(table["end_time"], utc=True, format="mixed")
    # whole milliseconds as integers first: dividing nanoseconds as floats loses precision
    to_ms = lambda s: s.dt.as_unit("ms").astype("int64")
    flows = pd.DataFrame({
        "flow_id": table["flow_id"].astype(str),
        "network": table["network"].astype(str),
        "start_ms": to_ms(start).astype("float64"),
        "end_ms": to_ms(end).astype("float64"),
        "src_ip": table["src_ip"].astype(str),
        "dst_ip": table["dst_ip"].astype(str),
        "src_port": table["src_port"].astype("int64"),
        "dst_port": table["dst_port"].astype("int64"),
        "bytes": table["bytes"].astype("int64"),
        "packets": table["packets"].astype("int64"),
        "protocol_name": table["protocol"].map(PROTOCOL_NAME),
    })
    if flows["protocol_name"].isna().any():
        raise ValueError("feature table has protocols other than 6 (TCP) and 17 (UDP)")
    return flows


def load_network_flows(network: str, data_dir: Path | str = "data", source: str = "auto") -> tuple[pd.DataFrame, str]:
    """(normalised flows, description of the source) for one AIT network.

    source: "zip" (data_dir/raw/ait/downloads/<network>_netflows.zip), "features"
    (data_dir/processed/features_<network>.csv.gz) or "auto" (zip first).
    """
    data_dir = Path(data_dir)
    zip_path = data_dir / "raw" / "ait" / "downloads" / f"{network}_netflows.zip"
    feature_path = data_dir / "processed" / f"features_{network}.csv.gz"
    if source in ("auto", "zip") and zip_path.is_file():
        read = read_network_zip(zip_path, network, keep_bad_times=True)
        flows = read[~read["bad_time"]].drop(columns="bad_time").reset_index(drop=True)
        return flows[FLOW_COLUMNS + ["label_raw"]], f"archive {zip_path}"
    if source in ("auto", "features") and feature_path.is_file():
        table = pd.read_csv(feature_path)
        flows = flows_from_feature_table(table)
        return flows, f"feature file {feature_path}"
    raise FileNotFoundError(f"no flow records for {network}: looked for {zip_path} and {feature_path}")


def replay_order(flows: pd.DataFrame) -> pd.DataFrame:
    """Start-time order, ties broken by flow_id: the order the batch feature build uses."""
    return flows.sort_values(["start_ms", "flow_id"], kind="mergesort").reset_index(drop=True)


class FlowReplayer:
    """Emit recorded flows in start-time order at real speed or a speed-up.

    speed: 1.0 = real time, 60.0 = one hour per minute, None = no waiting.
    start / end: optional event-time window (ISO 8601 or anything pandas parses).
    max_batch: when the pipeline falls behind, the flows that are already due are handed
        over together (at most this many); each keeps its own scheduled time, so the lag
        is measured, not hidden.
    """

    def __init__(self, flows: pd.DataFrame, speed: float | None = 60.0, start=None, end=None,
                 max_flows: int | None = None, max_batch: int = 256, clock=time.time, sleep=time.sleep):
        if speed is not None and speed <= 0:
            raise ValueError("speed must be positive (or None for no waiting)")
        flows = replay_order(flows[FLOW_COLUMNS])
        if start is not None:
            flows = flows[flows["start_ms"] >= pd.Timestamp(start).timestamp() * 1000]
        if end is not None:
            flows = flows[flows["start_ms"] < pd.Timestamp(end).timestamp() * 1000]
        if max_flows is not None:
            flows = flows.iloc[: int(max_flows)]
        self.flows = flows.reset_index(drop=True)
        self.speed = speed
        self.max_batch = int(max_batch)
        self.clock, self.sleep = clock, sleep
        self.emitted = 0
        self.first_event_ts = float(self.flows["start_ms"].iloc[0]) / 1000 if len(self.flows) else None
        self.last_event_ts = float(self.flows["start_ms"].iloc[-1]) / 1000 if len(self.flows) else None
        self.started_wall = None

    def __len__(self) -> int:
        return len(self.flows)

    def replay_clock(self, wall: float | None = None) -> float | None:
        """Event time the replay clock shows at a wall time."""
        if self.started_wall is None or self.first_event_ts is None:
            return None
        wall = self.clock() if wall is None else wall
        if self.speed is None:
            return self.last_emitted_ts
        return self.first_event_ts + (wall - self.started_wall) * self.speed

    def batches(self):
        """Yield lists of ReplayEvents; usually one flow each, more when the pipeline lags."""
        n = len(self.flows)
        if n == 0:
            return
        cols = {c: self.flows[c].to_numpy() for c in FLOW_COLUMNS}
        event_ts = cols["start_ms"].astype("float64") / 1000.0
        self.started_wall = self.clock()
        self.last_emitted_ts = None
        if self.speed is None:
            scheduled = np.full(n, self.started_wall)
        else:
            scheduled = self.started_wall + (event_ts - event_ts[0]) / self.speed
        i = 0
        while i < n:
            now = self.clock()
            if now < scheduled[i]:
                self.sleep(min(scheduled[i] - now, 0.25))
                continue
            j = i + 1
            while j < n and j - i < self.max_batch and scheduled[j] <= now:
                j += 1
            batch = [ReplayEvent({c: cols[c][k].item() if hasattr(cols[c][k], "item") else cols[c][k]
                                  for c in FLOW_COLUMNS},
                                 float(event_ts[k]), float(scheduled[k]), now)
                     for k in range(i, j)]
            self.emitted += len(batch)
            self.last_emitted_ts = float(event_ts[j - 1])
            i = j
            yield batch
