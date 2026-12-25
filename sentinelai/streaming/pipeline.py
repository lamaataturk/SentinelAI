"""Live pipeline: replayed flows -> streaming Detection Agent -> event-driven agents.

    replay (FlowReplayer) --flow--> StreamingDetectionAgent --Alert--> shared memory
                                                                        | (notify)
                                    EventDispatcher thread <-------------+
                                      Investigation -> Response (+ containment) -> Reporting

The replay thread scores each flow as it arrives and writes its alert at once; the
dispatcher thread wakes on every alert and carries it through the other agents. A status
record (platform_meta key "live_status") is updated about once a second for the dashboard's
Live feed page.
"""
from __future__ import annotations

import json
import time

from sentinelai.platform.metadata import set_meta


class LivePipeline:
    def __init__(self, replayer, detector, dispatcher, *, network: str = "", speed=None, status_every_s: float = 1.0,
                 on_batch=None):
        self.replayer = replayer
        self.detector = detector
        self.dispatcher = dispatcher
        self.network = network
        self.speed = speed
        self.status_every_s = status_every_s
        self.on_batch = on_batch
        self.db_path = detector.memory.db_path
        self.started_wall = None
        self.finished_wall = None
        self.max_replay_lag_s = 0.0
        self.detection_busy_s = 0.0

    def status(self, state: str) -> dict:
        now = time.time()
        clock = self.replayer.replay_clock(now)
        elapsed = (now - self.started_wall) if self.started_wall else 0.0
        return {
            "state": state, "network": self.network,
            "speed": self.speed if self.speed is not None else "max",
            "flows_total": len(self.replayer), "flows_processed": self.detector.flows_seen,
            "alerts_written": self.detector.alerts_written,
            "threshold_changes": self.detector.threshold_changes,
            "replay_clock": (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(clock)) if clock else None),
            "first_event": (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.replayer.first_event_ts))
                            if self.replayer.first_event_ts else None),
            "last_event": (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.replayer.last_event_ts))
                           if self.replayer.last_event_ts else None),
            "elapsed_s": round(elapsed, 1),
            "flows_per_s": round(self.detector.flows_seen / elapsed, 1) if elapsed > 0 else None,
            "max_replay_lag_s": round(self.max_replay_lag_s, 3),
            "dispatcher": dict(self.dispatcher.counts), "dispatcher_errors": len(self.dispatcher.errors),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "source_kind": getattr(self.replayer, "kind", "replay"),
            "note": getattr(self.replayer, "note",
                            "Replay of recorded AIT Netflow records as a live stream (not live packet capture)."),
        }

    def _publish(self, state: str) -> None:
        set_meta(self.db_path, "live_status", json.dumps(self.status(state)))

    def run(self) -> dict:
        self.started_wall = time.time()
        self.dispatcher.start()
        self._publish("running")
        last_status = time.monotonic()
        try:
            for batch in self.replayer.batches():
                if not batch:                    # live capture: nothing finished yet, keep the status fresh
                    if time.monotonic() - last_status >= self.status_every_s:
                        self._publish("running")
                        last_status = time.monotonic()
                    continue
                t = time.perf_counter()
                ingest = [e.emitted_wall for e in batch]
                result = self.detector.process([e.flow for e in batch], ingest, [e.scheduled_wall for e in batch])
                self.detection_busy_s += time.perf_counter() - t
                self.max_replay_lag_s = max(self.max_replay_lag_s,
                                            max(e.emitted_wall - e.scheduled_wall for e in batch))
                if result.alerts:
                    self.dispatcher.notify()
                if self.on_batch is not None:
                    self.on_batch(batch, result)
                if time.monotonic() - last_status >= self.status_every_s:
                    self._publish("running")
                    last_status = time.monotonic()
        finally:
            self._publish("draining")
            self.dispatcher.stop()
            self.finished_wall = time.time()
            self._publish("finished")
        return self.status("finished")
