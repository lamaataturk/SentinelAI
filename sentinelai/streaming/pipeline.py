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
import logging
import time
from collections import deque

from sentinelai.platform.metadata import set_meta

log = logging.getLogger("sentinelai.pipeline")
RATE_WINDOW_S = 10.0


class LivePipeline:
    def __init__(self, replayer, detector, dispatcher, *, network: str = "", speed=None, status_every_s: float = 1.0,
                 on_batch=None, flow_store=None, context: dict | None = None):
        """flow_store: a LiveFlowStore that keeps every flow as it is handled (live capture).
        context: fixed facts about the run for the status record (interface, monitored address ...)."""
        self.replayer = replayer
        self.detector = detector
        self.dispatcher = dispatcher
        self.network = network
        self.speed = speed
        self.status_every_s = status_every_s
        self.on_batch = on_batch
        self.flow_store, self.context = flow_store, dict(context or {})
        self.flow_store_errors = 0
        self._recent: deque = deque()          # (time, flows) of the last RATE_WINDOW_S
        self.error = None
        self.db_path = detector.memory.db_path
        self.started_wall = None
        self.finished_wall = None
        self.max_replay_lag_s = 0.0
        self.detection_busy_s = 0.0

    def _store(self, action, *args) -> None:
        """Keeping the evidence must never stop the capture: a failed write is counted and shown."""
        if self.flow_store is None:
            return
        try:
            getattr(self.flow_store, action)(*args)
        except Exception:  # noqa: BLE001
            self.flow_store_errors += 1
            log.exception("could not store the captured flows")

    def _recent_rate(self, now: float) -> float:
        while self._recent and now - self._recent[0][0] > RATE_WINDOW_S:
            self._recent.popleft()
        span = min(RATE_WINDOW_S, max(1.0, now - (self.started_wall or now)))
        return round(sum(n for _, n in self._recent) / span, 2)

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
            "flows_per_s": round(self.detector.flows_seen / elapsed, 3) if elapsed > 0 else None,
            "flows_per_s_now": self._recent_rate(now) if state == "running" else 0.0,
            "max_replay_lag_s": round(self.max_replay_lag_s, 3),
            "dispatcher": dict(self.dispatcher.counts), "dispatcher_errors": len(self.dispatcher.errors),
            "dispatcher_last_error": self.dispatcher.errors[-1] if self.dispatcher.errors else None,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "heartbeat": now, "started": self.started_wall, "error": self.error,
            "capture": dict(getattr(self.replayer, "stats", None) or {}),
            "flow_store_errors": self.flow_store_errors, "context": self.context,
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
                flows = [e.flow for e in batch]
                self._store("add", flows, getattr(self.replayer, "answered", None))   # before an alert cites them
                result = self.detector.process(flows, ingest, [e.scheduled_wall for e in batch])
                self._recent.append((time.time(), len(batch)))
                self.detection_busy_s += time.perf_counter() - t
                self.max_replay_lag_s = max(self.max_replay_lag_s,
                                            max(e.emitted_wall - e.scheduled_wall for e in batch))
                if result.alerts:
                    self.dispatcher.notify()
                self._store("scored", flows, result.scores, result.flagged, result.hits,
                            result.scored_wall or time.time())
                if self.on_batch is not None:
                    self.on_batch(batch, result)
                if time.monotonic() - last_status >= self.status_every_s:
                    self._publish("running")
                    last_status = time.monotonic()
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"[:300]
            raise
        finally:
            self._publish("draining")
            self.dispatcher.stop()
            self.finished_wall = time.time()
            self._publish("failed" if self.error else "finished")
        return self.status("finished")
