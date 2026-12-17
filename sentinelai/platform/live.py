"""Event-driven message dispatch for the live pipeline (14 Dec 2026).

The batch Orchestrator (orchestrator.py) reads every message of a type on each run_once().
In live mode that would mean re-reading the whole log after every flow. The
EventDispatcher instead keeps a cursor (the last SQLite rowid it has seen) and is woken
whenever a message is written; it then routes only the new messages, in the same way:

    Alert              -> Investigation Agent   (writes IncidentUpdates)
    IncidentUpdate     -> Response Agent        (writes an Assessment, then ContainmentActions)
    Assessment         -> a ReportRequest       (producer orchestrator, one per assessment)
    ReportRequest      -> Reporting Agent       (writes the report file)
    ContainmentAction  -> nothing to route (already applied to the simulated layer)

Messages an agent writes while handling one are picked up in the same wake-up, so an
alert can travel to a report without waiting for any batch. When messages arrive faster
than they are handled, the next wake-up takes everything that arrived meanwhile: the
Investigation Agent then re-investigates once for several alerts (its run() skips alerts
already covered), and a ReportRequest whose assessment is no longer the incident's latest
is marked superseded instead of producing a stale report (the Reporting Agent refuses those).

Reports are the expensive step (the Reporting Agent validates the whole database first), so
one incident gets at most one report per ``report_interval_s`` seconds of wall time; a
request inside that interval waits (only the newest one per incident is kept) and is
written as soon as the interval has passed, and every waiting one is written at stop().

Failures are logged, listed in ``errors`` and retried on the next wake-up (at most
``max_attempts`` times), so one bad message never stops the stream.

Analyst-reviewed evidence (sentinelai/platform/review_escalation.py) recorded while the replay
runs is picked up on the next wake-up (at most 0.5 s): the network is re-investigated, and the
new incident version flows through Response, containment and Reporting like any other.
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from uuid import NAMESPACE_URL, uuid5

from sentinelai.contracts.messages import SCHEMA_VERSION

log = logging.getLogger("sentinelai.live")

# Downstream first: an IncidentUpdate is assessed (and reported) before the alerts that
# arrived with it are investigated, otherwise a busy stream would keep producing a newer
# version before the Response Agent ever sees the latest one.
ROUTE_ORDER = ("IncidentUpdate", "Assessment", "ContainmentAction", "ReportRequest", "Alert")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class EventDispatcher:
    def __init__(self, memory, investigation_agent, response_agent, reporting_agent, *, timing=None,
                 reports: str = "latest", max_attempts: int = 3, report_interval_s: float = 30.0):
        if reports not in ("latest", "none"):
            raise ValueError("reports must be 'latest' or 'none'")
        self.memory = memory
        self.investigation_agent = investigation_agent
        self.response_agent = response_agent
        self.reporting_agent = reporting_agent
        self.timing = timing
        self.reports = reports
        self.max_attempts = max_attempts
        self.report_interval_s = float(report_interval_s)
        self.waiting_reports: dict[str, dict] = {}
        self._handled_requests: set[str] = set()
        self._last_report: dict[str, float] = {}
        self.cursor = 0
        self._reviews_seen = None          # analyst-reviewed observations already investigated
        self.retry: dict[str, tuple[dict, int]] = {}
        self.counts = {t: 0 for t in ROUTE_ORDER} | {"reports_written": 0, "reports_superseded": 0,
                                                    "wakeups": 0, "given_up": 0}
        self.errors: list[dict] = []
        self.busy_s = 0.0
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None

    # ------------------------------------------------------------------ routing
    def _report_request(self, assessment: dict) -> None:
        """Write the ReportRequest and hand it to the Reporting Agent at once (while the
        assessment is still the incident's latest), instead of on the next read."""
        request_id = f"repreq-{uuid5(NAMESPACE_URL, 'sentinelai:report:' + assessment['message_id']).hex}"
        if self.memory.get(request_id) is not None:
            return
        request = {
            "message_id": request_id, "message_type": "ReportRequest", "schema_version": SCHEMA_VERSION,
            "created_at": _now(), "producer": "orchestrator",
            "evidence_refs": [f"incident:{assessment['incident_id']}", f"assessment:{assessment['message_id']}"],
            "incident_id": assessment["incident_id"], "assessment_id": assessment["message_id"],
            "requested_by_reason": "New assessment (live)", "format": "markdown",
        }
        self.memory.write(request)
        self._handled_requests.add(request_id)
        self._report(request)

    def _report(self, request: dict, force: bool = False) -> None:
        if self.reports == "none" or self.reporting_agent is None:
            return
        incident_id = request["incident_id"]
        if not force and time.monotonic() - self._last_report.get(incident_id, -1e18) < self.report_interval_s:
            if incident_id in self.waiting_reports:
                self.counts["reports_superseded"] += 1
            self.waiting_reports[incident_id] = request
            return
        self.waiting_reports.pop(incident_id, None)
        assessment = self.memory.get(request["assessment_id"])
        latest = self.memory.latest_incident(request["incident_id"])
        if assessment is None or latest is None or assessment["incident_version"] != latest["version"]:
            self.counts["reports_superseded"] += 1
            return
        self.reporting_agent.run(request, self.memory)
        self._last_report[incident_id] = time.monotonic()
        self.counts["reports_written"] += 1
        if self.timing is not None:
            self.timing.record_report(request["message_id"], request["incident_id"])

    def _handle(self, message: dict) -> None:
        kind = message["message_type"]
        if kind == "Alert" and self.investigation_agent is not None:
            self.investigation_agent.run(message, self.memory)
        elif kind == "IncidentUpdate" and self.response_agent is not None:
            assessment = self.response_agent.run(message, self.memory)
            if isinstance(assessment, dict):
                self._report_request(assessment)      # report while it is still the latest version
        elif kind == "Assessment":
            self._report_request(message)
        elif kind == "ReportRequest" and message["message_id"] not in self._handled_requests:
            self._report(message)

    def _route(self, messages: list[dict]) -> None:
        by_type = {t: [] for t in ROUTE_ORDER}
        for m in messages:
            by_type.setdefault(m["message_type"], []).append(m)
        # Only the newest report request per incident in one wake-up matters.
        latest_request = {}
        for request in by_type["ReportRequest"]:
            latest_request[request["incident_id"]] = request
        superseded = len(by_type["ReportRequest"]) - len(latest_request)
        self.counts["reports_superseded"] += superseded
        by_type["ReportRequest"] = list(latest_request.values())
        for kind in ROUTE_ORDER:
            for message in by_type[kind]:
                try:
                    self._handle(message)
                    self.counts[kind] += 1
                    self.retry.pop(message["message_id"], None)
                except Exception as error:  # noqa: BLE001 - one bad message must not stop the stream
                    attempts = self.retry.get(message["message_id"], (message, 0))[1] + 1
                    log.exception("%s %s failed (attempt %d)", kind, message["message_id"], attempts)
                    self.errors.append({"message_id": message["message_id"], "message_type": kind,
                                        "attempt": attempts, "error": f"{type(error).__name__}: {error}"})
                    if attempts < self.max_attempts:
                        self.retry[message["message_id"]] = (message, attempts)
                    else:
                        self.retry.pop(message["message_id"], None)
                        self.counts["given_up"] += 1

    # ------------------------------------------------------------------ reviewed evidence
    def mark_reviews_seen(self) -> None:
        from sentinelai.platform.review_escalation import observation_keys
        self._reviews_seen = observation_keys(self.memory)

    def _new_reviews(self) -> None:
        """Re-investigate a network as soon as an analyst records reviewed evidence for it."""
        if self.investigation_agent is None or not hasattr(self.investigation_agent, "investigate_network"):
            return
        from sentinelai.platform.review_escalation import observation_keys
        keys = observation_keys(self.memory)
        if self._reviews_seen is None:          # first look: what is there now is already part of the run
            self._reviews_seen = keys
            return
        new = keys - self._reviews_seen
        if not new:
            return
        networks = set()
        for _kind, alert_id, *_ in new:
            alert = self.memory.get(alert_id)
            if alert is not None and alert.get("network"):
                networks.add(alert["network"])
        for network in sorted(networks):
            try:
                self.investigation_agent.investigate_network(network, self.memory)
                self.counts["reviews_applied"] = self.counts.get("reviews_applied", 0) + 1
            except Exception as error:  # noqa: BLE001
                log.exception("re-investigation of %s after reviewed evidence failed", network)
                self.errors.append({"message_id": None, "message_type": "review", "attempt": 1,
                                    "error": f"{type(error).__name__}: {error}"})
        self._reviews_seen = keys

    def drain(self) -> int:
        """Route everything new (and pending retries) until nothing new arrives. Returns how many."""
        handled = 0
        started = time.perf_counter()
        self._new_reviews()
        while True:
            new = self.memory.read_since(self.cursor)
            if new:
                self.cursor = new[-1][0]
            batch = [m for _, m in new] + [m for m, _ in self.retry.values()
                                           if m["message_id"] not in {x["message_id"] for _, x in new}]
            if not batch:
                break
            retry_ids = set(self.retry)
            self._route(batch)
            handled += len(batch)
            if not new and set(self.retry) == retry_ids:
                break           # only retries left and none succeeded: wait for the next wake-up
        self.flush_reports(force=False)
        self.busy_s += time.perf_counter() - started
        return handled

    def flush_reports(self, force: bool = True) -> None:
        """Write waiting reports whose interval has passed (all of them with force)."""
        for request in list(self.waiting_reports.values()):
            due = time.monotonic() - self._last_report.get(request["incident_id"], -1e18) >= self.report_interval_s
            if force or due:
                try:
                    self._report(request, force=True)
                except Exception as error:  # noqa: BLE001
                    log.exception("report %s failed", request["message_id"])
                    self.errors.append({"message_id": request["message_id"], "message_type": "ReportRequest",
                                        "attempt": 1, "error": f"{type(error).__name__}: {error}"})
                    self.waiting_reports.pop(request["incident_id"], None)

    # ------------------------------------------------------------------ background thread
    def notify(self) -> None:
        self._wake.set()

    def start(self) -> None:
        def loop():
            while not self._stop.is_set():
                self._wake.wait(timeout=0.5)
                self._wake.clear()
                self.counts["wakeups"] += 1
                self.drain()
            self.drain()                     # everything written before stop()
            self.flush_reports(force=True)
        self._thread = threading.Thread(target=loop, name="sentinelai-dispatcher", daemon=True)
        self._thread.start()

    def stop(self, timeout: float | None = None) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout)
