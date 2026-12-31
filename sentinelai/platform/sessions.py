"""Monitoring sessions: one folder per live run (<runs>/<name>/sentinelai_live.db).

LiveService stands in for a PlatformService and always answers from one selected session, so the
API routes stay as they are. A session that starts capturing is followed automatically; an earlier
one can be opened from the dashboard. Nothing in an earlier session is changed or deleted.
"""
from __future__ import annotations

import json
import re
import threading
import time
from contextvars import ContextVar
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs

from sentinelai.platform.metadata import get_meta

REQUESTED: ContextVar[str | None] = ContextVar("sentinelai_session_name", default=None)
SESSION_NAME = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
DATABASE = "sentinelai_live.db"
FRESH_S = 5.0                     # a running capture reports every second; older than this is "disconnected"


def heartbeat_of(status: dict | None) -> float | None:
    """When the capture last reported, in epoch seconds (older runs only stored whole seconds)."""
    if not status:
        return None
    if isinstance(status.get("heartbeat"), (int, float)):
        return float(status["heartbeat"])
    try:
        return datetime.fromisoformat(status["updated_at"].replace("Z", "+00:00")).timestamp()
    except (KeyError, ValueError, AttributeError):
        return None


def capture_state(status: dict | None, now: float | None = None) -> str:
    """none, running, disconnected, stopping, stopped or failed, from what the capture itself reported."""
    if not status:
        return "none"
    state = status.get("state")
    if state in ("running", "draining"):
        beat = heartbeat_of(status)
        if beat is None or (time.time() if now is None else now) - beat > FRESH_S:
            return "disconnected"
        return "running" if state == "running" else "stopping"
    return "failed" if state == "failed" else "stopped"


def live_status(db_path) -> dict | None:
    raw = get_meta(db_path, "live_status")
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


class SessionRegistry:
    def __init__(self, runs_dir):
        self.runs_dir = Path(runs_dir)

    def path(self, name: str) -> Path:
        """The session's database; the name can never lead outside the runs folder."""
        if not SESSION_NAME.fullmatch(name or ""):
            raise ValueError("a session name may hold letters, digits, - and _ only")
        db = (self.runs_dir / name / DATABASE).resolve()
        if db.parent.parent != self.runs_dir.resolve():
            raise ValueError("invalid session name")
        return db

    def names(self) -> list[str]:
        """Newest first."""
        if not self.runs_dir.is_dir():
            return []
        found = [(p.stat().st_ctime, p.parent.name) for p in self.runs_dir.glob(f"*/{DATABASE}")
                 if SESSION_NAME.fullmatch(p.parent.name)]
        return [name for _, name in sorted(found, key=lambda x: self._started(x[1], x[0]), reverse=True)]

    def _started(self, name: str, fallback: float) -> float:
        status = live_status(self.runs_dir / name / DATABASE)
        if status and isinstance(status.get("started"), (int, float)):
            return status["started"]
        beat = heartbeat_of(status)
        return beat - (status.get("elapsed_s") or 0) if beat else fallback

    def running(self) -> list[str]:
        return [n for n in self.names() if capture_state(live_status(self.runs_dir / n / DATABASE)) in
                ("running", "stopping")]

    def describe(self, name: str) -> dict:
        db = self.runs_dir / name / DATABASE
        status = live_status(db) or {}
        started = self._started(name, db.stat().st_ctime)
        return {"name": name, "state": capture_state(status or None),
                "started_at": datetime.fromtimestamp(started, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "duration_s": status.get("elapsed_s"), "flows": status.get("flows_processed"),
                "alerts": status.get("alerts_written"), "source_kind": status.get("source_kind", "replay")}


class LiveService:
    """PlatformService of the selected session. Unknown attributes go to that service."""

    def __init__(self, settings, make_service):
        self._make, self._settings = make_service, settings
        self._lock = threading.RLock()
        self.registry = SessionRegistry(settings.runs_dir)
        self._pinned = False              # the operator opened an earlier session on purpose
        self._last_look = 0.0
        self._named: dict[str, object] = {}
        self._live: tuple[str | None, float] = (None, -1e9)
        name = settings.db_path.parent.name if settings.db_path else None
        if settings.db_path is None or not settings.db_path.is_file():
            names = self.registry.names()
            name = names[0] if names else None
        self._select(name)

    def _select(self, name: str | None) -> None:
        run = self.registry.runs_dir / (name or "no-session")
        # an AIT replay keeps the feature file the launcher named; a capture stores its own flows
        keep = name is not None and self._settings.db_path == run / DATABASE
        self._current = self._make(replace(
            self._settings, db_path=run / DATABASE, reports_dir=run / "reports",
            flows_csv=self._settings.flows_csv if keep else None,
            findings_path=self._settings.findings_path if keep else None))
        self.session_name = name

    def refresh(self) -> None:
        """Follow a capture that has just started (at most one look per second)."""
        with self._lock:
            now = time.monotonic()
            if now - self._last_look < 1.0:
                return
            self._last_look = now
            running = self.registry.running()
            if running and self.session_name not in running and not self._pinned:
                self._select(running[0])

    def select(self, name: str | None) -> str | None:
        """Open one session, or with None go back to the newest / running one."""
        with self._lock:
            names = self.registry.names()
            if name is None:
                running = self.registry.running()
                self._pinned = False
                self._select((running or names or [None])[0])
            else:
                self.registry.path(name)
                if name not in names:
                    raise LookupError(f"session {name} not found")
                self._pinned = name not in self.registry.running()
                self._select(name)
            return self.session_name

    def live_name(self) -> str | None:
        """The session "Live now" is about: a running capture, else the newest one. Looked up once a second."""
        with self._lock:
            now = time.monotonic()
            if now - self._live[1] >= 1.0:
                running = self.registry.running()
                self._live = ((running or self.registry.names() or [None])[0], now)
            return self._live[0]

    def named(self, name: str):
        """One session's own service, without changing which session is open."""
        if name == self.session_name:
            return self._current
        with self._lock:
            path = self.registry.path(name)
            if not path.is_file():
                raise LookupError(f"session {name} not found")
            if name not in self._named:
                if len(self._named) >= 60:
                    self._named.pop(next(iter(self._named)))
                self._named[name] = self._make(replace(self._settings, db_path=path, reports_dir=path.parent / "reports",
                                                       flows_csv=None, findings_path=None))
            return self._named[name]

    @property
    def pinned(self) -> bool:
        return self._pinned

    def current(self):
        """The open session, or the one this request named with ?session= (reading only)."""
        name = REQUESTED.get()
        return self.named(name) if name else self._current

    def __getattr__(self, key):
        if key.startswith("__") or key == "_current":
            raise AttributeError(key)
        return getattr(self.current(), key)


class ReadSession:
    """?session=<name> on a GET reads that session, so evidence of an earlier attack opens without switching."""

    def __init__(self, app, live: LiveService):
        self.app, self.live = app, live

    async def __call__(self, scope, receive, send):
        name = None
        if scope["type"] == "http" and scope["method"] == "GET" and not scope["path"].startswith("/api/live/"):
            name = (parse_qs(scope.get("query_string", b"").decode("latin-1")).get("session") or [None])[0]
        if name:
            try:
                self.live.named(name)
            except (LookupError, ValueError):
                body = b'{"detail": "This session does not exist."}'
                await send({"type": "http.response.start", "status": 404, "headers": [
                    (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
                await send({"type": "http.response.body", "body": body})
                return
        token = REQUESTED.set(name)
        try:
            await self.app(scope, receive, send)
        finally:
            REQUESTED.reset(token)
