"""The pages served next to the API: login, Live Monitor (with its event stream) and capture controls.

They are plain HTML, CSS and JavaScript from sentinelai/web, loaded from this computer only (no CDN),
so they work without internet and a strict Content-Security-Policy can be used.
"""
from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import sys
import time
from pathlib import Path

from fastapi import HTTPException, Query, Request
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from sentinelai.platform import monitor
from sentinelai.platform.accounts import add_accounts
from sentinelai.platform.auth import AuthMiddleware, AuthStore, allowed
from sentinelai.platform.capture_control import ControlStore, readiness
from sentinelai.platform.metadata import message_count
from sentinelai.response.lab_firewall import firewall_state

log = logging.getLogger("sentinelai.web")
WEB = Path(__file__).resolve().parents[1] / "web"
FILES = {p.name: p for p in WEB.glob("*") if p.is_file()} if WEB.is_dir() else {}
TYPES = {".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".woff2": "font/woff2"}
HELPER = Path(__file__).resolve().parents[2] / "scripts" / "capture_helper.py"
POLL_S = 0.15                    # how often an open Live Monitor looks for something new
PING_S = 2.0
SESSION = r"^[A-Za-z0-9_-]{1,40}$"


class CaptureStartIn(BaseModel):
    interface: str = Field(min_length=1, max_length=200)
    session: str | None = Field(default=None, pattern=SESSION)
    respond: str | None = Field(default=None, pattern="^(watch|block|firewall)$")


class DeviceIn(BaseModel):
    address: str = Field(min_length=7, max_length=15, pattern=r"^[0-9.]+$")


class SessionIn(BaseModel):
    name: str | None = Field(default=None, pattern=SESSION, description="Omit to return to the newest session")


def add_web(app, settings, service, actor) -> None:
    store = AuthStore(settings.auth_db) if settings.auth_db else None
    control = ControlStore()
    live = bool(settings.runs_dir)
    app.state.auth = store
    if store is not None:
        app.add_middleware(AuthMiddleware, store=store, mode=settings.mode)

    def policy(frames: str) -> dict:
        return {"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; "
                f"frame-ancestors {frames}",
                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}

    # --------------------------------------------------------- pages
    @app.get("/", include_in_schema=False)
    def home():
        return RedirectResponse(settings.dashboard_url, status_code=303)

    @app.get("/login", include_in_schema=False)
    def login_page():
        return FileResponse(FILES["login.html"], media_type="text/html", headers=policy("'none'"))

    @app.get("/monitor", include_in_schema=False)
    def monitor_page():
        return FileResponse(FILES["monitor.html"], media_type="text/html",
                            headers=policy("'self' " + settings.dashboard_url))

    @app.get("/static/{name}", include_in_schema=False)
    def static(name: str):
        path = FILES.get(name)                     # a fixed list of files, never a path from the request
        if path is None or path.suffix not in TYPES:
            raise HTTPException(404, "not found")
        return FileResponse(path, media_type=TYPES[path.suffix],
                            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-cache"})

    @app.get("/account", include_in_schema=False)
    def account_page():
        return FileResponse(FILES["account.html"], media_type="text/html",
                            headers=policy("'self' " + settings.dashboard_url))

    add_accounts(app, settings, store)

    # --------------------------------------------------------- live monitor
    def current(session: str | None = None):
        """(service, session name): one named session, or the open one after following a capture that just started."""
        if not live:
            return service, None
        if session:
            try:
                return service.named(session), session
            except (LookupError, ValueError) as exc:
                raise HTTPException(404, "This session does not exist.") from exc
        service.refresh()
        return service.current(), service.session_name

    def newest():
        if live and (name := service.live_name()):
            service.refresh()
            return current(name)
        return current()

    @app.get("/api/live/snapshot", tags=["live"])
    def live_snapshot(cursor: str | None = Query(None, max_length=200), session: str | None = Query(None, pattern=SESSION)):
        active, name = current(session)
        return monitor.snapshot(active, cursor, session=name)

    @app.get("/api/live/version", tags=["live"])
    def live_version():
        """Changes only when there is something new to show. The Streamlit pages poll this instead of the data."""
        active, name = current()
        db = active.settings.db_path
        return {"version": "|".join(map(str, (name, message_count(db), len(firewall_state(db)["events"]),
                                              monitor.run_state(active)["capture"])))}

    @app.get("/api/live/recording", tags=["live"])
    def live_recording(session: str | None = Query(None, pattern=SESSION)):
        """All events of one session in order, for the labelled replay on the Live Monitor."""
        return monitor.recording(current(session)[0])

    @app.get("/api/live/history", tags=["live"])
    def live_history():
        """Every stored attack of every session, newest first. Reading it changes nothing."""
        if not live:
            return monitor.attack_history([(None, service)])
        service.refresh()
        return monitor.attack_history([(n, service.named(n)) for n in service.registry.names()[:200]])

    @app.get("/api/live/stream", tags=["live"])
    async def live_stream(request: Request, cursor: str | None = Query(None, max_length=200)):
        """Server-Sent Events of "Live now": always the running or newest session. Sends a picture only when the
        database changed; the event id is the cursor, so
        the browser continues after a reconnect without missing or repeating an event."""
        start = request.headers.get("last-event-id") or cursor
        token = getattr(request.state, "token", None)

        async def events():
            position, watch, watched, last_sent, last_check = start, None, None, 0.0, time.monotonic()
            shown, looked = None, 0.0
            yield "retry: 1000\n\n"
            try:
                while not await request.is_disconnected():
                    active, name = await run_in_threadpool(newest)
                    if watch is None or watched != str(active.settings.db_path):
                        if watch is not None:
                            watch.close()
                        watched = str(active.settings.db_path)
                        watch = monitor.ChangeWatch(watched, keep_open=live)
                    changed = await run_in_threadpool(watch.changed) or last_sent == 0.0
                    if not changed and time.monotonic() - looked >= 1:      # a capture that died writes nothing
                        looked = time.monotonic()
                        changed = (await run_in_threadpool(monitor.run_state, active))["capture"] != shown
                    if changed:
                        try:
                            data = await run_in_threadpool(monitor.snapshot, active, position, session=name)
                        except Exception:  # noqa: BLE001 - e.g. a locked file: tell the page, try again
                            log.exception("live snapshot failed")
                            yield 'event: trouble\ndata: {"detail": "The live data could not be read. Trying again."}\n\n'
                            watch.seen = None
                            last_sent = time.monotonic()
                            await asyncio.sleep(1)
                            continue
                        position, last_sent, shown = data["cursor"], time.monotonic(), data["capture"]
                        yield f"id: {position}\nevent: update\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
                    elif time.monotonic() - last_sent >= PING_S:
                        last_sent = time.monotonic()
                        yield f'event: ping\ndata: {{"server_time": {time.time()}}}\n\n'
                    if store is not None and time.monotonic() - last_check >= 5:
                        last_check = time.monotonic()
                        if await run_in_threadpool(store.session, token, touch=False) is None:
                            yield "event: signedout\ndata: {}\n\n"
                            return
                    await asyncio.sleep(POLL_S)
            finally:
                if watch is not None:
                    watch.close()

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    # --------------------------------------------------------- sessions and capture control
    def need_live():
        if not live:
            raise HTTPException(404, "only available in Live Mode")

    @app.get("/api/live/sessions", tags=["live"])
    def sessions(limit: int = Query(50, ge=1, le=500)):
        if not live:
            return {"items": [], "current": None, "pinned": False}
        service.refresh()
        return {"items": [service.registry.describe(n) for n in service.registry.names()[:limit]],
                "current": service.session_name, "pinned": service.pinned}

    @app.post("/api/live/sessions/select", tags=["live"])
    def select_session(body: SessionIn):
        need_live()
        try:
            return {"current": service.select(body.name), "pinned": service.pinned}
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.get("/api/capture", tags=["capture"])
    def capture():
        """The capture helper as it last reported. Online means within the last few seconds."""
        if not live:
            return {"available": False, "helper": {"online": False}, "last_request": None}
        return {"available": True, "helper": control.helper(), "last_request": control.last_request(),
                "running": service.registry.running()}

    @app.post("/api/capture/start", status_code=202, tags=["capture"])
    def capture_start(body: CaptureStartIn, request: Request):
        need_live()
        helper = control.helper()
        level = body.respond or helper.get("max_respond", "watch")
        if store is not None and level == "firewall" and not allowed(request.state.role, "administrator"):
            if body.respond:
                raise HTTPException(403, "Only an administrator may start a session that can change the real firewall.")
            level = "block"
        result = control.request_start(actor(request) or "local", body.interface, body.session, level, service.registry)
        service.select(None)                       # leave an earlier session so the new one is followed
        return result

    @app.post("/api/capture/device", status_code=202, tags=["capture"])
    def capture_device(body: DeviceIn, request: Request):
        """Ask for another device to watch. The helper shows a Windows question on this computer; without a Yes
        there nothing changes, so a web request alone never makes a device blockable."""
        need_live()
        return control.request_device(actor(request) or "local", body.address)

    @app.post("/api/capture/helper", status_code=202, tags=["capture"])
    def capture_helper():
        """Open the capture helper: always this one program, nothing from the request. Windows asks for the
        Administrator rights itself, so without a Yes on this computer nothing starts."""
        need_live()
        if control.helper()["online"]:
            raise HTTPException(409, "The capture helper is already running.")
        if sys.platform != "win32":
            raise HTTPException(409, "Starting the helper from here works on Windows. Start scripts/capture_helper.py by hand.")
        subprocess.Popen([sys.executable, str(HELPER), "--elevate"], cwd=HELPER.parents[1])
        return {"status": "asked"}

    @app.get("/api/capture/readiness", tags=["capture"])
    def capture_readiness():
        """What a live session needs, checked now."""
        helper = control.helper() if live else {"online": False}
        checks = [] if not live else readiness(helper, service.registry)
        return {"ready": live and all(c["ok"] for c in checks if c["required"]), "checks": checks}

    @app.post("/api/capture/stop", status_code=202, tags=["capture"])
    def capture_stop(request: Request):
        need_live()
        return control.request_stop(actor(request) or "local")
