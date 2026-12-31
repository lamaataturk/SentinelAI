"""Start and stop the real packet capture from the dashboard, without giving the dashboard any rights.

    dashboard / API (normal user)  --- request row --->  capture helper (its own window, may be Administrator)
                                   <-- state, 2 / s ---   starts and stops scripts/run_capture.py

scripts/capture_helper.py is the only process that opens the network card or the firewall. The operator
starts it and confirms the other lab device THERE, so a web request alone can never make another device
blockable. A request holds only: start or stop, an interface from the
helper's own list, a session name and a response level no higher than the helper's. An administrator can also
PROPOSE another device address; the helper then asks with a Windows message box on this computer, and only a
Yes there changes it. The helper checks all of it again and builds a fixed argument list. No text ever reaches a shell.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from sentinelai.platform.config import PLATFORM_DATA_DIR
from sentinelai.platform.sessions import SESSION_NAME
from sentinelai.platform.sqlite_access import connect_readonly, table_exists

CONTROL_DIR = PLATFORM_DATA_DIR / "control"
RESPONSES = ("watch", "block", "firewall")            # weakest first
HELPER_FRESH_S = 4.0
SCHEMA = """
    CREATE TABLE IF NOT EXISTS helper (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL, at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS requests (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, op TEXT NOT NULL CHECK (op IN ('start', 'stop', 'device')),
        iface TEXT, session TEXT, respond TEXT, requested_by TEXT NOT NULL, requested_at REAL NOT NULL,
        status TEXT NOT NULL DEFAULT 'waiting', detail TEXT NOT NULL DEFAULT '', handled_at REAL);
"""


class ControlError(ValueError):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status


def check_start(helper: dict, iface: str, session: str, respond: str) -> None:
    """The one validation of a start request; the API and the helper both run it."""
    if iface not in {i["name"] for i in helper.get("interfaces", [])}:
        raise ControlError(422, "Choose one of the listed network interfaces.")
    if not SESSION_NAME.fullmatch(session or ""):
        raise ControlError(422, "A session name may hold letters, digits, - and _ only (at most 40).")
    if respond not in RESPONSES:
        raise ControlError(422, "Unknown response level.")
    if RESPONSES.index(respond) > RESPONSES.index(helper.get("max_respond", "watch")):
        raise ControlError(403, "The capture helper was not started with the rights or the device address for "
                                "this response level.")


class ControlStore:
    def __init__(self, folder=None):
        self.path = Path(folder or os.environ.get("SENTINELAI_CONTROL_DIR") or CONTROL_DIR) / "capture_control.db"

    def _connect(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=10)
        made = conn.execute("SELECT sql FROM sqlite_master WHERE name = 'requests'").fetchone()
        if made and "'device'" not in made[0]:           # from before devices could be proposed; holds no evidence
            conn.execute("DROP TABLE requests")
        conn.executescript(SCHEMA)
        return conn

    # ------------------------------------------------------------ API side
    def helper(self) -> dict:
        conn = connect_readonly(self.path)
        row = None
        if conn is not None:
            with closing(conn):
                if table_exists(conn, "helper"):
                    row = conn.execute("SELECT state, at FROM helper WHERE id = 1").fetchone()
        if row is None:
            return {"online": False, "seen_at": None, "interfaces": [], "running": None}
        state = json.loads(row[0])
        online = time.time() - row[1] <= HELPER_FRESH_S and not state.get("closed")
        return {**state, "online": online, "seen_at": row[1], "running": state.get("running") if online else None}

    def last_request(self) -> dict | None:
        conn = connect_readonly(self.path)
        if conn is None:
            return None
        with closing(conn):
            if not table_exists(conn, "requests"):
                return None
            row = conn.execute("SELECT seq, op, session, requested_by, requested_at, status, detail FROM requests "
                               "ORDER BY seq DESC LIMIT 1").fetchone()
        return dict(zip(("seq", "op", "session", "requested_by", "requested_at", "status", "detail"), row)) if row else None

    def _online(self) -> dict:
        helper = self.helper()
        if not helper["online"]:
            raise ControlError(409, "The capture helper is not running. Start it with Start-Capture-Helper.bat.")
        return helper

    def request_start(self, by: str, iface: str, session: str | None, respond: str | None, registry) -> dict:
        helper = self._online()
        session = session or time.strftime("live-%Y%m%d-%H%M%S")
        respond = respond or helper.get("max_respond", "watch")
        check_start(helper, iface, session, respond)
        if not helper.get("target"):
            raise ControlError(409, "Enter the address of the other device first.")
        if helper.get("running"):
            raise ControlError(409, f"Session {helper['running']['session']} is already capturing. Stop it first.")
        if busy := registry.running():
            raise ControlError(409, f"Session {busy[0]} is already capturing in another window. Stop it there first.")
        if registry.path(session).exists():
            raise ControlError(409, f"Session {session} already exists. Choose another name.")
        return self._add("start", by, iface, session, respond)

    def request_device(self, by: str, address: str) -> dict:
        helper = self._online()
        if helper.get("running"):
            raise ControlError(409, "Stop the capture before you change the device.")
        own = {i["ip"] for i in helper.get("interfaces", [])}
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            raise ControlError(422, "Enter an IPv4 address such as 192.168.1.4.") from None
        if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or str(ip) in own:
            raise ControlError(422, "Enter the private address of the OTHER device on your network, not of this laptop.")
        return self._add("device", by, str(ip), None, None)

    def request_stop(self, by: str) -> dict:
        helper = self._online()
        if not helper.get("running"):
            raise ControlError(409, "No capture started by the helper is running.")
        return self._add("stop", by, None, helper["running"]["session"], None)

    def _add(self, op, by, iface, session, respond) -> dict:
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM requests WHERE status = 'waiting' AND requested_at > ?", (now - 10,)).fetchone():
                raise ControlError(409, "The previous request is still being carried out.")
            seq = conn.execute("INSERT INTO requests (op, iface, session, respond, requested_by, requested_at) "
                               "VALUES (?, ?, ?, ?, ?, ?)", (op, iface, session, respond, by, now)).lastrowid
        return {"seq": seq, "op": op, "session": session, "respond": respond, "status": "waiting"}

    # ------------------------------------------------------------ helper side
    def publish(self, state: dict) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("INSERT INTO helper VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET state = excluded.state, "
                         "at = excluded.at", (json.dumps(state), time.time()))

    def waiting(self) -> list[dict]:
        """Fresh requests, oldest first. A request nobody carried out in time is never run later."""
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE requests SET status = 'expired', handled_at = ? WHERE status = 'waiting' AND "
                         "requested_at < ?", (now, now - 10))
            rows = conn.execute("SELECT seq, op, iface, session, respond, requested_by FROM requests "
                                "WHERE status = 'waiting' ORDER BY seq").fetchall()
        return [dict(zip(("seq", "op", "iface", "session", "respond", "requested_by"), r)) for r in rows]

    def finish(self, seq: int, status: str, detail: str = "") -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE requests SET status = ?, detail = ?, handled_at = ? WHERE seq = ?",
                         (status, detail[:300], time.time(), seq))


def readiness(helper: dict, registry) -> list[dict]:
    """What a live session needs. Each check says what was found and, when it fails, what to do."""
    online, busy = helper.get("online", False), registry.running()
    ifaces, firewall = helper.get("interfaces") or [], helper.get("max_respond") == "firewall"
    main = next((i for i in ifaces if not i["ip"].startswith("169.254.")), None)

    def check(name, ok, good, bad, required=True):
        return {"name": name, "ok": bool(ok), "text": good if ok else bad, "required": required}
    return [
        check("Capture helper", online, "Running", "Not running. It is the only part with Administrator rights"),
        check("Network", online and main, f"{main['name']}, {main['ip']}" if main else "",
              "Connect to the Wi-Fi or hotspot" if online else "Known when the helper runs"),
        check("Device to watch", online and helper.get("target"), helper.get("target") or "",
              "Enter the other device's address below" if online else "Known when the helper runs"),
        check("Detection model", online and not helper.get("rules_only"), "Random Forest and rules",
              "Rules only, no trained model found" if online else "Known when the helper runs", required=False),
        check("Real firewall", online and firewall, "Administrator rights, blocks can be real",
              "Blocks will be simulated" if online else "Known when the helper runs", required=False),
        check("No other capture", not busy, "Free", f"Session {busy[0] if busy else ''} is already capturing"),
    ]


class SingleInstance:
    """An operating-system file lock: held while the process lives, released even after a crash."""

    def __init__(self, name: str, folder=None):
        self.path = Path(folder or os.environ.get("SENTINELAI_CONTROL_DIR") or CONTROL_DIR) / f"{name}.lock"
        self.file = None

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = open(self.path, "a+b")
        try:
            if sys.platform == "win32":
                import msvcrt
                self.file.seek(0)
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.file.close()
            self.file = None
            return False
        return True

    def release(self) -> None:
        if self.file is not None:
            self.file.close()              # closing the file gives the lock back
            self.file = None
