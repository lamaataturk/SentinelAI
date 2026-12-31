"""Real, temporary firewall blocks on the capture laptop. Off unless run_capture.py gets --respond firewall.

The Response Agent never talks to a firewall. It writes a block_ip ContainmentAction, which goes to the simulated
layer as always. LabFirewall copies one part of that layer, the blocklist, to this machine's own firewall:

    address on the blocklist   -> add an inbound block rule for it here
    action undone by analyst   -> remove the rule
    capture stops              -> remove every rule

Only addresses named with --only can ever be blocked, and only on this machine; nothing is sent to another one.
It needs administrator rights, so it runs inside run_capture.py and not in the dashboard, which only shows the state
stored in the table lab_firewall.
"""
from __future__ import annotations

import ipaddress
import os
import shlex
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing
from datetime import datetime, timezone

from sentinelai.platform.sqlite_access import connect_readonly, table_exists
from sentinelai.response.enforcement import SimulatedEnforcement

RULE_NAME = "SentinelAI-lab-block"
SCHEMA = """CREATE TABLE IF NOT EXISTS lab_firewall (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, event TEXT NOT NULL, detail TEXT NOT NULL, at TEXT NOT NULL)"""


def _run(args: list[str]) -> tuple[int, str]:
    done = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=20)
    return done.returncode, (done.stdout + done.stderr).strip()


class WindowsRules:
    """Windows Defender Firewall. A block rule wins over any allow rule."""

    def __init__(self, run=_run):
        self.run = run

    def _netsh(self, verb: str, *rest: str) -> tuple[int, str]:
        return self.run(["netsh", "advfirewall", "firewall", verb, "rule", f"name={RULE_NAME}", *rest])

    def add(self, ip: str) -> tuple[int, str]:
        return self._netsh("add", "dir=in", "action=block", f"remoteip={ip}", "profile=any")

    def remove(self, ip: str) -> tuple[int, str]:
        return self._netsh("delete", "dir=in", f"remoteip={ip}")

    def clear(self) -> None:
        if self._netsh("show")[0] == 0:                 # non-zero: there is no such rule
            code, text = self._netsh("delete")
            if code:
                raise RuntimeError(f"could not remove the lab rules: {text}")


class LinuxRules:
    """iptables, for tests between two network namespaces."""

    def __init__(self, run=_run):
        self.run = run

    @staticmethod
    def _rule(ip: str) -> list[str]:
        return ["INPUT", "-s", ip, "-m", "comment", "--comment", RULE_NAME, "-j", "DROP"]

    def add(self, ip: str) -> tuple[int, str]:
        return self.run(["iptables", "-w", "-I", *self._rule(ip)])

    def remove(self, ip: str) -> tuple[int, str]:
        return self.run(["iptables", "-w", "-D", *self._rule(ip)])

    def clear(self) -> None:
        code, text = self.run(["iptables", "-w", "-S", "INPUT"])
        if code:
            raise RuntimeError(f"could not read the firewall: {text}")
        for line in text.splitlines():
            if RULE_NAME in line and line.startswith("-A "):
                code, problem = self.run(["iptables", "-w", "-D", *shlex.split(line)[1:]])
                if code:
                    raise RuntimeError(f"could not remove a lab rule: {problem}")


def system_rules():
    if sys.platform == "win32":
        return WindowsRules()
    if sys.platform.startswith("linux"):
        return LinuxRules()
    raise RuntimeError("--respond firewall supports Windows and Linux only")


def is_admin() -> bool:
    if sys.platform == "win32":
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def lab_targets(only: str, own=(), gateway: str | None = None) -> set[str]:
    """The single private addresses of --only. Anything whose block could hurt this machine is refused."""
    targets = set()
    for item in filter(None, (p.strip() for p in only.split(","))):
        net = ipaddress.IPv4Network(item, strict=False)
        ip = net.network_address
        if net.prefixlen != 32 or not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            raise ValueError(f"{item} is not a single private lab address")
        if str(ip) in set(own):
            raise ValueError(f"{ip} is this machine. --only takes the OTHER laptop's address")
        if str(ip) == gateway:
            raise ValueError(f"{ip} is the router. Blocking it would cut this machine off")
        targets.add(str(ip))
    if not targets:
        raise ValueError("give the other laptop's address with --only")
    return targets


class LabFirewall:
    def __init__(self, db_path, allowed: set[str], rules=None, every_s: float = 1.0, say=print):
        self.db_path, self.allowed, self.every_s, self.say = str(db_path), set(allowed), every_s, say
        self.rules = rules or system_rules()
        self.layer = SimulatedEnforcement(db_path)
        self.blocked: set[str] = set()
        self.failed: set[tuple[str, str]] = set()       # reported once, tried again every round
        self._stop = threading.Event()
        self._thread = None

    def _log(self, ip: str, event: str, detail: str) -> None:
        at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with closing(sqlite3.connect(self.db_path, timeout=30)) as conn, conn:
            conn.execute(SCHEMA)
            conn.execute("INSERT INTO lab_firewall (ip, event, detail, at) VALUES (?, ?, ?, ?)", (ip, event, detail, at))
        self.say(f"FIREWALL {event} {ip}: {detail}", flush=True)

    def _change(self, ip: str, block: bool, why: str) -> None:
        code, text = (self.rules.add if block else self.rules.remove)(ip)
        event = "blocked" if block else "unblocked"
        if code == 0:
            (self.blocked.add if block else self.blocked.discard)(ip)
            self.failed -= {(ip, "blocked"), (ip, "unblocked")}
            self._log(ip, event, why)
        elif (ip, event) not in self.failed:
            self.failed.add((ip, event))
            self._log(ip, "failed", f"{'block' if block else 'unblock'} did not work: {text[:200]}")

    def sync(self) -> None:
        wanted = {row["ip"] for row in self.layer.blocklist()} & self.allowed
        for ip in sorted(wanted - self.blocked):
            self._change(ip, True, "the Response Agent blocked it; real inbound rule added on this machine")
        for ip in sorted(self.blocked - wanted):
            self._change(ip, False, "the block was undone; real rule removed")

    def _loop(self) -> None:
        while not self._stop.wait(self.every_s):
            try:
                self.sync()
            except Exception as exc:  # noqa: BLE001 - the capture must go on; the next round tries again
                self.say(f"FIREWALL check failed: {exc}", flush=True)

    def start(self) -> None:
        self.rules.clear()                              # left over if an earlier capture was killed
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=60)
        for ip in sorted(self.blocked):
            self._change(ip, False, "the capture ended; real rule removed")
        self.rules.clear()


def record_removed(db_path, detail: str) -> None:
    """After a capture died, another process removed its rules: write that down for every address still blocked."""
    at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    rows = [(ip, "unblocked", detail, at) for ip in firewall_state(db_path)["blocked"]]
    if rows:
        with closing(sqlite3.connect(str(db_path), timeout=30)) as conn, conn:
            conn.executemany("INSERT INTO lab_firewall (ip, event, detail, at) VALUES (?, ?, ?, ?)", rows)


def firewall_state(db_path) -> dict:
    """What the dashboard shows: addresses with a real rule now, and every change."""
    conn = connect_readonly(str(db_path))
    if conn is None:
        return {"blocked": [], "events": []}
    with closing(conn):
        if not table_exists(conn, "lab_firewall"):
            return {"blocked": [], "events": []}
        events = [dict(zip(("ip", "event", "detail", "at"), row))
                  for row in conn.execute("SELECT ip, event, detail, at FROM lab_firewall ORDER BY seq")]
    now = {}
    for e in events:
        if e["event"] != "failed":
            now[e["ip"]] = e["event"]
    return {"blocked": sorted(ip for ip, event in now.items() if event == "blocked"), "events": events}
