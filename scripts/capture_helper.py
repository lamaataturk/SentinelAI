"""The capture helper: the one trusted window that may open the network card and this laptop's firewall.

    python scripts/capture_helper.py --elevate          # asks Windows for Administrator (UAC), then opens its window
    python scripts/capture_helper.py --only 192.168.1.4 # in a terminal that already has the rights you want

Everything else happens on the Live Monitor. The other device's address is entered there too, but this helper
then asks with a Windows message box, and only a Yes on this computer allows that device to be watched and
blocked. The last confirmed address is remembered. Ctrl+C stops the capture, removes the real block and closes it.

The dashboard itself stays a normal program without Administrator rights.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for folder in (ROOT, ROOT / "scripts"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from sentinelai.platform.capture_control import ControlError, ControlStore, SingleInstance, check_start  # noqa: E402
from sentinelai.platform.sessions import SessionRegistry  # noqa: E402
from sentinelai.response.lab_firewall import is_admin, lab_targets, record_removed, system_rules  # noqa: E402

RUNS = Path(os.environ.get("SENTINELAI_RUNS_DIR") or ROOT / "outputs" / "live_stream")
MODEL = ROOT / "outputs" / "malak_random_forest.joblib"


def interfaces() -> list[dict]:
    from scapy.interfaces import get_working_ifaces

    found = [{"name": str(i.name), "ip": i.ip or "", "description": str(i.description or "")} for i in get_working_ifaces()]
    return sorted((i for i in found if i["ip"] and not i["ip"].startswith("127.")),
                  key=lambda i: (i["ip"].startswith("169.254."), "wi-fi" not in i["name"].lower(), i["name"]))


class CaptureChild:
    """run_capture.py as a child process, started from a fixed argument list."""

    def __init__(self, session: str, iface: str, respond: str, only: str, rules_only: bool, block_after: int, runs: Path):
        self.session, self.iface, self.respond, self.started = session, iface, respond, time.time()
        args = [sys.executable, str(ROOT / "scripts" / "run_capture.py"), "--iface", iface, "--only", only,
                "--network", session, "--respond", respond, "--out", str(runs / session), "--stop-on-stdin-close"]
        if respond != "watch":
            args += ["--block-after", str(block_after)]
        if rules_only:
            args.append("--rules-only")
        self.tail: list[str] = []
        self.process = subprocess.Popen(args, cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self):
        for line in self.process.stdout:
            print("  " + line.rstrip(), flush=True)
            self.tail = (self.tail + [line.strip()])[-30:]

    def stop(self) -> None:
        """Closing its input is the stop signal: the capture drains, removes its rules and writes its summary."""
        try:
            self.process.stdin.close()
        except OSError:
            pass

    def error(self) -> str:
        """The last line that names an error, or "" (a killed process says nothing)."""
        return next((x for x in reversed(self.tail) if "error" in x.lower()), "")[:250]


class Helper:
    def __init__(self, store: ControlStore, only: str, respond: str, *, rules_only=False, block_after=5, runs=RUNS,
                 list_interfaces=interfaces, spawn=CaptureChild, clear_rules=None, elevated=None, confirm=None,
                 remember=lambda ip: None, gateway=None):
        self.store, self.only, self.max_respond, self.runs = store, only, respond, Path(runs)
        self.rules_only, self.block_after, self.spawn = rules_only, block_after, spawn
        self.list_interfaces, self.child, self.stopping = list_interfaces, None, False
        self.elevated = is_admin() if elevated is None else elevated
        self.clear_rules = clear_rules or (lambda: system_rules().clear())
        self.registry = SessionRegistry(self.runs)
        self.last_error, self._ifaces, self._ifaces_at = "", [], 0.0
        self.confirm, self.remember, self.gateway, self.asking = confirm or ask_windows, remember, gateway, None

    def state(self, closed: bool = False) -> dict:
        if not self._ifaces or time.monotonic() - self._ifaces_at > 15:
            self._ifaces, self._ifaces_at = self.list_interfaces(), time.monotonic()
        return {"closed": closed, "elevated": self.elevated, "max_respond": self.max_respond, "target": self.only,
                "block_after": self.block_after, "rules_only": self.rules_only, "interfaces": self._ifaces,
                "stopping": self.stopping, "asking": self.asking, "last_error": self.last_error,
                "running": None if self.child is None else
                {"session": self.child.session, "iface": self.child.iface, "respond": self.child.respond,
                 "started": self.child.started}}

    def _start(self, request: dict) -> None:
        if self.child is not None:
            raise ControlError(409, "a capture is already running")
        if not self.only:
            raise ControlError(409, "no device to watch was confirmed")
        check_start(self.state(), request["iface"], request["session"], request["respond"])
        if self.registry.path(request["session"]).exists():
            raise ControlError(409, "this session already exists")
        self.last_error = ""
        self.child = self.spawn(request["session"], request["iface"], request["respond"], self.only, self.rules_only,
                                self.block_after, self.runs)

    def _device(self, request: dict) -> None:
        """Ask the person at this computer. In a thread, so the helper keeps reporting while the question is open."""
        if self.child is not None or self.asking:
            raise ControlError(409, "stop the capture, or answer the open question first")
        ip = lab_targets(request["iface"], {i["ip"] for i in self.list_interfaces()}, self.gateway).pop()
        self.asking, self.last_error = ip, ""

        def ask():
            try:
                if self.confirm(ip, request["requested_by"], self.max_respond) and self.child is None:
                    self.only = ip
                    self.remember(ip)
                    print(f"{time.strftime('%H:%M:%S')} device {ip} confirmed", flush=True)
                else:
                    self.last_error = f"{ip} was not confirmed on this computer."
            except Exception as exc:  # noqa: BLE001 - shown on the Live Monitor
                self.last_error = f"The question could not be shown: {exc}"
            finally:
                self.asking = None
        threading.Thread(target=ask, daemon=True).start()

    def handle(self) -> None:
        for request in self.store.waiting():
            print(f"{time.strftime('%H:%M:%S')} {request['op']} {request['session'] or request['iface']} requested by {request['requested_by']}",
                  flush=True)
            try:
                if request["op"] == "start":
                    self._start(request)
                elif request["op"] == "device":
                    self._device(request)
                elif self.child is not None and request["session"] == self.child.session:
                    self.stopping = True
                    self.child.stop()
                self.store.finish(request["seq"], "done")
            except (ControlError, ValueError, OSError) as exc:
                self.last_error = str(exc)
                self.store.finish(request["seq"], "refused", str(exc))

    def reap(self) -> None:
        """Notice a capture that ended. If it crashed while it could block for real, remove its rule here."""
        if self.child is None or self.child.process.poll() is None:
            return
        child, code = self.child, self.child.process.returncode
        self.child, stopped, self.stopping = None, self.stopping, False
        if code != 0 and not (self.runs / child.session / "capture_summary.json").is_file():
            self.last_error = f"The capture ended unexpectedly: {child.error() or f'exit code {code}'}"
            if child.respond == "firewall":
                try:
                    self.clear_rules()
                    record_removed(self.registry.path(child.session),
                                   "the capture ended unexpectedly; the capture helper removed the real rule")
                    self.last_error += " Its firewall rule was removed."
                except Exception as exc:  # noqa: BLE001 - shown to the operator
                    self.last_error += f" Its firewall rule could NOT be removed: {exc}"
        print(f"{time.strftime('%H:%M:%S')} session {child.session} {'stopped' if stopped else 'ended'}"
              + (f". {self.last_error}" if self.last_error else ""), flush=True)

    def tick(self) -> None:
        self.reap()
        self.handle()
        self.store.publish(self.state())

    def close(self) -> None:
        if self.child is not None:
            self.stopping = True
            self.child.stop()
            try:
                self.child.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.child.process.terminate()
                self.child.process.wait(timeout=10)
            self.reap()
        self.store.publish(self.state(closed=True))


def elevate(argv: list[str]) -> int:
    """Open this script again through the Windows UAC question, with the same Python."""
    if sys.platform != "win32":
        print("--elevate is for Windows. Start this script with sudo instead.", file=sys.stderr)
        return 2
    import ctypes
    parameters = subprocess.list2cmdline([str(Path(__file__).resolve()), "--pause", *argv])
    code = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, parameters, str(ROOT), 1)
    if code <= 32:
        print("Windows did not start the helper as Administrator (the question was declined?).", file=sys.stderr)
        return 1
    print("The capture helper opens in its own Administrator window. Answer its question there.")
    return 0


def ask_windows(ip: str, who: str, respond: str) -> bool:
    """Yes or No in a box in front of all windows. A web page cannot click it: it belongs to this program."""
    what = "watched, and blocked in this laptop's real firewall if it keeps raising alerts" if respond == "firewall" else "watched"
    text = f"{who} asks to use this device:\n\n      {ip}\n\nIt can then be {what}.\nUse only a device you own or may test."
    if sys.platform != "win32":
        print(text + "\nStart the helper with --only to allow it here.", flush=True)
        return False
    import ctypes
    # Yes/No, question mark, No is the default, in front, topmost
    return ctypes.windll.user32.MessageBoxW(None, text, "SentinelAI capture helper", 0x4 | 0x20 | 0x100 | 0x10000 | 0x40000) == 6


def remembered_target(path: Path, own: set[str], gateway: str | None) -> str:
    """The address confirmed last time, if it is still a possible one."""
    try:
        return lab_targets(json.loads(path.read_text(encoding="utf-8"))["target"], own, gateway).pop()
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--elevate", action="store_true", help="ask Windows for Administrator rights, then open the helper")
    ap.add_argument("--only", help="address of the other lab device (default: the one confirmed last time)")
    ap.add_argument("--respond", choices=("watch", "block", "firewall"), default=None,
                    help="the strongest response the dashboard may choose (default: firewall as Administrator, else block)")
    ap.add_argument("--block-after", type=int, default=5, help="alerts from the device before it is blocked")
    ap.add_argument("--rules-only", action="store_true", help="run without the Random Forest")
    ap.add_argument("--pause", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.elevate:
        return elevate([a for a in (sys.argv[1:] if argv is None else argv) if a != "--elevate"])
    try:
        code = _run(args)
    except KeyboardInterrupt:
        code = 0
    except Exception as exc:  # noqa: BLE001 - an own window closes at once, so the reason must stay readable
        print(f"\nThe capture helper could not start: {type(exc).__name__}: {exc}", file=sys.stderr)
        code = 1
    if args.pause and code:
        input("Press Enter to close this window.")
    return code


def _run(args) -> int:
    from run_capture import own_addresses

    lock = SingleInstance("capture_helper")
    if not lock.acquire():
        print("The capture helper is already running in another window.", file=sys.stderr)
        return 2
    try:
        own, gateway = own_addresses()
        store = ControlStore()
        remembered = store.path.parent / "last_target.json"
        remember = lambda ip: remembered.write_text(json.dumps({"target": ip}), encoding="utf-8")  # noqa: E731
        remembered.parent.mkdir(parents=True, exist_ok=True)
        only = lab_targets(args.only, own, gateway).pop() if args.only else remembered_target(remembered, own, gateway)
        if only:
            remember(only)
        admin = is_admin()
        respond = args.respond or ("firewall" if admin else "block")
        if respond == "firewall" and not admin:
            print("Real blocking needs Administrator rights: use Start-Capture-Helper.bat.", file=sys.stderr)
            return 2
        if args.block_after < 1:
            print("--block-after must be at least 1", file=sys.stderr)
            return 2
        rules_only = args.rules_only or not MODEL.is_file()
        helper = Helper(store, only, respond, rules_only=rules_only, block_after=args.block_after, remember=remember,
                        gateway=gateway)
        for request in store.waiting():                 # nothing asked before this window opened is carried out
            store.finish(request["seq"], "expired")
        print(f"\nREADY. Device: {only or 'enter it on the Live Monitor'}. Strongest response: {respond}. "
              f"Detection: {'rules only' if rules_only else 'Random Forest + rules'}.")
        print("Leave this window open and use Start / Stop on the Live Monitor. Ctrl+C closes it.\n", flush=True)
        try:
            while True:
                try:
                    helper.tick()
                except Exception as exc:  # noqa: BLE001 - e.g. a locked file; the next round tries again
                    print(f"helper: {exc}", flush=True)
                time.sleep(0.4)
        except KeyboardInterrupt:
            print("\nClosing: stopping the capture and removing its block ...", flush=True)
        finally:
            helper.close()
    finally:
        lock.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
