"""Start the SentinelAI APIs and the dashboard together (local only, behind the administrator login).

One dashboard, a Demo / Live selector in the sidebar. Two APIs run side by side on
separate databases, so demo fixtures and live agent output (and their containment actions)
can never be mixed:

    python scripts/run_platform.py              # demo + live APIs, dashboard opens in Demo mode
    python scripts/run_platform.py --init-demo  # initialise the demo database first
    python scripts/run_platform.py --mode live  # open the dashboard in Live mode
    python scripts/run_platform.py --network fox  # Live mode shows the real agent output of one test network
                                                  # (written by scripts/run_live_pipeline.py)

    python scripts/run_platform.py --mode live --with-capture --serve-lab auto --open
        the live presentation: also opens the capture helper in its own Administrator window (Windows asks),
        offers the harmless lab page to the other device, and opens the browser

Sign in:   http://127.0.0.1:8001/login   (the first start opens a page to create the administrator)
Dashboard: http://127.0.0.1:8501
Demo API:  http://127.0.0.1:8000         Live API:  http://127.0.0.1:8001
A GROQ_API_KEY in the shell or in the project's .env file gives the assistant written answers.
Stop everything with Ctrl+C.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def wait_for(url: str, seconds: float = 120) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # local: bypass proxies
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with opener.open(url, timeout=2) as response:
                if response.status == 200:
                    return True
        except OSError:
            time.sleep(0.5)
    return False


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        return probe.connect_ex(("127.0.0.1", port)) == 0


def running_build(live_port: int) -> str | None:
    """The version of the server that is running now; None for one from before versions were reported."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{live_port}/api/auth/state", timeout=3) as answer:
            return json.load(answer).get("build")
    except (OSError, ValueError):
        return None


def is_dataset(run: Path) -> bool:
    """A replay of a recorded dataset (AIT), as opposed to a session captured on this laptop."""
    from sentinelai.platform.sessions import live_status
    return ((live_status(run / "sentinelai_live.db") or {}).get("source_kind") or "replay") != "capture"


def setup_link(live_port: int) -> str:
    """The sign-in page. While there is no administrator, with a one-time code that lets this browser create the
    first one. The code goes into the address part that browsers never send, and only this launcher knows it."""
    from sentinelai.platform.auth import AuthStore
    from sentinelai.platform.config import AUTH_DB
    login = f"http://127.0.0.1:{live_port}/login"
    store = AuthStore(os.environ.get("SENTINELAI_AUTH_DB") or AUTH_DB)
    return login if store.has_admin() or store.cloud is not None else f"{login}#setup={store.one_time_link('setup')}"


def lan_address() -> str | None:
    """This laptop's address on the local network. Nothing is sent: a UDP socket only picks its route."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        except OSError:                 # no default route, e.g. a hotspot without internet
            pass
    try:
        found = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        found = []
    return next((ip for ip in found if ip.startswith(("192.168.", "10.", "172.")) and not ip.startswith("192.168.56.")), None)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the SentinelAI demo + live APIs and the dashboard locally.")
    parser.add_argument("--mode", choices=("demo", "live", "lab"), default=os.environ.get("SENTINELAI_MODE", "demo"),
                        help="mode the dashboard opens in (both APIs always run)")
    parser.add_argument("--api-port", type=int, default=8000, help="demo API port (default 8000)")
    parser.add_argument("--live-api-port", type=int, default=None, help="live API port (default: demo port + 1)")
    parser.add_argument("--dashboard-port", type=int, default=8501)
    parser.add_argument("--init-demo", action="store_true", help="run scripts/init_demo.py first")
    parser.add_argument("--network", help="show the real agent output of this test network, e.g. fox "
                        "(live mode; reads <runs>/<network>/sentinelai_live.db)")
    parser.add_argument("--runs", type=Path, default=None,
                        help="folder with one run_live_pipeline.py output folder per network")
    parser.add_argument("--with-capture", action="store_true",
                        help="also open the capture helper (Windows asks for Administrator rights for it alone)")
    parser.add_argument("--serve-lab", metavar="ADDRESS", help="also run 'lab_traffic.py serve' on this laptop's address "
                        "('auto' finds it), so the other device can send the harmless test traffic")
    parser.add_argument("--open", action="store_true", help="open the sign-in page in the browser")
    parser.add_argument("--with-lab", action="store_true", help="internal testing: also start the Attack Simulation Lab")
    args = parser.parse_args()
    args.with_lab = args.with_lab or args.mode == "lab"
    sys.path.insert(0, str(ROOT))
    from sentinelai.platform.config import load_env_file
    load_env_file()                     # GROQ_API_KEY etc. from .env (the shell wins)
    try:
        from sentinelai.platform.auth import AuthStore
        from sentinelai.platform.config import AUTH_DB
        AuthStore(os.environ.get("SENTINELAI_AUTH_DB") or AUTH_DB)       # creates or upgrades the accounts file once
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 2
    # Without a named network Live Mode shows the capture sessions, newest first.
    args.runs = (args.runs or ROOT / "outputs" / ("final_live" if args.network else "live_stream")).resolve()

    live_port = args.live_api_port or args.api_port + 1
    lab_port = live_port + 1            # Attack Simulation Lab API (its own database)
    dashboard_url = f"http://127.0.0.1:{args.dashboard_port}"
    base = dict(os.environ, PYTHONPATH=str(ROOT), SENTINELAI_DASHBOARD_URL=dashboard_url)
    for key in ("SENTINELAI_DB", "SENTINELAI_REPORTS_DIR", "SENTINELAI_FLOWS_CSV", "SENTINELAI_FINDINGS",
                "SENTINELAI_RUNS_DIR"):
        base.pop(key, None)             # set per API below, never shared between the modes
    demo_env = dict(base, SENTINELAI_MODE="demo", SENTINELAI_API_PORT=str(args.api_port),
                    SENTINELAI_API_URL=f"http://127.0.0.1:{args.api_port}")
    live_env = dict(base, SENTINELAI_MODE="live", SENTINELAI_API_PORT=str(live_port),
                    SENTINELAI_API_URL=f"http://127.0.0.1:{live_port}")
    if "SENTINELAI_DB" not in os.environ:      # monitoring sessions: one folder per capture
        live_env["SENTINELAI_RUNS_DIR"] = str(args.runs)
    # the lab API never takes the live run's overrides: it always uses data/platform/lab/
    lab_env = dict(base, SENTINELAI_MODE="lab", SENTINELAI_API_PORT=str(lab_port),
                   SENTINELAI_API_URL=f"http://127.0.0.1:{lab_port}")
    for key in ("SENTINELAI_DB", "SENTINELAI_REPORTS_DIR", "SENTINELAI_FLOWS_CSV", "SENTINELAI_FINDINGS"):
        if key in os.environ:           # explicit overrides describe the live run
            live_env[key] = os.environ[key]
    if args.network:
        run = args.runs / args.network
        database = run / "sentinelai_live.db"
        if not database.is_file():
            print(f"No agent output for '{args.network}' at {database}. Create it with:\n"
                  f"  python scripts/run_live_pipeline.py --features data/processed/features_{args.network}.csv.gz "
                  f"--model outputs/malak_random_forest.joblib --out {run}", file=sys.stderr)
            return 2
        # A copy such as "fox-reviewed" (scripts/demo_reviewed_escalation.py) uses fox's flows.
        flows = ROOT / "data" / "processed" / f"features_{args.network.split('-')[0]}.csv.gz"
        args.mode = "live"
        live_env.update(SENTINELAI_DB=str(database), SENTINELAI_REPORTS_DIR=str(run / "reports"),
                        SENTINELAI_FLOWS_CSV=str(flows) if flows.is_file() else "none")
    if args.open and _port_in_use(args.dashboard_port) and wait_for(f"http://127.0.0.1:{live_port}/api/health", 2):
        if args.network:
            print("SentinelAI is already open in another window. Close that window first, then start the replay again.",
                  file=sys.stderr)
            return 2
        from sentinelai.platform.config import build_id
        if running_build(live_port) != build_id():
            print("An OLDER version of SentinelAI is still running in another window.\n"
                  "Close every other SentinelAI, PowerShell and command window (or restart the laptop), "
                  "then double-click Start-SentinelAI.bat again.", file=sys.stderr)
            return 2
        print("SentinelAI is already running. Opening it in the browser.")          # a second double-click
        webbrowser.open(f"http://127.0.0.1:{live_port}/login")
        return 0
    if args.init_demo:
        code = subprocess.call([sys.executable, str(ROOT / "scripts" / "init_demo.py")], cwd=ROOT, env=demo_env)
        if code != 0:
            return code

    for port in (args.api_port, live_port, *((lab_port,) if args.with_lab else ()), args.dashboard_port):
        if _port_in_use(port):
            print(f"Port {port} is already in use (is SentinelAI already running?). Stop it first, "
                  "or pick other ports with --api-port / --live-api-port / --dashboard-port.", file=sys.stderr)
            return 2

    processes, helpers = [], []
    demo_api = subprocess.Popen([sys.executable, "-m", "sentinelai.platform.api"], cwd=ROOT, env=demo_env)
    processes.append(demo_api)
    live_api = subprocess.Popen([sys.executable, "-m", "sentinelai.platform.api"], cwd=ROOT, env=live_env)
    processes.append(live_api)
    if args.with_lab:
        processes.append(subprocess.Popen([sys.executable, "-m", "sentinelai.platform.api"], cwd=ROOT, env=lab_env))
    for name, port in (("demo", args.api_port), ("live", live_port), *((("lab", lab_port),) if args.with_lab else ())):
        if not wait_for(f"http://127.0.0.1:{port}/api/health"):
            print(f"The {name} API did not start. See the messages above.", file=sys.stderr)
            for process in processes:
                process.terminate()
            return 1
    dash_env = dict(base, SENTINELAI_MODE=args.mode,
                    SENTINELAI_DEMO_API_URL=f"http://127.0.0.1:{args.api_port}",
                    SENTINELAI_LIVE_API_URL=f"http://127.0.0.1:{live_port}",
                    SENTINELAI_LAB_API_URL=f"http://127.0.0.1:{lab_port}",
                    SENTINELAI_ENABLE_LAB="1" if args.with_lab else "0",
                    SENTINELAI_DATASET=args.network if args.network and is_dataset(args.runs / args.network) else "")
    if "SENTINELAI_DB" not in os.environ:
        dash_env["SENTINELAI_RUNS_DIR"] = str(args.runs)      # for "Start the live API now"
    dash_env.pop("SENTINELAI_API_URL", None)
    dashboard = subprocess.Popen(
        [sys.executable, "-m", "streamlit", "run", str(ROOT / "sentinelai" / "dashboard" / "app.py"),
         "--server.address", "127.0.0.1", "--server.port", str(args.dashboard_port)],
        cwd=ROOT, env=dash_env)
    processes.append(dashboard)
    wait_for(f"http://127.0.0.1:{args.dashboard_port}/_stcore/health")
    login = setup_link(live_port)
    if args.serve_lab:
        address = lan_address() if args.serve_lab == "auto" else args.serve_lab
        if address:                     # not part of the platform: if it cannot start, everything else keeps running
            helpers.append(subprocess.Popen([sys.executable, str(ROOT / "scripts" / "lab_traffic.py"), "serve", "--bind",
                                             address], cwd=ROOT))
        else:
            print("No network address found for --serve-lab; the lab page was not started.", file=sys.stderr)
    if args.with_capture:
        subprocess.call([sys.executable, str(ROOT / "scripts" / "capture_helper.py"), "--elevate"], cwd=ROOT)
    print(f"\nSentinelAI is running ({args.mode} mode{', session ' + args.network if args.network else ''})")
    print(f"  Sign in:   {login}")
    print(f"  Dashboard: {dashboard_url}")
    print(f"  APIs:      demo http://127.0.0.1:{args.api_port}, live http://127.0.0.1:{live_port}"
          + (f", lab http://127.0.0.1:{lab_port}" if args.with_lab else ""))
    if args.open:
        webbrowser.open(login)
    print("  Assistant: " + ("GROQ_API_KEY found (written answers)" if os.environ.get("GROQ_API_KEY", "").strip()
                             else "evidence extracts (written answers are optional: GROQ_API_KEY in .env)"))
    print("Press Ctrl+C to stop everything.\n")
    try:
        while all(process.poll() is None for process in processes):
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for process in reversed(processes := processes + helpers):
            if process.poll() is None:
                process.terminate()
        for process in reversed(processes):
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
