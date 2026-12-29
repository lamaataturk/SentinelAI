"""Start the SentinelAI APIs and the dashboard together (local only).

One dashboard, a global Demo / Live selector in the sidebar. Two APIs run side by side on
separate databases, so demo fixtures and live agent output (and their containment actions)
can never be mixed:

    python scripts/run_platform.py              # demo + live APIs, dashboard opens in Demo mode
    python scripts/run_platform.py --init-demo  # initialise the demo database first
    python scripts/run_platform.py --mode live  # open the dashboard in Live mode
    python scripts/run_platform.py --network fox  # Live mode shows the real agent output of one test network
                                                  # (written by scripts/run_live_pipeline.py)

Demo API:  http://127.0.0.1:8000   (docs at /docs)
Live API:  http://127.0.0.1:8001
Dashboard: http://127.0.0.1:8501
A GROQ_API_KEY in the shell or in the project's .env file gives the assistant written answers.
Stop everything with Ctrl+C.
"""
from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def wait_for(url: str, seconds: float = 30) -> bool:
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
    parser.add_argument("--runs", type=Path, default=ROOT / "outputs" / "final_live",
                        help="folder with one run_live_pipeline.py output folder per network")
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT))
    from sentinelai.platform.config import load_env_file
    load_env_file()                     # GROQ_API_KEY etc. from .env (the shell wins)

    live_port = args.live_api_port or args.api_port + 1
    lab_port = live_port + 1            # Attack Simulation Lab API (its own database)
    base = dict(os.environ, PYTHONPATH=str(ROOT))
    for key in ("SENTINELAI_DB", "SENTINELAI_REPORTS_DIR", "SENTINELAI_FLOWS_CSV", "SENTINELAI_FINDINGS"):
        base.pop(key, None)             # set per API below, never shared between the modes
    demo_env = dict(base, SENTINELAI_MODE="demo", SENTINELAI_API_PORT=str(args.api_port),
                    SENTINELAI_API_URL=f"http://127.0.0.1:{args.api_port}")
    live_env = dict(base, SENTINELAI_MODE="live", SENTINELAI_API_PORT=str(live_port),
                    SENTINELAI_API_URL=f"http://127.0.0.1:{live_port}")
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
    if args.init_demo:
        code = subprocess.call([sys.executable, str(ROOT / "scripts" / "init_demo.py")], cwd=ROOT, env=demo_env)
        if code != 0:
            return code

    for port in (args.api_port, live_port, lab_port, args.dashboard_port):
        if _port_in_use(port):
            print(f"Port {port} is already in use (is SentinelAI already running?). Stop it first, "
                  "or pick other ports with --api-port / --live-api-port / --dashboard-port.", file=sys.stderr)
            return 2

    processes = []
    demo_api = subprocess.Popen([sys.executable, "-m", "sentinelai.platform.api"], cwd=ROOT, env=demo_env)
    processes.append(demo_api)
    live_api = subprocess.Popen([sys.executable, "-m", "sentinelai.platform.api"], cwd=ROOT, env=live_env)
    processes.append(live_api)
    lab_api = subprocess.Popen([sys.executable, "-m", "sentinelai.platform.api"], cwd=ROOT, env=lab_env)
    processes.append(lab_api)
    for name, port in (("demo", args.api_port), ("live", live_port), ("lab", lab_port)):
        if not wait_for(f"http://127.0.0.1:{port}/api/health"):
            print(f"The {name} API did not start. See the messages above.", file=sys.stderr)
            for process in processes:
                process.terminate()
            return 1
    dash_env = dict(base, SENTINELAI_MODE=args.mode,
                    SENTINELAI_DEMO_API_URL=f"http://127.0.0.1:{args.api_port}",
                    SENTINELAI_LIVE_API_URL=f"http://127.0.0.1:{live_port}",
                    SENTINELAI_LAB_API_URL=f"http://127.0.0.1:{lab_port}")
    dash_env.pop("SENTINELAI_API_URL", None)
    dashboard = subprocess.Popen(
        [sys.executable, "-m", "streamlit", "run", str(ROOT / "sentinelai" / "dashboard" / "app.py"),
         "--server.address", "127.0.0.1", "--server.port", str(args.dashboard_port)],
        cwd=ROOT, env=dash_env)
    processes.append(dashboard)
    wait_for(f"http://127.0.0.1:{args.dashboard_port}/_stcore/health")
    print(f"\nSentinelAI (dashboard opens in {args.mode} mode{', live network ' + args.network if args.network else ''})")
    print(f"  Demo API:  http://127.0.0.1:{args.api_port}  (docs: /docs)")
    print(f"  Live API:  http://127.0.0.1:{live_port}")
    print(f"  Lab API:   http://127.0.0.1:{lab_port}  (Attack Simulation Lab, synthetic flows, data/platform/lab/)")
    print(f"  Dashboard: http://127.0.0.1:{args.dashboard_port}")
    print("  Assistant: " + ("GROQ_API_KEY found (written answers)" if os.environ.get("GROQ_API_KEY", "").strip()
                             else "no GROQ_API_KEY (cited evidence extracts only)"))
    print("Press Ctrl+C to stop everything.\n")
    try:
        while all(process.poll() is None for process in processes):
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for process in reversed(processes):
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
