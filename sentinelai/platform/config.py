"""L-6: platform settings (database, reports folder, flow evidence, API address).

Everything can be changed with environment variables, so switching from the
fixture demo to real agent output never needs a code change:

    SENTINELAI_MODE         demo (default) or live
    SENTINELAI_DB           SQLite shared-memory file
    SENTINELAI_REPORTS_DIR  folder the Reporting Agent writes to
    SENTINELAI_FLOWS_CSV    feature file (.csv or .csv.gz), or a folder of
                            features_<network> files, whose flow_id column is
                            used to check "flow:" evidence references
                            ("none" = do not check)
    SENTINELAI_API_URL      address the dashboard uses to reach the API of SENTINELAI_MODE
    SENTINELAI_DEMO_API_URL / SENTINELAI_LIVE_API_URL
                            addresses of the demo and live APIs; the dashboard's global
                            Demo / Live selector talks to one of them at a time
                            (defaults: http://127.0.0.1:8000 and http://127.0.0.1:8001)
    SENTINELAI_RUNS_DIR     live mode: folder holding one sub-folder per monitoring session
    SENTINELAI_AUTH_DB      accounts and login sessions (default data/platform/auth/auth.db)
    SENTINELAI_DASHBOARD_URL  where the login page sends an administrator (default http://127.0.0.1:8501)
    SENTINELAI_API_HOST     address the API listens on (default 127.0.0.1)
    SENTINELAI_API_PORT     port the API listens on (default 8000)
    SENTINELAI_ALLOWED_HOSTS  comma-separated host names the API answers to
                            (default: 127.0.0.1, localhost and the API host;
                            "*" turns the check off)

Demo and live data always use different files, so demo fixtures can never be
mixed into (or overwrite) a database written by the real agents.

A `.env` file in the project root (for example `GROQ_API_KEY=...`) is read by the API and
dashboard entry points (load_env_file); variables already set in the shell win.
"""
from __future__ import annotations

import csv
import gzip
import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = ROOT / "fixtures"
PLATFORM_DATA_DIR = ROOT / "data" / "platform"
AUTH_DB = PLATFORM_DATA_DIR / "auth" / "auth.db"

MODES = ("demo", "live", "lab")
LOCAL_HOSTS = ("127.0.0.1", "localhost")

_DEFAULTS = {
    "demo": {
        "db": PLATFORM_DATA_DIR / "demo" / "sentinelai_demo.db",
        "reports": PLATFORM_DATA_DIR / "demo" / "reports",
        "flows": FIXTURES_DIR / "features_sample.csv",
    },
    "live": {
        "db": PLATFORM_DATA_DIR / "live" / "sentinelai.db",
        "reports": PLATFORM_DATA_DIR / "live" / "reports",
        "flows": None,
    },
    # Attack Simulation Lab: its own database, written only by the lab runner (synthetic flows)
    "lab": {
        "db": PLATFORM_DATA_DIR / "lab" / "sentinelai_lab.db",
        "reports": PLATFORM_DATA_DIR / "lab" / "reports",
        "flows": None,
    },
}


@dataclass(frozen=True)
class Settings:
    mode: str
    db_path: Path
    reports_dir: Path
    flows_csv: Path | None
    api_url: str = "http://127.0.0.1:8000"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    # Host header values the API accepts. None skips the check (tests and
    # in-process use); from_env() always sets it.
    allowed_hosts: tuple[str, ...] | None = None
    # Behavioural findings (scripts/evaluate_investigation_findings.py output). None looks for
    # behavioral_findings.json next to the database; a missing file means "no findings".
    findings_path: Path | None = None
    # Live mode: folder with one sub-folder per monitoring session (sentinelai/platform/sessions.py).
    runs_dir: Path | None = None
    # Accounts and sessions of the login. None (tests, in-process use) serves without a login;
    # from_env(), which every started API uses, always sets it, so it cannot be switched off.
    auth_db: Path | None = None
    dashboard_url: str = "http://127.0.0.1:8501"

    def __post_init__(self):
        if self.mode not in MODES:
            raise ValueError(f"SENTINELAI_MODE must be one of {MODES}, not {self.mode!r}")

    @classmethod
    def for_mode(cls, mode: str = "demo", **overrides) -> "Settings":
        if mode not in MODES:
            raise ValueError(f"SENTINELAI_MODE must be one of {MODES}, not {mode!r}")
        defaults = _DEFAULTS[mode]
        values = {
            "mode": mode,
            "db_path": defaults["db"],
            "reports_dir": defaults["reports"],
            "flows_csv": defaults["flows"],
        }
        values.update(overrides)
        if mode == "live" and "flows_csv" not in overrides:
            values["flows_csv"] = default_live_flows(Path(values["db_path"]))
        return cls(**values)

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        mode = env.get("SENTINELAI_MODE", "demo").strip().lower()
        overrides: dict = {}
        if env.get("SENTINELAI_DB"):
            overrides["db_path"] = Path(env["SENTINELAI_DB"])
        if env.get("SENTINELAI_REPORTS_DIR"):
            overrides["reports_dir"] = Path(env["SENTINELAI_REPORTS_DIR"])
        if "SENTINELAI_FLOWS_CSV" in env:
            value = env["SENTINELAI_FLOWS_CSV"].strip()
            overrides["flows_csv"] = None if value.lower() in ("", "none") else Path(value)
        if env.get("SENTINELAI_FINDINGS"):
            overrides["findings_path"] = Path(env["SENTINELAI_FINDINGS"])
        host = env.get("SENTINELAI_API_HOST", "127.0.0.1")
        port = int(env.get("SENTINELAI_API_PORT", "8000"))
        overrides["api_host"] = host
        overrides["api_port"] = port
        overrides["api_url"] = env.get("SENTINELAI_API_URL", f"http://127.0.0.1:{port}").rstrip("/")
        allowed = [name.strip() for name in env.get("SENTINELAI_ALLOWED_HOSTS", "").split(",") if name.strip()]
        if not allowed:
            allowed = list(LOCAL_HOSTS)
            if host not in allowed and host not in ("0.0.0.0", "::"):
                allowed.append(host)
        overrides["allowed_hosts"] = tuple(allowed)
        overrides["auth_db"] = Path(env.get("SENTINELAI_AUTH_DB") or AUTH_DB)
        overrides["dashboard_url"] = env.get("SENTINELAI_DASHBOARD_URL", "http://127.0.0.1:8501").rstrip("/")
        if mode == "live" and env.get("SENTINELAI_RUNS_DIR"):
            overrides["runs_dir"] = Path(env["SENTINELAI_RUNS_DIR"])
        return cls.for_mode(mode, **overrides)


def default_live_flows(db_path: Path, processed_dir: Path | None = None) -> Path | None:
    """The feature file of the network a live run replayed: live_summary.json next to the
    database names the network, and data/processed/features_<network>.csv.gz holds its flows.
    None when either is missing (flow references are then reported as not checked)."""
    import json
    summary = Path(db_path).parent / "live_summary.json"
    try:
        network = json.loads(summary.read_text(encoding="utf-8")).get("network")
    except (OSError, ValueError, AttributeError):
        return None
    if not network or not str(network).replace("_", "").replace("-", "").isalnum():
        return None
    folder = processed_dir or (ROOT / "data" / "processed")
    for suffix in (".csv.gz", ".csv"):
        candidate = folder / f"features_{str(network).split('-')[0]}{suffix}"
        if candidate.is_file():
            return candidate
    return None


DEFAULT_MODE_PORTS = {"demo": 8000, "live": 8001, "lab": 8002}


def load_env_file(path: Path | None = None) -> bool:
    """Read KEY=VALUE lines from the project's .env (never overriding the shell). True if read.

    Uses python-dotenv when installed; otherwise a minimal parser (no interpolation)."""
    path = Path(path) if path else ROOT / ".env"
    if not path.is_file():
        return False
    try:
        from dotenv import load_dotenv
        load_dotenv(path, override=False)
        return True
    except ImportError:
        pass
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.removeprefix("export ").partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value
    return True


def dashboard_api_urls(env=None) -> dict[str, str]:
    """API address for each mode, as the dashboard's Demo / Live selector uses them.

    SENTINELAI_DEMO_API_URL / SENTINELAI_LIVE_API_URL win; otherwise SENTINELAI_API_URL is the
    address of SENTINELAI_MODE's API (the single-API setup), and the other mode gets its default port."""
    env = os.environ if env is None else env
    default_mode = env.get("SENTINELAI_MODE", "demo").strip().lower() or "demo"
    urls = {}
    for mode in MODES:
        url = env.get(f"SENTINELAI_{mode.upper()}_API_URL", "").strip()
        if not url and mode == default_mode and env.get("SENTINELAI_API_URL"):
            url = env["SENTINELAI_API_URL"].strip()
        urls[mode] = (url or f"http://127.0.0.1:{DEFAULT_MODE_PORTS[mode]}").rstrip("/")
    return urls


FLOW_FILE_SUFFIXES = (".csv", ".csv.gz")


def _flow_files(path: Path) -> list[Path]:
    """The feature file itself, or every features_<network> file in a folder."""
    if path.is_dir():
        return sorted(p for p in path.iterdir()
                      if p.name.startswith("features_") and p.name.endswith(FLOW_FILE_SUFFIXES))
    return [path] if path.is_file() else []


def load_flow_ids(flows_csv: Path | None) -> set[str] | None:
    """flow_id values from a feature file (.csv or Habiba's .csv.gz) or from every
    features_<network> file in a folder; None when nothing is configured or found."""
    if flows_csv is None:
        return None
    files = _flow_files(Path(flows_csv))
    if not files:
        return None
    flow_ids: set[str] = set()
    for path in files:
        opener = gzip.open if path.name.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)
            if "flow_id" not in (reader.fieldnames or []):
                raise ValueError(f"{path.name} has no flow_id column")
            flow_ids.update(row["flow_id"] for row in reader if row.get("flow_id"))
    return flow_ids


def build_id() -> str:
    """Changes when a program or page file changes. A running server keeps the one it started with."""
    package = Path(__file__).resolve().parents[1]
    files = [p for p in package.rglob("*") if p.suffix in (".py", ".js", ".css", ".html")]
    return f"{len(files)}-{max(p.stat().st_mtime_ns for p in files)}"
