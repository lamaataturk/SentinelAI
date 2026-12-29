"""SentinelAI analyst dashboard (Streamlit): one dashboard, a global Demo / Live selector.

    python scripts/run_platform.py          # starts the demo API, the live API and this dashboard

or by hand:

    python -m streamlit run sentinelai/dashboard/app.py

The dashboard only talks to the FastAPI backends. Demo and Live are two API processes on
separate databases (SENTINELAI_DEMO_API_URL, default http://127.0.0.1:8000, and
SENTINELAI_LIVE_API_URL, default http://127.0.0.1:8001); the selector picks which one every
page reads. The pages, components and layout are the same in both modes. Switching mode
clears the page state of the other mode, so selections, answers and containment decisions
are never carried across.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:  # `streamlit run` puts only this folder on sys.path
    sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

from sentinelai.dashboard import nav, theme  # noqa: E402
from sentinelai.dashboard.client import ApiClient, ApiError  # noqa: E402
from sentinelai.dashboard.views import assistant, lab, sections  # noqa: E402
from sentinelai.dashboard.views.common import MODE_KEY  # noqa: E402
from sentinelai.platform.config import MODES, dashboard_api_urls, load_env_file  # noqa: E402

MODE_LABELS = {"demo": "Demo Mode", "live": "Live Mode", "lab": "Lab"}
MODE_NOTES = {"demo": "Synthetic demonstration data", "live": "Actual agent output",
              "lab": "Attack Simulation Lab: SYNTHETIC flows through the real agents"}
CHOICE_KEY = "_g_mode_choice"

st.set_page_config(page_title="SentinelAI · SOC Dashboard", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")
theme.apply()
load_env_file()


def _switch_mode() -> None:
    """Mode selector callback: keep only global keys, so the two modes never share page state."""
    choice = st.session_state.get(CHOICE_KEY)
    if choice not in MODES:                      # the segmented control was clicked off: keep the mode
        st.session_state[CHOICE_KEY] = st.session_state.get(MODE_KEY, "demo")
        return
    if choice == st.session_state.get(MODE_KEY):
        return
    for key in list(st.session_state.keys()):
        if not str(key).startswith("_g_"):
            del st.session_state[key]
    st.session_state[MODE_KEY] = choice


@st.cache_resource
def _api_overrides() -> dict:
    """mode -> address of an updated API this dashboard started in place of an outdated one."""
    return {}


def _free_port() -> int:
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@st.cache_resource
def _local_api_processes() -> dict:
    """API processes this dashboard started (one per mode, shared by every browser session)."""
    return {}


def _start_local_api(mode: str, port: int, api_client: ApiClient) -> tuple[bool, str]:
    """Start the missing local API of one mode (its own database, as run_platform.py does) and wait for it."""
    import atexit
    import os
    import subprocess
    import time

    processes = _local_api_processes()
    process = processes.get(f"{mode}:{port}")
    if process is None or process.poll() is not None:
        env = dict(os.environ, SENTINELAI_MODE=mode, SENTINELAI_API_PORT=str(port),
                   SENTINELAI_API_URL=f"http://127.0.0.1:{port}", PYTHONPATH=str(ROOT))
        if mode in ("demo", "lab"):   # explicit database overrides describe the live run only
            for key in ("SENTINELAI_DB", "SENTINELAI_REPORTS_DIR", "SENTINELAI_FLOWS_CSV", "SENTINELAI_FINDINGS"):
                env.pop(key, None)
        log_path = ROOT / "data" / "platform" / f"{mode}_api.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log = open(log_path, "ab")
        process = subprocess.Popen([sys.executable, "-m", "sentinelai.platform.api"], cwd=ROOT, env=env,
                                   stdout=log, stderr=subprocess.STDOUT)
        processes[f"{mode}:{port}"] = process
        atexit.register(lambda p=process: p.poll() is None and p.terminate())
    deadline = time.time() + 45
    while time.time() < deadline:
        if process.poll() is not None:
            log_path = ROOT / "data" / "platform" / f"{mode}_api.log"
            tail = log_path.read_text(errors="replace")[-600:] if log_path.exists() else ""
            return False, f"The {mode} API stopped on start (exit code {process.returncode}). Log: {tail}"
        try:
            if api_client.get("/api/health").get("mode") == mode:
                return True, f"The {mode} API is running on port {port}."
        except ApiError:
            pass
        time.sleep(0.5)
    return False, f"The {mode} API did not answer within 45 s; see data/platform/{mode}_api.log."


if "_g_api_clients" not in st.session_state:
    st.session_state["_g_api_clients"] = {mode: ApiClient(url) for mode, url in dashboard_api_urls().items()}
for _mode, _url in _api_overrides().items():          # an updated API replaced an outdated one
    if st.session_state["_g_api_clients"][_mode].base_url != _url:
        st.session_state["_g_api_clients"][_mode] = ApiClient(_url)
if MODE_KEY not in st.session_state:
    import os
    default = os.environ.get("SENTINELAI_MODE", "demo").strip().lower()
    st.session_state[MODE_KEY] = default if default in MODES else "demo"
    st.session_state[CHOICE_KEY] = st.session_state[MODE_KEY]
mode = st.session_state[MODE_KEY]
api = st.session_state["_g_api_clients"][mode]
st.session_state["api_client"] = api        # every view reads the API of the selected mode only

pages = {
    "overview": st.Page(sections.overview_section, title="Overview", icon=":material/space_dashboard:",
                        default=True),
    "detection": st.Page(sections.detection_section, title="Detection", icon=":material/monitoring:",
                         url_path="detection"),
    "incidents": st.Page(sections.incidents_section, title="Incidents", icon=":material/manage_search:",
                         url_path="incidents"),
    "response": st.Page(sections.response_section, title="Response & Control", icon=":material/shield:",
                        url_path="response"),
    "system": st.Page(sections.system_section, title="System & Performance", icon=":material/settings:",
                      url_path="system"),
    "lab": st.Page(lab.render, title="Attack Simulation Lab", icon=":material/science:", url_path="lab"),
}
nav.PAGES.update(pages)
navigation = st.navigation(list(pages.values()), position="hidden")
current = next((key for key, page in pages.items()
                if page is navigation or getattr(page, "_script_hash", 1) == getattr(navigation, "_script_hash", 2)),
               None)
nav.apply_pending(current)

st.logo(str(Path(__file__).with_name("assets") / "logo.svg"), size="large")

health, health_error = None, None
try:
    health = api.get("/api/health")
except ApiError as exc:
    health_error = exc.detail

with st.sidebar:
    st.segmented_control("Data mode", list(MODES), format_func=MODE_LABELS.get, key=CHOICE_KEY,
                         on_change=_switch_mode, label_visibility="collapsed")
    st.caption(MODE_NOTES[mode])
    if health:
        source = health["data_source"]
        source_label = {"fixtures": "Demo data (synthetic)", "agents": "Agent output",
                        "lab_synthetic": "Lab: synthetic flows", "uninitialised": "Not initialised"}.get(source, source)
        theme.html_block(theme.badge("API online", "#22C55E")
                         + theme.badge(f"Mode: {health['mode']}", "#3B82F6")
                         + theme.badge(source_label, "#EAB308" if source in ("fixtures", "lab_synthetic") else "#94A3B8"))
    else:
        theme.html_block(theme.badge("API offline", "#EF4444"))
    st.divider()
    for key, page in pages.items():
        if key != "lab" or mode == "lab":           # the lab page belongs to the lab database only
            st.page_link(page)
    st.divider()
    # Filled after the page has run, so the "Selected incident" scope reflects the incident the
    # page selected in THIS run (it lagged one run behind, e.g. right after a mode switch).
    assistant_slot = st.container() if health and health["mode"] == mode else None
    if st.button("Refresh data", key="_g_refresh"):
        st.rerun()

if health is None:
    theme.mode_bar(mode, f"{MODE_LABELS[mode]} API at {api.base_url} is not reachable")
    theme.banner(f"Backend not reachable ({mode} API at {api.base_url}). {health_error or ''} "
                 "Demo and Live each need their own API (python scripts/run_platform.py starts both).", "error")
    host, _, port = api.base_url.split("://", 1)[-1].partition(":")
    if host in ("127.0.0.1", "localhost") and port.isdigit():
        if st.button(f"Start the {mode} API now", type="primary", key="_g_start_api"):
            with st.spinner(f"Starting the {mode} API on port {port}…"):
                started, message = _start_local_api(mode, int(port), api)
            (st.success if started else st.error)(message)
            if started:
                st.rerun()
        st.caption("Or start it yourself in a second PowerShell window (project folder, .venv active), "
                   "then press Refresh data:")
        st.code(f'$env:SENTINELAI_MODE="{mode}"; $env:SENTINELAI_API_PORT="{port}"; python -m sentinelai.platform.api',
                language="powershell", wrap_lines=True)
    st.stop()
if health["mode"] != mode:
    # Never show one mode's data under the other mode's label.
    theme.mode_bar(mode)
    theme.banner(f"The API at {api.base_url} serves {health['mode']} data, but {MODE_LABELS[mode]} is selected. "
                 f"Nothing is shown so the two modes cannot be mixed. Point SENTINELAI_{mode.upper()}_API_URL at "
                 f"the {mode} API (python scripts/run_platform.py starts both).", "error")
    st.stop()
try:   # an API started before the dashboard update lacks its fixes (general questions, retrieval errors)
    _outdated = "mode" not in api.get("/api/assistant/status")
except ApiError:
    _outdated = False
if _outdated:
    host = api.base_url.split("://", 1)[-1].partition(":")[0]
    theme.banner(f"The {mode} API at {api.base_url} is running code from before the dashboard update (it was "
                 "started earlier), so the assistant cannot answer general questions there. Restart SentinelAI "
                 "(Ctrl+C, then python scripts/run_platform.py), or start an updated API now.", "warn")
    if host in ("127.0.0.1", "localhost") and st.button(f"Start an updated {mode} API", key="_g_update_api"):
        port = _free_port()
        new_client = ApiClient(f"http://127.0.0.1:{port}")
        with st.spinner(f"Starting the updated {mode} API on port {port}…"):
            started, message = _start_local_api(mode, port, new_client)
        if started:
            _api_overrides()[mode] = new_client.base_url
            st.session_state["_g_api_clients"][mode] = new_client
            st.rerun()
        st.error(message)
if health["data_source"] == "uninitialised":           # normal pages show no mode bar (sidebar shows the mode)
    theme.mode_bar(mode, "database not initialised")
try:
    navigation.run()
finally:
    if assistant_slot is not None:
        with assistant_slot:
            assistant.sidebar_panel()
