"""SentinelAI dashboard (Streamlit): two modes, Demo and Live, behind one login with three roles.

    python scripts/run_platform.py          # starts the demo API, the live API and this dashboard

Demo and Live are two API processes on separate databases (SENTINELAI_DEMO_API_URL, default
http://127.0.0.1:8000, and SENTINELAI_LIVE_API_URL, default http://127.0.0.1:8001); the selector picks
which one every page reads. Switching clears the page state of the other mode, so selections, answers
and decisions are never carried across. The Live Monitor is a page of the API itself (web.py), shown
here in a frame, so its event stream never makes Streamlit run again.

The Attack Simulation Lab stays available for internal tests with run_platform.py --with-lab.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:  # `streamlit run` puts only this folder on sys.path
    sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

from sentinelai.dashboard import nav, session, theme  # noqa: E402
from sentinelai.dashboard.client import ApiClient, ApiError  # noqa: E402
from sentinelai.dashboard.views import assistant, lab, sections  # noqa: E402
from sentinelai.dashboard.views.common import MODE_KEY  # noqa: E402
from sentinelai.platform.auth import allowed  # noqa: E402
from sentinelai.platform.config import dashboard_api_urls, load_env_file  # noqa: E402

LAB = os.environ.get("SENTINELAI_ENABLE_LAB") == "1"
VISIBLE_MODES = ("demo", "live") + (("lab",) if LAB else ())
MODE_LABELS = {"demo": "Demo", "live": "Live", "lab": "Lab"}
MODE_NOTES = {"demo": "Synthetic data, no real network", "live": "Real agents and captured traffic",
              "lab": "Synthetic flows, internal testing"}
DATASET = os.environ.get("SENTINELAI_DATASET", "")      # run_platform.py --network fox: recorded flows, never called live
if DATASET:
    MODE_LABELS["live"] = f"{DATASET.upper()} replay"
    MODE_NOTES["live"] = "Recorded AIT dataset, not live traffic"
CHOICE_KEY = "_g_mode_choice"
NEWEST = "(newest)"
ROLE_NAMES = {"administrator": "Administrator", "analyst": "Security Analyst", "viewer": "Viewer"}

st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide", initial_sidebar_state="auto")
theme.apply()
load_env_file()
API_URLS = dashboard_api_urls()
LOGIN_URL = f"{API_URLS['live']}/login"
token = session.require(LOGIN_URL)


def _switch_mode() -> None:
    """Mode selector callback: keep only global keys, so the two modes never share page state."""
    choice = st.session_state.get(CHOICE_KEY)
    if choice not in VISIBLE_MODES:              # the segmented control was clicked off: keep the mode
        st.session_state[CHOICE_KEY] = st.session_state.get(MODE_KEY, "demo")
        return
    if choice == st.session_state.get(MODE_KEY):
        return
    for key in list(st.session_state.keys()):
        if not str(key).startswith("_g_"):
            del st.session_state[key]
    st.session_state[MODE_KEY] = choice
    if choice == "live":                         # what one wants to see first in Live Mode
        st.session_state[nav.PENDING] = {"section": "monitor", "state": {}}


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
        if mode in ("demo", "lab"):     # explicit database overrides describe the live run only
            for key in ("SENTINELAI_DB", "SENTINELAI_REPORTS_DIR", "SENTINELAI_FLOWS_CSV", "SENTINELAI_FINDINGS",
                        "SENTINELAI_RUNS_DIR"):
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
    st.session_state["_g_api_clients"] = {m: ApiClient(url, token=token) for m, url in API_URLS.items()}
if MODE_KEY not in st.session_state:
    default = os.environ.get("SENTINELAI_MODE", "demo").strip().lower()
    st.session_state[MODE_KEY] = default if default in VISIBLE_MODES else "demo"
    st.session_state[CHOICE_KEY] = st.session_state[MODE_KEY]
    if default == "live" and not st.context.url.rstrip("/").count("/", 9):      # opened without a page address
        st.session_state[nav.PENDING] = {"section": "monitor", "state": {}}
mode = st.session_state[MODE_KEY]
api = st.session_state["_g_api_clients"][mode]
st.session_state["api_client"] = api             # every view reads the API of the selected mode only


pages = {
    "overview": st.Page(sections.overview_section, title="Overview", icon=":material/space_dashboard:", default=True),
    "monitor": st.Page(sections.monitor_section, title="Replay Monitor" if DATASET else "Live Monitor", icon=":material/monitoring:", url_path="monitor"),
    "history": st.Page(sections.history_section, title="Attack History", icon=":material/history:", url_path="history"),
    "ask": st.Page(assistant.page, title="Ask SentinelAI", icon=":material/forum:", url_path="ask"),
    "incidents": st.Page(sections.incidents_section, title="Incidents", icon=":material/manage_search:",
                         url_path="incidents"),
    "response": st.Page(sections.response_section, title="Response Center", icon=":material/shield:", url_path="response"),
    "report_list": st.Page(sections.reports_section, title="Reports", icon=":material/description:", url_path="reports"),
    "system": st.Page(sections.system_section, title="System", icon=":material/speed:", url_path="system"),
    "account": st.Page(sections.account_section, title="People & Account" if session.role() == "administrator" else "Account",
                       icon=":material/account_circle:", url_path="account"),
}
if LAB:
    pages["lab"] = st.Page(lab.render, title="Attack Simulation Lab", icon=":material/science:", url_path="lab")
nav.PAGES.clear()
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

FRAMES = ("monitor", "history", "account")       # pages of the API itself, with their own updates


def _pick_session() -> None:
    choice = st.session_state.get("_session_choice")
    try:
        api.post("/api/live/sessions/select", {"name": None if choice == NEWEST else choice})
    except ApiError as exc:
        st.toast(exc.detail)


def _session_picker() -> None:
    """Which recorded session the pages below Live Monitor show. The Live Monitor always shows what runs now."""
    data = api.get("/api/live/sessions", limit=100)
    names = [i["name"] for i in data["items"]]
    if not names or current in FRAMES:
        return
    options = [NEWEST] + names
    st.session_state["_session_choice"] = data["current"] if data["pinned"] and data["current"] in names else NEWEST
    st.selectbox("Session shown", options, key="_session_choice", on_change=_pick_session,
                 disabled=not allowed(session.role(), "analyst"),
                 format_func=lambda n: "Newest" if n == NEWEST else n)


with st.sidebar:
    st.segmented_control("Mode", list(VISIBLE_MODES), format_func=MODE_LABELS.get, key=CHOICE_KEY,
                         on_change=_switch_mode, label_visibility="collapsed")
    theme.html_block(f"<div class='sx-side-note'>{theme.esc(MODE_NOTES[mode] if health else 'The API is not answering')}</div>")
    for key, page in pages.items():
        if key != "lab" or mode == "lab":        # the lab page belongs to the lab database only
            st.page_link(page)
    if mode == "live" and health:
        _session_picker()
    theme.html_block(f"<div class='sx-side-user'>{theme.esc(session.user())}<b>{ROLE_NAMES[session.role()]}</b></div>")
    st.button("Sign out", icon=":material/logout:", key="_sign_out", on_click=session.sign_out, use_container_width=True,
              help="Ends your session and returns to the login page")

if health is None:
    theme.banner(f"The {mode} API at {api.base_url} is not answering. {health_error or ''}", "error")
    host, _, port = api.base_url.split("://", 1)[-1].partition(":")
    if host in ("127.0.0.1", "localhost") and port.isdigit():
        if st.button(f"Start the {mode} API now", type="primary", key="_g_start_api"):
            with st.spinner(f"Starting the {mode} API on port {port}"):
                started, message = _start_local_api(mode, int(port), api)
            (st.success if started else st.error)(message)
            if started:
                st.rerun()
    st.stop()
if health["mode"] != mode:
    # Never show one mode's data under the other mode's label.
    theme.banner(f"The API at {api.base_url} serves {health['mode']} data, but {MODE_LABELS[mode]} is selected. "
                 f"Nothing is shown so the two modes cannot be mixed. Point SENTINELAI_{mode.upper()}_API_URL at "
                 f"the {mode} API (python scripts/run_platform.py starts both).", "error")
    st.stop()


@st.fragment(run_every=1.5)
def _follow() -> None:
    """Run the page again only when the agents stored something new, so an idle page fetches nothing."""
    try:
        version = api.get("/api/live/version", fresh=True)["version"]
    except ApiError as exc:
        if exc.status == 401:
            st.rerun()
        return
    before = st.session_state.get("_data_version")
    st.session_state["_data_version"] = version
    if before is not None and before != version:
        st.rerun()


if mode == "live" and current not in FRAMES:
    _follow()
try:
    navigation.run()
finally:
    if current not in (*FRAMES, "ask"):
        assistant.floating_panel()
