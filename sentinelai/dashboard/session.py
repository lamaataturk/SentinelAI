"""Who is signed in. The dashboard opens nothing without a valid session.

The login page (sentinelai/web/login.html, served by the API) sets an HttpOnly cookie for this host.
Streamlit receives it when the page connects, checks it against the same account database as the
API, and passes it to the API with every request. The API checks it again on every call.
"""
from __future__ import annotations

import os

import streamlit as st

from sentinelai.dashboard import theme
from sentinelai.platform.auth import COOKIE, AuthStore
from sentinelai.platform.config import AUTH_DB

USER_KEY = "_g_user"
TOKEN_KEY = "_g_token"


@st.cache_resource
def _open(path: str) -> AuthStore:
    return AuthStore(path)


def _store() -> AuthStore:
    return _open(os.environ.get("SENTINELAI_AUTH_DB") or str(AUTH_DB))


def user() -> str | None:
    """The signed-in name; None when a view runs on its own (tests)."""
    return (st.session_state.get(USER_KEY) or {}).get("username")


def role() -> str:
    """The person's role; administrator when a view runs on its own (tests)."""
    found = st.session_state.get(USER_KEY)
    return found["role"] if found else "administrator"


def sign_in_page(login_url: str, text: str = "Sign in to open the dashboard.") -> None:
    """Send the browser to the login page. The button is there for browsers that do not follow by themselves."""
    theme.html_block("<style>[data-testid='stSidebar'], [data-testid='stSidebarCollapsedControl'], "
                     "[data-testid='stExpandSidebarButton'] {display:none}</style>")
    theme.html_block(f"<div class='sx-gate'><h1>SentinelAI</h1><p>{theme.esc(text)}</p>"
                     f"<a class='sx-gate-go' href='{theme.esc(login_url)}' target='_self'>Go to the sign-in page</a></div>")
    try:
        st.html(f"<script>window.location.replace({login_url!r})</script>", unsafe_allow_javascript=True)
    except TypeError:            # an older Streamlit: the button above remains
        pass
    st.stop()


def sign_out() -> None:
    """Button callback: end the session everywhere. The next run finds none and leads to the sign-in page."""
    _store().logout(st.session_state.get(TOKEN_KEY), "dashboard")
    st.session_state.clear()


def require(login_url: str) -> str:
    """The session token of a signed-in person, or the sign-in page (and nothing after it runs)."""
    token = st.session_state.get(TOKEN_KEY) or st.context.cookies.get(COOKIE)
    try:
        found = _store().session(token)
    except RuntimeError as exc:  # argon2-cffi is missing: no login, so no dashboard
        theme.banner(str(exc), "error")
        st.stop()
    if found is None:
        st.session_state.clear()
        sign_in_page(login_url)
    st.session_state[TOKEN_KEY], st.session_state[USER_KEY] = token, found
    return token
