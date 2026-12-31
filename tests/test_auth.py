"""Administrator login: accounts, sessions, rate limit, CSRF, protected API and recorded identity."""
import sqlite3
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from sentinelai.platform.api import create_app
from sentinelai.platform.auth import ABSOLUTE_S, COOKIE, IDLE_S, AuthError, AuthStore, password_problem
from sentinelai.platform.config import Settings

NAME, PASSWORD = "lab.admin", "a-long-test-passphrase"


class Clock:
    now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def store(tmp_path):
    s = AuthStore(tmp_path / "auth.db", clock=Clock())
    s.set_password(NAME, PASSWORD)
    return s


@pytest.fixture
def web(demo_settings, tmp_path):
    AuthStore(tmp_path / "auth.db").set_password(NAME, PASSWORD)
    with TestClient(create_app(replace(demo_settings, auth_db=tmp_path / "auth.db"))) as client:
        yield client


def sign_in(web, password=PASSWORD):
    return web.post("/api/auth/login", json={"username": NAME, "password": password})


def csrf(web):
    return {"X-CSRF-Token": web.get("/api/auth/session").json()["csrf"]}


def test_only_an_argon2_hash_is_stored_and_there_is_no_default_account(tmp_path, store):
    assert not AuthStore(tmp_path / "new.db").has_admin()
    raw = store.path.read_bytes()
    assert PASSWORD.encode() not in raw and b"$argon2id$" in raw
    token = store.login(NAME, PASSWORD)["token"]
    assert token.encode() not in store.path.read_bytes()
    with pytest.raises(ValueError):
        store.set_password(NAME, PASSWORD)            # an existing account is not replaced silently


@pytest.mark.parametrize("bad", ["short", "aaaaaaaaaaaaaaaa", f"my-{NAME}-password", "x" * 300])
def test_weak_passwords_are_refused(bad):
    assert password_problem(bad, NAME)


def test_sessions_end_when_idle_at_the_limit_after_logout_and_after_a_reset(store):
    token = store.login(NAME, PASSWORD)["token"]
    store.clock.now += IDLE_S - 60
    assert store.session(token)["username"] == NAME
    store.clock.now += IDLE_S + 1
    assert store.session(token) is None
    token, start = store.login(NAME, PASSWORD)["token"], store.clock.now
    while store.clock.now < start + ABSOLUTE_S - 1:
        assert store.session(token)
        store.clock.now += IDLE_S / 2
    assert store.session(token) is None
    token = store.login(NAME, PASSWORD)["token"]
    store.logout(token)
    assert store.session(token) is None and store.session("made-up") is None and store.session(None) is None
    token = store.login(NAME, PASSWORD)["token"]
    store.set_password(NAME, "another-long-passphrase", replace=True)
    assert store.session(token) is None


def test_watching_the_monitor_does_not_keep_a_session_alive(store):
    token = store.login(NAME, PASSWORD)["token"]
    for _ in range(10):
        store.clock.now += IDLE_S / 9
        alive = store.session(token, touch=False)
    assert alive is None


def test_repeated_failures_pause_the_login_even_for_the_right_password(store):
    for _ in range(5):
        with pytest.raises(AuthError) as wrong:
            store.login(NAME, "wrong-password-1")
        assert wrong.value.status == 401
    with pytest.raises(AuthError) as paused:
        store.login(NAME, PASSWORD)
    assert paused.value.status == 429 and 0 < paused.value.retry_after <= 31
    store.clock.now += 31
    assert store.login(NAME, PASSWORD)["username"] == NAME
    assert "login_blocked" in {e["event"] for e in store.audit_log()}


def test_an_unknown_name_gets_the_same_answer_as_a_wrong_password(web):
    wrong = sign_in(web, "wrong-password-1")
    unknown = web.post("/api/auth/login", json={"username": "nobody", "password": PASSWORD})
    assert wrong.status_code == unknown.status_code == 401 and wrong.json() == unknown.json()


@pytest.mark.parametrize("path", ["/api/incidents", "/api/system", "/api/live/snapshot", "/api/live/stream", "/api/capture",
                                  "/api/auth/audit", "/api/auth/session", "/openapi.json", "/api/reports", "/api/anything"])
def test_nothing_is_readable_without_a_session(web, path):
    r = web.get(path, follow_redirects=False)
    assert r.status_code in (401, 303) and "incident" not in r.text.lower()


def test_pages_lead_to_the_login_and_changes_are_refused(web):
    r = web.get("/monitor", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=monitor"
    assert web.get("/docs", follow_redirects=False).status_code == 303
    for path in ("/api/demo/reset", "/api/containment/act-0000000000000000/undo", "/api/capture/start", "/api/reviews"):
        assert web.post(path, json={}).status_code == 401
    assert web.get("/api/incidents", headers={"Authorization": "Bearer made-up"}).status_code == 401
    assert web.get("/api/incidents", cookies={COOKIE: "made-up"}).status_code == 401


def test_login_cookie_flags_and_logout(web):
    r = sign_in(web)
    cookie = r.headers["set-cookie"].lower()
    assert r.status_code == 200 and "httponly" in cookie and "samesite=strict" in cookie
    assert "token" not in r.json()
    assert web.get("/api/incidents").status_code == 200
    old = web.cookies.get(COOKIE)
    assert web.post("/api/auth/logout", headers=csrf(web)).status_code == 200
    web.cookies.clear()
    assert web.get("/api/incidents", cookies={COOKIE: old}).status_code == 401      # revoked on the server


def test_cookie_requests_need_the_csrf_token_and_the_same_origin(web):
    sign_in(web)
    action = next(i for i in web.get("/api/containment").json()["items"] if i["action"] == "block_ip")["action_id"]
    url = f"/api/containment/{action}/undo"
    assert web.post(url, json={}).status_code == 403
    assert web.post(url, json={}, headers={"X-CSRF-Token": "0" * 64}).status_code == 403
    assert web.post(url, json={}, headers={**csrf(web), "Origin": "http://evil.example"}).status_code == 403
    assert web.post(url, json={}, headers={**csrf(web), "Sec-Fetch-Site": "same-site"}).status_code == 403
    assert web.post("/api/auth/login", json={"username": NAME, "password": PASSWORD},
                    headers={"Origin": "http://127.0.0.1:9999"}).status_code == 403
    assert web.post(url, json={}, headers=csrf(web)).status_code == 201


def test_the_signed_in_administrator_is_recorded_not_the_name_in_the_request(web):
    sign_in(web)
    action = next(i for i in web.get("/api/containment").json()["items"] if i["action"] == "block_ip")["action_id"]
    r = web.post(f"/api/containment/{action}/undo", json={"analyst": "somebody else"}, headers=csrf(web))
    assert r.json()["analyst"] == NAME and "somebody" not in r.json()["reason"]
    a = web.get("/api/reviews/pending").json()["items"][0]
    review = web.post("/api/reviews", headers=csrf(web), json={
        "assessment_id": a["assessment_id"], "recommendation_index": a["index"], "incident_version": a["incident_version"],
        "decision": "approved", "analyst": "somebody else"})
    assert review.json()["analyst"] == NAME
    automatic = [h for i in web.get("/api/containment").json()["items"] for h in i["history"] if h["producer"] == "response_agent"]
    assert automatic and all(h["analyst"] is None for h in automatic)          # the agent's own actions stay the agent's
    log = web.get("/api/auth/audit").json()["items"]
    assert any(e["username"] == NAME and f"{action}/undo -> 201" in e["detail"] for e in log)


def test_every_started_api_has_the_login(monkeypatch, tmp_path):
    monkeypatch.delenv("SENTINELAI_AUTH_DB", raising=False)
    for mode in ("demo", "live", "lab"):
        monkeypatch.setenv("SENTINELAI_MODE", mode)
        assert Settings.from_env().auth_db is not None


def test_static_files_come_from_a_fixed_list(web):
    assert web.get("/static/login.js").status_code == 200
    for name in ("..%2Fauth.py", "login.html", "inter-LICENSE.txt", "nope.js"):
        assert web.get(f"/static/{name}").status_code == 404
    assert "script-src 'self'" in web.get("/login").headers["content-security-policy"]


def test_create_admin_asks_twice_and_never_prints_the_password(tmp_path):
    import create_admin
    said, secrets = [], iter(["short", PASSWORD, "different-entry-1", PASSWORD, PASSWORD])
    store = AuthStore(tmp_path / "a.db")
    create_admin.create(store, ask=lambda _: NAME, secret=lambda _: next(secrets), say=said.append)
    assert store.login(NAME, PASSWORD) and PASSWORD not in " ".join(said)


def test_the_dashboard_shows_nothing_without_a_session(tmp_path, monkeypatch):
    from pathlib import Path

    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("SENTINELAI_AUTH_DB", str(tmp_path / "auth.db"))
    app = Path(__file__).resolve().parents[1] / "sentinelai" / "dashboard" / "app.py"
    at = AppTest.from_file(str(app), default_timeout=30).run()
    text = " ".join(m.value for m in at.markdown)
    assert not at.exception and "Go to the sign-in page" in text and not at.button and "inc-0" not in text
    with sqlite3.connect(tmp_path / "auth.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
