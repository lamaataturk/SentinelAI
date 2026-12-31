"""Accounts, roles, one-time links and Supabase: what each role may do, over HTTP, with nothing real contacted."""
from dataclasses import replace

import pytest
from fake_supabase import KEY, FakeSupabase
from fastapi.testclient import TestClient

from sentinelai.platform import supabase
from sentinelai.platform.api import create_app
from sentinelai.platform.auth import (COOKIE, IDLE_S, OFFLINE_S, RECHECK_S, REMEMBER_S, AuthError, AuthStore, allowed, needed_role)
from sentinelai.platform.supabase import Supabase, check_config

PASSWORD = "a-long-test-passphrase"
ADMIN, ANALYST, VIEWER = "admin@lab.test", "analyst@lab.test", "viewer@lab.test"


class Clock:
    now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def auth_db(tmp_path):
    store = AuthStore(tmp_path / "auth.db")
    for name, role in ((ADMIN, "administrator"), (ANALYST, "analyst"), (VIEWER, "viewer")):
        store.set_password(name, PASSWORD, role=role, email=name)
    return tmp_path / "auth.db"


@pytest.fixture
def app(demo_settings, auth_db):
    return create_app(replace(demo_settings, auth_db=auth_db))


def person(app, name=None, password=PASSWORD, **login):
    client = TestClient(app)
    if name:
        assert client.post("/api/auth/login", json={"username": name, "password": password, **login}).status_code == 200
        client.headers["X-CSRF-Token"] = client.get("/api/auth/session").json()["csrf"]
    return client


@pytest.fixture
def cloud():
    fake = FakeSupabase()
    yield fake
    fake.close()


# ---------------------------------------------------------------------- roles
@pytest.mark.parametrize("method, path, mode, role", [
    ("GET", "/api/incidents", "live", "viewer"), ("GET", "/api/live/history", "live", "viewer"),
    ("GET", "/api/users", "live", "administrator"), ("GET", "/api/auth/audit", "live", "administrator"),
    ("GET", "/api/accounts/supabase", "live", "administrator"), ("GET", "/openapi.json", "live", "administrator"),
    ("POST", "/api/reports", "live", "analyst"), ("POST", "/api/reviews", "live", "analyst"),
    ("POST", "/api/demo/reset", "demo", "analyst"), ("POST", "/api/capture/start", "live", "analyst"),
    ("POST", "/api/capture/device", "live", "administrator"), ("POST", "/api/capture/helper", "live", "administrator"),
    ("POST", "/api/rules/reset", "live", "administrator"), ("POST", "/api/users/local:x", "live", "administrator"),
    ("POST", "/api/containment/a1/undo", "demo", "analyst"), ("POST", "/api/containment/a1/undo", "live", "administrator"),
    ("POST", "/api/containment/a1/approve", "live", "administrator"), ("DELETE", "/api/anything/new", "demo", "administrator"),
    ("POST", "/api/auth/logout", "live", "viewer"), ("POST", "/api/assistant/ask", "live", "viewer")])
def test_the_lowest_role_for_each_kind_of_request(method, path, mode, role):
    assert needed_role(method, path, mode) == role
    assert allowed("administrator", role) and not allowed("made-up", role) and not allowed(None, role)


def test_every_route_that_changes_something_is_closed_to_viewers(app):
    viewer, own = person(app, VIEWER), {"/api/auth/logout", "/api/auth/profile", "/api/auth/password", "/api/assistant/ask"}
    public = {"/api/auth/login", "/api/auth/register", "/api/auth/forgot", "/api/auth/reset", "/api/auth/setup"}
    paths = [(m.upper(), p) for p, item in app.openapi()["paths"].items() for m in item if m != "get" and p not in own | public]
    assert len(paths) > 15
    for method, path in paths:
        for name in ("target", "action_id", "alert_id", "incident_id", "run_id", "session"):
            path = path.replace("{" + name + "}", "x1")
        answer = viewer.request(method, path, json={})
        assert answer.status_code == 403 and "role" in answer.json()["detail"], (method, path, answer.status_code)


def test_reading_and_administration_by_role(app):
    anonymous, viewer, analyst, admin = person(app), person(app, VIEWER), person(app, ANALYST), person(app, ADMIN)
    assert anonymous.get("/api/incidents").status_code == 401
    assert all(p.get("/api/incidents").status_code == 200 for p in (viewer, analyst, admin))
    for path in ("/api/users", "/api/auth/audit", "/api/accounts/supabase"):
        assert [p.get(path).status_code for p in (viewer, analyst, admin)] == [403, 403, 200], path
    assert [p.post("/api/rules/reset", json={"network": "x", "analyst": "x"}).status_code for p in (viewer, analyst)] == [403, 403]
    assert analyst.post("/api/demo/reset").status_code != 403
    del analyst.headers["X-CSRF-Token"]
    assert analyst.post("/api/reports", json={}).status_code == 403              # another website cannot use the session


# ---------------------------------------------------------------------- accounts on this computer
def test_a_new_account_is_a_viewer_whatever_it_asks_for(app, auth_db):
    client = person(app)
    made = client.post("/api/auth/register", json={"email": "new@lab.test", "password": PASSWORD, "full_name": "New",
                                                   "role": "administrator"})
    assert made.status_code == 201 and made.json() == {"confirm": False}
    new = person(app, "new@lab.test")
    assert new.get("/api/auth/session").json()["role"] == "viewer"
    assert new.post("/api/users/local:new@lab.test", json={"role": "administrator"}).status_code == 403
    assert client.post("/api/auth/register", json={"email": "new@lab.test", "password": PASSWORD}).status_code == 409
    assert client.post("/api/auth/register", json={"email": "weak@lab.test", "password": "short"}).status_code == 422
    assert PASSWORD.encode() not in auth_db.read_bytes()
    assert AuthStore(auth_db).login("new@lab.test", PASSWORD)["role"] == "viewer"          # still there after a restart


def test_promotion_and_deactivation_take_effect_at_once(app):
    admin, viewer = person(app, ADMIN), person(app, VIEWER)
    assert admin.post(f"/api/users/local:{VIEWER}", json={"role": "analyst"}).status_code == 200
    assert viewer.get("/api/auth/session").json()["role"] == "analyst"
    assert admin.post(f"/api/users/local:{VIEWER}", json={"is_active": False}).status_code == 200
    assert viewer.get("/api/incidents").status_code == 401
    refused = viewer.post("/api/auth/login", json={"username": VIEWER, "password": PASSWORD})
    assert refused.status_code == 403
    assert admin.post(f"/api/users/local:{ADMIN}", json={"role": "viewer"}).status_code == 409          # not oneself
    assert admin.post(f"/api/users/local:{ADMIN}", json={"is_active": False}).status_code == 409
    assert {"role_changed", "account_deactivated"} <= {i["event"] for i in admin.get("/api/auth/audit").json()["items"]}


def test_first_administrator_link_works_once_and_only_while_there_is_none(tmp_path):
    store = AuthStore(tmp_path / "auth.db", clock=Clock())
    token = store.one_time_link("setup")
    assert token.encode() not in store.path.read_bytes()
    with pytest.raises(AuthError):
        store.setup("guessed-token-000000", ADMIN, PASSWORD)
    with pytest.raises(ValueError):
        store.setup(token, ADMIN, "short")                       # a weak password does not use the link up
    store.setup(token, ADMIN, PASSWORD, "First")
    assert store.login(ADMIN, PASSWORD)["role"] == "administrator"
    with pytest.raises(AuthError):
        store.setup(store.one_time_link("setup"), "second.admin", PASSWORD)


def test_a_reset_link_works_once_ends_sessions_and_expires(app, auth_db):
    admin, viewer = person(app, ADMIN), person(app, VIEWER)
    link = admin.post(f"/api/users/local:{VIEWER}/reset-link").json()["link"]
    token = link.split("#reset=")[1]
    body = {"token": token, "password": "another-long-passphrase", "kind": "local"}
    assert person(app).post("/api/auth/reset", json=body).status_code == 200
    assert viewer.get("/api/incidents").status_code == 401
    assert person(app).post("/api/auth/reset", json=body).status_code == 410
    person(app, VIEWER, "another-long-passphrase")
    store = AuthStore(auth_db, clock=Clock())
    old = store.one_time_link("reset", VIEWER)
    store.clock.now += 3601
    with pytest.raises(AuthError):
        store.reset(old, "yet-another-passphrase", "local", "c")


def test_remember_me_changes_the_cookie_and_the_time_limits(app, auth_db):
    client = person(app)
    short = client.post("/api/auth/login", json={"username": ADMIN, "password": PASSWORD}).headers["set-cookie"]
    long = client.post("/api/auth/login", json={"username": ADMIN, "password": PASSWORD, "remember": True}).headers["set-cookie"]
    assert "Max-Age" not in short and f"Max-Age={REMEMBER_S}" in long
    assert all("HttpOnly" in c and "samesite=strict" in c.lower() for c in (short, long))
    store = AuthStore(auth_db, clock=Clock())
    a, b = store.login(ADMIN, PASSWORD)["token"], store.login(ADMIN, PASSWORD, remember=True)["token"]
    store.clock.now += IDLE_S + 1
    assert store.session(a) is None and store.session(b)
    store.clock.now += REMEMBER_S
    assert store.session(b) is None


def test_changing_the_own_password_needs_the_current_one(app):
    client = person(app, ANALYST)
    assert client.post("/api/auth/password", json={"current": "wrong-one", "new": "another-long-passphrase"}).status_code == 401
    assert client.post("/api/auth/password", json={"current": PASSWORD, "new": "another-long-passphrase"}).status_code == 200
    assert client.get("/api/incidents").status_code == 401
    person(app, ANALYST, "another-long-passphrase")


def test_forgot_password_never_says_whether_an_account_exists(app):
    client = person(app)
    answers = {client.post("/api/auth/forgot", json={"email": e}).text for e in (VIEWER, "nobody@lab.test")}
    assert len(answers) == 1


def test_accounts_made_before_roles_existed_stay_administrators(tmp_path):
    import sqlite3
    from contextlib import closing
    store = AuthStore(tmp_path / "new.db")
    store.set_password("Habiba", PASSWORD)
    with closing(sqlite3.connect(tmp_path / "new.db")) as conn:
        row = conn.execute("SELECT username, password_hash, created_at, changed_at FROM users").fetchone()
    with closing(sqlite3.connect(tmp_path / "old.db")) as conn, conn:
        conn.execute("CREATE TABLE users (username TEXT PRIMARY KEY NOT NULL COLLATE NOCASE, password_hash TEXT NOT NULL, "
                     "created_at REAL NOT NULL, changed_at REAL NOT NULL, last_login REAL)")
        conn.execute("INSERT INTO users VALUES (?, ?, ?, ?, NULL)", row)
    assert AuthStore(tmp_path / "old.db").login("Habiba", PASSWORD)["role"] == "administrator"


# ---------------------------------------------------------------------- Supabase, against a stand-in
@pytest.mark.parametrize("key", ["sb_secret_abcdefghijklmnop", "", "hello",
                                 "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2ln"])
def test_privileged_or_broken_keys_are_refused(key):
    with pytest.raises(ValueError):
        check_config("https://abcdefghijklmnopqrst.supabase.co", key)


def cloud_store(tmp_path, cloud, clock=None):
    return AuthStore(tmp_path / "auth.db", clock=clock or Clock(), cloud=Supabase(cloud.url, KEY))


def test_supabase_registration_roles_and_seal(tmp_path, cloud):
    store = cloud_store(tmp_path, cloud)
    for name in (ADMIN, VIEWER):
        assert store.register(name, PASSWORD, "Some One", "c", "http://127.0.0.1:8001/login") == {"confirm": False}
    cloud.make_admin(ADMIN)
    admin, viewer = store.login(ADMIN, PASSWORD), store.login(VIEWER, PASSWORD)
    assert (admin["role"], viewer["role"]) == ("administrator", "viewer")
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("auth.db*"))
    assert PASSWORD.encode() not in raw and not [t for t in [*cloud.tokens, *cloud.refreshes] if t.encode() in raw]
    assert cloud.seen_keys == {KEY}
    target = cloud.users[VIEWER]["id"]
    with pytest.raises(AuthError):
        store.update_user(viewer["token"], target, "administrator", None)
    store.update_user(admin["token"], target, "analyst", None)
    store.clock.now += RECHECK_S + 1
    assert store.session(viewer["token"])["role"] == "analyst"
    store.update_user(admin["token"], target, None, False)
    store.clock.now += RECHECK_S + 1
    assert store.session(viewer["token"]) is None
    with pytest.raises(AuthError):
        store.login(VIEWER, PASSWORD)


def test_without_internet_a_session_lasts_a_while_and_local_accounts_always_work(tmp_path, cloud):
    store = cloud_store(tmp_path, cloud)
    store.set_password("Habiba", PASSWORD)
    store.register(ADMIN, PASSWORD, "", "c", "http://x/login")
    token = store.login(ADMIN, PASSWORD, remember=True)["token"]
    cloud.down = True
    store.clock.now += RECHECK_S + 1
    assert store.session(token)["role"] == "viewer"
    with pytest.raises(AuthError) as problem:
        store.login(ADMIN, PASSWORD)
    assert problem.value.status == 503                              # not "wrong password", and it does not count as one
    assert store.login("Habiba", PASSWORD)["role"] == "administrator"
    store.clock.now += OFFLINE_S + RECHECK_S
    assert store.session(token) is None


def test_reset_by_email_and_unconfirmed_addresses(tmp_path):
    cloud = FakeSupabase(confirm=True)
    try:
        store = cloud_store(tmp_path, cloud)
        assert store.register(VIEWER, PASSWORD, "", "c", "http://x/login") == {"confirm": True}
        with pytest.raises(AuthError) as problem:
            store.login(VIEWER, PASSWORD)
        assert "confirm" in problem.value.detail.lower()
        cloud.users[VIEWER]["confirmed"] = True
        old = store.login(VIEWER, PASSWORD)["token"]
        same = {store.forgot(e, "c", "http://127.0.0.1:8001/login") for e in (VIEWER, "nobody@lab.test")}
        assert len(same) == 1 and len(cloud.mails) == 1 and cloud.mails[0][1] == "http://127.0.0.1:8001/login"
        store.reset(cloud.mails[0][2], "another-long-passphrase", "supabase", "c")
        assert store.session(old) is None and store.login(VIEWER, "another-long-passphrase")["role"] == "viewer"
        with pytest.raises(AuthError):
            store.reset(cloud.mails[0][2], "a-third-long-passphrase", "supabase", "c")
    finally:
        cloud.close()


def test_connecting_supabase_on_the_website_needs_no_restart(app, auth_db, cloud, monkeypatch):
    for name in ("SUPABASE_URL", "SUPABASE_PUBLISHABLE_KEY"):
        monkeypatch.delenv(name, raising=False)
    admin = person(app, ADMIN)
    assert admin.post("/api/accounts/supabase", json={"url": cloud.url, "key": "sb_secret_abcdefghijklmnop"}).status_code == 422
    answer = admin.post("/api/accounts/supabase", json={"url": cloud.url, "key": KEY})
    assert answer.status_code == 200 and all(s["ok"] for s in answer.json()["steps"]), answer.text
    assert person(app).get("/api/auth/state").json()["accounts"] == "supabase"
    person(app).post("/api/auth/register", json={"email": "cloud@lab.test", "password": PASSWORD})
    new = person(app, "cloud@lab.test")
    assert new.get("/api/auth/session").json()["provider"] == "supabase" and new.get("/api/users").status_code == 403
    assert KEY not in person(app).get("/api/auth/state").text and KEY not in admin.get("/api/accounts/supabase").text
    assert admin.post("/api/accounts/supabase/disconnect").status_code == 200
    assert not supabase.config_file(auth_db).exists()


def test_the_cookie_cannot_be_read_from_the_streamlit_side_without_a_session(app):
    client = person(app)
    client.cookies.set(COOKIE, "made-up")
    assert client.get("/api/auth/session").status_code == 401


def test_one_address_with_an_account_here_and_in_supabase(tmp_path, cloud):
    store = cloud_store(tmp_path, cloud)
    store.set_password(ADMIN, "the-local-passphrase", role="viewer", email=ADMIN)       # registered before connecting
    store.register(ADMIN, PASSWORD, "", "c", "http://x/login")
    cloud.make_admin(ADMIN)
    assert store.login(ADMIN, PASSWORD)["role"] == "administrator"                       # the cloud account comes first
    assert store.login(ADMIN, "the-local-passphrase")["role"] == "viewer"
    with pytest.raises(AuthError) as wrong:
        store.login(ADMIN, "neither-of-the-two")
    assert wrong.value.status == 401
    cloud.down = True
    assert store.login(ADMIN, "the-local-passphrase")["role"] == "viewer"                # without internet, this computer
    with pytest.raises(AuthError) as offline:
        store.login(ADMIN, PASSWORD)
    assert offline.value.status == 503
