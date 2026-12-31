"""The SQL migration on a real PostgreSQL through a real PostgREST: Row Level Security has to hold on its own.

Skipped unless a prepared test database is given (never a real project):
  SENTINELAI_TEST_PG (libpq address of its superuser), SENTINELAI_TEST_REST (PostgREST), SENTINELAI_TEST_JWT_SECRET
"""
import os
import time
import uuid

import pytest
import requests

PG, REST = os.environ.get("SENTINELAI_TEST_PG"), os.environ.get("SENTINELAI_TEST_REST")
if not (PG and REST):
    pytest.skip("no test database", allow_module_level=True)
jwt, psycopg = pytest.importorskip("jwt"), pytest.importorskip("psycopg")

from fake_supabase import KEY, FakeSupabase  # noqa: E402

from sentinelai.platform.auth import AuthError, AuthStore  # noqa: E402
from sentinelai.platform.supabase import Supabase, SupabaseError  # noqa: E402

PASSWORD = "a-long-test-passphrase"


def sql(text, *values):
    with psycopg.connect(PG, autocommit=True) as conn:
        cur = conn.execute(text, values)
        return cur.fetchall() if cur.description else None


def token(uid):
    return jwt.encode({"sub": uid, "role": "authenticated", "exp": int(time.time()) + 3600},
                      os.environ["SENTINELAI_TEST_JWT_SECRET"], "HS256")


def add(user, data):
    import json
    sql("insert into auth.users (id, email, raw_user_meta_data) values (%s, %s, %s)", user["id"], user["email"], json.dumps(data))


@pytest.fixture
def people():
    sql("delete from auth.users")
    sql("delete from public.audit_log")
    ids = {}
    for name in ("admin", "analyst", "viewer"):
        ids[name] = str(uuid.uuid4())
        add({"id": ids[name], "email": f"{name}@lab.test"}, {"full_name": name, "role": "administrator", "is_active": True})
    sql("select private.make_first_administrator('admin@lab.test')")
    return ids


def call(method, path, uid=None, **kw):
    head = {"Authorization": f"Bearer {token(uid)}"} if uid else {}
    return requests.request(method, REST + path, headers={**head, "Prefer": "return=representation"}, timeout=10, **kw)


def role(name):
    return sql("select role, is_active from public.profiles where email = %s", f"{name}@lab.test")[0]


def test_a_role_in_the_sign_up_request_is_ignored(people):
    assert role("viewer")[0] == "viewer" and role("admin")[0] == "administrator"


def test_nobody_reads_without_signing_in_and_others_only_as_administrator(people):
    assert call("GET", "/profiles").status_code == 401 and call("GET", "/audit_log").status_code == 401
    assert [p["email"] for p in call("GET", "/profiles", people["viewer"]).json()] == ["viewer@lab.test"]
    assert len(call("GET", "/profiles", people["admin"]).json()) == 3
    call("POST", "/rpc/log_event", people["admin"], json={"event": "login", "detail": ""})
    assert call("GET", "/audit_log", people["viewer"]).json() in ([], ) or call("GET", "/audit_log", people["viewer"]).status_code == 403
    assert call("GET", "/audit_log", people["admin"]).json()


@pytest.mark.parametrize("change", [{"role": "administrator"}, {"is_active": True, "role": "analyst"}, {"email": "x@lab.test"}])
def test_no_account_can_promote_itself_directly(people, change):
    before = sql("select role, is_active, email from public.profiles order by email")
    for who in ("viewer", "analyst"):
        for target in people.values():
            assert call("PATCH", f"/profiles?id=eq.{target}", people[who], json=change).status_code in (401, 403)
        assert call("POST", "/profiles", people[who], json={"id": str(uuid.uuid4()), "email": "n@x.y", **change}).status_code in (401, 403)
        assert call("DELETE", f"/profiles?id=eq.{people['admin']}", people[who]).status_code in (401, 403)
    assert sql("select role, is_active, email from public.profiles order by email") == before


def test_only_an_administrator_changes_roles_and_never_the_own(people):
    ask = lambda who, target, **k: call("POST", "/rpc/admin_update_user", people.get(who), json={  # noqa: E731
        "target": people[target], "new_role": k.get("role"), "active": k.get("active")})
    for who in (None, "viewer", "analyst"):
        assert ask(who, "viewer", role="administrator").status_code in (400, 401, 403)
    assert role("viewer") == ("viewer", True)
    assert ask("admin", "admin", role="viewer").status_code >= 400
    assert ask("admin", "viewer", role="root").status_code >= 400
    assert ask("admin", "viewer", role="analyst").status_code == 200 and role("viewer")[0] == "analyst"
    sql("update public.profiles set is_active = false where email = 'admin@lab.test'")
    assert ask("admin", "analyst", role="administrator").status_code >= 400            # a deactivated administrator is none


def test_the_first_administrator_function_and_the_log_are_out_of_reach(people):
    for path in ("/rpc/make_first_administrator", "/rpc/is_admin"):
        assert call("POST", path, people["viewer"], json={"email": "viewer@lab.test"}).status_code == 404
    with pytest.raises(psycopg.Error):
        sql("select private.make_first_administrator('viewer@lab.test')")               # there is one already
    assert call("POST", "/audit_log", people["admin"], json={"event": "fake"}).status_code in (401, 403)
    assert call("DELETE", "/audit_log?id=gt.0", people["admin"]).status_code in (401, 403)


def test_the_application_on_the_real_database(tmp_path):
    sql("delete from auth.users")
    fake = FakeSupabase(rest_url=REST, make_token=token, on_signup=add)
    try:
        store = AuthStore(tmp_path / "auth.db", cloud=Supabase(fake.url, KEY))
        for name in ("boss", "guest"):
            store.register(f"{name}@lab.test", PASSWORD, name.title(), "c", "http://x/login")
        sql("select private.make_first_administrator('boss@lab.test')")
        boss, guest = store.login("boss@lab.test", PASSWORD), store.login("guest@lab.test", PASSWORD)
        assert (boss["role"], guest["role"]) == ("administrator", "viewer")
        uid = fake.users["guest@lab.test"]["id"]
        with pytest.raises((AuthError, SupabaseError)):
            store.update_user(guest["token"], uid, "administrator", None)
        store.update_user(boss["token"], uid, "analyst", None)
        store.rename(guest["token"], "Guest Two")
        assert sql("select role, full_name from public.profiles where id = %s", uid) == [("analyst", "Guest Two")]
        assert {p["email"] for p in store.people(boss["token"]) if p["source"] == "Supabase"} == {"boss@lab.test", "guest@lab.test"}
        events = {e for (e,) in sql("select event from public.audit_log")}
        assert "login" in events and any("role" in e for e in events), events
    finally:
        fake.close()
