"""HTTP side of the accounts: sign in, register, passwords, profile, people, audit history and Supabase setup.

The rules live in auth.py (which role may call what) and, for Supabase accounts, in the database itself.
"""
from __future__ import annotations

import os
from datetime import datetime

from fastapi import HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from sentinelai.platform import supabase
from sentinelai.platform.auth import (COOKIE, REMEMBER_S, ROLES, AuthError, AuthStore, client_of, csrf_token, same_host)
from sentinelai.platform.config import ROOT, build_id
from sentinelai.platform.supabase import Supabase, SupabaseError

MIGRATION = ROOT / "supabase" / "migrations" / "20261230_sentinelai_accounts.sql"
Password = Field(min_length=1, max_length=400)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Password
    remember: bool = False


class RegisterIn(BaseModel):
    email: str = Field(min_length=3, max_length=80)
    password: str = Password
    full_name: str = Field(default="", max_length=80)


class ForgotIn(BaseModel):
    email: str = Field(min_length=1, max_length=80)


class ResetIn(BaseModel):
    token: str = Field(min_length=10, max_length=4000)
    password: str = Password
    kind: str = Field(pattern="^(local|supabase)$")


class SetupIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    username: str = Field(min_length=3, max_length=80)
    password: str = Password
    full_name: str = Field(default="", max_length=80)


class ProfileIn(BaseModel):
    full_name: str = Field(max_length=80)


class ChangeIn(BaseModel):
    current: str = Password
    new: str = Password


class PersonIn(BaseModel):
    role: str | None = Field(default=None, pattern="^(administrator|analyst|viewer)$")
    is_active: bool | None = None


class SupabaseIn(BaseModel):
    url: str = Field(max_length=200)
    key: str = Field(max_length=2000)


def add_accounts(app, settings, store: AuthStore | None) -> None:
    build = build_id()

    @app.exception_handler(AuthError)
    async def _auth_error(_: Request, exc: AuthError):
        return JSONResponse({"detail": exc.detail, "retry_after": exc.retry_after}, status_code=exc.status,
                            headers={"Retry-After": str(exc.retry_after)} if exc.retry_after else None)

    @app.exception_handler(SupabaseError)
    async def _supabase_error(_: Request, exc: SupabaseError):
        return JSONResponse({"detail": exc.detail}, status_code=503 if exc.status is None else 502)

    def public(request: Request) -> str:
        """Checks for the few routes that work without a session. Returns the client's address."""
        if store is None:
            raise HTTPException(404, "this API runs without a login")
        if not same_host({k.lower(): v for k, v in request.headers.items()}):
            raise HTTPException(403, "This request was refused. Open the login page directly.")
        return client_of(request.scope)

    def page(request: Request) -> str:
        return str(request.base_url).rstrip("/") + "/login"

    # ------------------------------------------------------------ without a session
    @app.get("/api/auth/state", tags=["auth"])
    def state():
        """Whether a login is needed, whether it is set up and which kind of accounts it uses (no names)."""
        cloud = store.cloud if store is not None else None
        return {"required": store is not None, "ready": store is None or store.has_admin() or cloud is not None,
                "accounts": "supabase" if cloud else "local", "build": build}

    @app.post("/api/auth/login", tags=["auth"])
    def login(body: LoginIn, request: Request):
        client = public(request)
        result = store.login(body.username, body.password, client, body.remember)
        response = JSONResponse({"username": result["username"], "role": result["role"], "dashboard": settings.dashboard_url})
        response.set_cookie(COOKIE, result["token"], max_age=REMEMBER_S if body.remember else None, httponly=True,
                            samesite="strict", path="/", secure=request.url.scheme == "https")
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/api/auth/register", status_code=201, tags=["auth"])
    def register(body: RegisterIn, request: Request):
        return store.register(body.email, body.password, body.full_name, public(request), page(request))

    @app.post("/api/auth/forgot", tags=["auth"])
    def forgot(body: ForgotIn, request: Request):
        return {"message": store.forgot(body.email, public(request), page(request))}

    @app.post("/api/auth/reset", tags=["auth"])
    def reset(body: ResetIn, request: Request):
        store.reset(body.token, body.password, body.kind, public(request))
        return {"changed": True}

    @app.post("/api/auth/setup", status_code=201, tags=["auth"])
    def setup(body: SetupIn, request: Request):
        public(request)
        try:
            store.setup(body.token, body.username.strip(), body.password, body.full_name)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return {"created": True}

    # ------------------------------------------------------------ everybody who is signed in
    @app.get("/api/auth/session", tags=["auth"])
    def session(request: Request):
        found = getattr(request.state, "session", None)
        if found is None:
            return {"required": False, "username": None, "role": "administrator", "csrf": None}
        return {"required": True, **found, "csrf": csrf_token(request.state.token), "mode": settings.mode,
                "dashboard": settings.dashboard_url}

    @app.post("/api/auth/logout", tags=["auth"])
    def logout(request: Request):
        if store is not None:
            store.logout(request.state.token, client_of(request.scope))
        response = JSONResponse({"signed_out": True})
        response.delete_cookie(COOKIE, path="/", httponly=True, samesite="strict")
        return response

    @app.post("/api/auth/profile", tags=["auth"])
    def profile(body: ProfileIn, request: Request):
        store.rename(request.state.token, body.full_name)
        return {"full_name": store.session(request.state.token)["full_name"]}

    @app.post("/api/auth/password", tags=["auth"])
    def password(body: ChangeIn, request: Request):
        """Ends every session of this account, this one too: the person signs in again with the new password."""
        store.change_password(request.state.token, body.current, body.new, client_of(request.scope))
        return {"changed": True}

    # ------------------------------------------------------------ administrators (auth.ADMIN_READS, needed_role)
    @app.get("/api/users", tags=["accounts"])
    def users(request: Request):
        me = request.state.session
        return {"items": store.people(request.state.token), "me": f"local:{me['username']}" if me["provider"] == "local"
                else me["user_id"], "roles": list(ROLES), "supabase": store.cloud is not None, "provider": me["provider"]}

    @app.post("/api/users/{target}", tags=["accounts"])
    def update_user(target: str, body: PersonIn, request: Request):
        store.update_user(request.state.token, target, body.role, body.is_active)
        return {"updated": True}

    @app.post("/api/users/{target}/reset-link", tags=["accounts"])
    def reset_link(target: str, request: Request):
        """For accounts on this computer, which have no email service. The link works once, for one hour."""
        if not target.startswith("local:"):
            raise HTTPException(409, "Supabase accounts get their link by email: Forgot password on the sign-in page.")
        name = next((u for u in store.usernames() if u.casefold() == target[6:].casefold()), None)
        if name is None:
            raise HTTPException(404, "This account does not exist.")
        return {"link": f"{page(request)}#reset={store.one_time_link('reset', name)}", "minutes": 60}

    @app.get("/api/auth/audit", tags=["accounts"])
    def audit(request: Request, limit: int = Query(200, ge=1, le=1000)):
        """Sign-ins and administrative actions, newest first. Failed sign-ins are only recorded on this computer."""
        if store is None:
            return {"items": []}
        items = [{**i, "source": "This computer"} for i in store.audit_log(limit)]
        if request.state.session["provider"] == "supabase":
            try:
                cloud = store.cloud.audit(store.cloud_token(request.state.token), limit)
                addresses = {c["actor_email"] for c in cloud}
                items = [i for i in items if not (i["username"] in addresses and i["event"] in ("login", "logout", "action"))]
                items += [{"seq": f"s{c['id']}", "at": datetime.fromisoformat(c["at"]).timestamp(), "event": c["event"],
                           "username": c["actor_email"], "detail": c["detail"], "client": "", "source": "Supabase"} for c in cloud]
            except SupabaseError:
                pass                                       # offline: the log of this computer is still shown
        return {"items": sorted(items, key=lambda i: i["at"], reverse=True)[:limit]}

    @app.get("/api/accounts/supabase", tags=["accounts"])
    def supabase_state():
        cloud = store.cloud
        base = cloud.dashboard if cloud else None
        return {"configured": cloud is not None, "url": cloud.url if cloud else None,
                "from_env": bool(os.environ.get("SUPABASE_URL", "").strip()),
                "sql": MIGRATION.read_text(encoding="utf-8") if MIGRATION.is_file() else None,
                "login": None if store is None else "/login",
                "links": {} if not base else {
                    "Project dashboard": base, "Database tables": f"{base}/editor", "Authentication users": f"{base}/auth/users",
                    "SQL Editor": f"{base}/sql/new", "API keys": f"{base}/settings/api-keys",
                    "Redirect addresses": f"{base}/auth/url-configuration", "Email settings": f"{base}/auth/smtp"}}

    @app.post("/api/accounts/supabase/check", tags=["accounts"])
    def supabase_check(body: SupabaseIn):
        try:
            return {"steps": Supabase(body.url, body.key).check()}
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.post("/api/accounts/supabase", tags=["accounts"])
    def supabase_save(body: SupabaseIn):
        try:
            steps = Supabase(body.url, body.key).check()
            if not steps[0]["ok"]:
                raise HTTPException(422, steps[0]["text"])
            supabase.save(store.path, body.url, body.key)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return {"steps": steps}

    @app.post("/api/accounts/supabase/disconnect", tags=["accounts"])
    def supabase_forget():
        if not store.has_admin():
            raise HTTPException(409, "There is no active administrator on this computer, so nobody could sign in afterwards.")
        supabase.forget(store.path)
        return {"configured": False}


__all__ = ["add_accounts"]
