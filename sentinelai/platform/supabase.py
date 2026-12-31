"""Supabase Auth and the accounts database, called from the API only.

The browser never talks to Supabase and never receives a key. This client holds the PUBLISHABLE key, which has
no rights of its own; every request about accounts also carries the signed-in person's own token, so the row
level security in supabase/migrations decides what it may see or change. A secret key is refused.
"""
from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import requests

TIMEOUT_S = 8


class SupabaseError(Exception):
    """status None: Supabase could not be reached."""

    def __init__(self, status: int | None, detail: str, code: str = ""):
        super().__init__(detail)
        self.status, self.detail, self.code = status, detail, code


def check_config(url: str, key: str) -> tuple[str, str]:
    url, key = (url or "").strip().rstrip("/"), (key or "").strip()
    parts = urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost")
    if not parts.hostname or parts.path or parts.query or parts.username or parts.scheme != "https" and not (
            local and parts.scheme == "http"):
        raise ValueError("The project URL looks like https://abcdefgh.supabase.co")
    if key.startswith("sb_secret_") or _jwt_role(key) == "service_role":
        raise ValueError("This is a SECRET key. Never use it here. Take the publishable key (sb_publishable_...), "
                         "and replace the secret key in Supabase if you shared it anywhere.")
    if not (re.fullmatch(r"sb_publishable_[A-Za-z0-9_-]{10,200}", key) or _jwt_role(key) == "anon"):
        raise ValueError("The publishable key starts with sb_publishable_")
    return url, key


def _jwt_role(key: str) -> str | None:
    try:
        payload = key.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("role")
    except (IndexError, ValueError, AttributeError):
        return None


class Supabase:
    def __init__(self, url: str, key: str):
        self.url, self.key = check_config(url, key)
        self.http = requests.Session()

    @property
    def dashboard(self) -> str | None:
        host = urlsplit(self.url).hostname or ""
        return f"https://supabase.com/dashboard/project/{host.split('.')[0]}" if host.endswith(".supabase.co") else None

    def _call(self, method: str, path: str, token: str | None = None, **kwargs):
        headers = {"apikey": self.key, **kwargs.pop("headers", {})}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            r = self.http.request(method, self.url + path, headers=headers, timeout=TIMEOUT_S, allow_redirects=False, **kwargs)
        except requests.RequestException as exc:
            raise SupabaseError(None, "Supabase cannot be reached. Check the internet connection.") from exc
        try:
            body = r.json() if r.content else None
        except ValueError:
            body = None
        if r.status_code >= 300:
            info = body if isinstance(body, dict) else {}
            raise SupabaseError(r.status_code, str(info.get("msg") or info.get("message") or info.get("error_description")
                                                   or "Supabase refused the request."),
                                str(info.get("error_code") or info.get("code") or info.get("error") or ""))
        return body

    # ------------------------------------------------------------ Supabase Auth
    def sign_in(self, email: str, password: str) -> dict:
        return self._call("POST", "/auth/v1/token", params={"grant_type": "password"},
                          json={"email": email, "password": password})

    def refresh(self, refresh_token: str) -> dict:
        return self._call("POST", "/auth/v1/token", params={"grant_type": "refresh_token"}, json={"refresh_token": refresh_token})

    def sign_up(self, email: str, password: str, full_name: str, redirect: str) -> bool:
        """True when the account can be used at once, False when the address must be confirmed by email first."""
        body = self._call("POST", "/auth/v1/signup", params={"redirect_to": redirect},
                          json={"email": email, "password": password, "data": {"full_name": full_name}})
        return bool(body and body.get("access_token"))

    def recover(self, email: str, redirect: str) -> None:
        self._call("POST", "/auth/v1/recover", params={"redirect_to": redirect}, json={"email": email})

    def user(self, token: str) -> dict:
        return self._call("GET", "/auth/v1/user", token)

    def set_password(self, token: str, password: str) -> None:
        self._call("PUT", "/auth/v1/user", token, json={"password": password})

    def sign_out(self, token: str, scope: str = "local") -> None:
        self._call("POST", "/auth/v1/logout", token, params={"scope": scope})

    # ------------------------------------------------------------ database, always with the person's own token
    def profile(self, token: str, user_id: str) -> dict | None:
        rows = self._call("GET", "/rest/v1/profiles", token, params={"id": f"eq.{user_id}", "select": "*"})
        return rows[0] if rows else None

    def profiles(self, token: str) -> list[dict]:
        return self._call("GET", "/rest/v1/profiles", token, params={"select": "*", "order": "created_at.asc", "limit": 500})

    def rename(self, token: str, user_id: str, full_name: str) -> None:
        self._call("PATCH", "/rest/v1/profiles", token, params={"id": f"eq.{user_id}"}, json={"full_name": full_name})

    def update_user(self, token: str, target: str, role: str | None, active: bool | None) -> dict:
        return self._call("POST", "/rest/v1/rpc/admin_update_user", token,
                          json={"target": target, "new_role": role, "active": active})

    def log(self, token: str, event: str, detail: str = "") -> None:
        self._call("POST", "/rest/v1/rpc/log_event", token, json={"event": event, "detail": detail})

    def audit(self, token: str, limit: int = 200) -> list[dict]:
        return self._call("GET", "/rest/v1/audit_log", token, params={"select": "*", "order": "id.desc", "limit": limit})

    # ------------------------------------------------------------ setup check
    def check(self) -> list[dict]:
        """What works, in plain words. Runs without a person's token, so the tables must refuse it."""
        steps = []
        try:
            settings = self._call("GET", "/auth/v1/settings") or {}
            steps.append({"ok": True, "text": "The project answers and the publishable key is accepted."})
            if settings.get("disable_signup"):
                steps.append({"ok": False, "text": "New sign-ups are turned off under Authentication, Sign In / Providers."})
            if not settings.get("mailer_autoconfirm", True):
                steps.append({"ok": True, "text": "New accounts must confirm their email. Supabase's built-in email reaches only "
                                                  "members of your Supabase team, 2 messages per hour. For anybody else set up your own "
                                                  "SMTP, or turn off Confirm email."})
        except SupabaseError as exc:
            return [{"ok": False, "text": exc.detail if exc.status is None else "The project refused the key. Copy both values again."}]
        try:
            self._call("GET", "/rest/v1/profiles", params={"select": "id", "limit": 1})
            steps.append({"ok": False, "text": "The tables are readable without a login. Run the SQL file again."})
        except SupabaseError as exc:
            if exc.code == "42501":
                steps.append({"ok": True, "text": "The account tables exist and are closed to anybody who is not signed in."})
            else:
                steps.append({"ok": False, "text": "The account tables are missing. Run the SQL file in the SQL Editor."})
        return steps


# ---------------------------------------------------------------------- where the two values come from
def config_file(auth_db: Path) -> Path:
    return Path(auth_db).with_name("supabase.json")


def load(auth_db: Path) -> Supabase | None:
    """From SUPABASE_URL / SUPABASE_PUBLISHABLE_KEY (.env), else from what an administrator saved on the website."""
    url, key = os.environ.get("SUPABASE_URL", "").strip(), os.environ.get("SUPABASE_PUBLISHABLE_KEY", "").strip()
    if not (url or key):
        try:
            saved = json.loads(config_file(auth_db).read_text(encoding="utf-8"))
            url, key = saved["url"], saved["key"]
        except (OSError, ValueError, KeyError, TypeError):
            return None
    return Supabase(url, key)


def save(auth_db: Path, url: str, key: str) -> None:
    url, key = check_config(url, key)
    config_file(auth_db).write_text(json.dumps({"url": url, "key": key}), encoding="utf-8")


def forget(auth_db: Path) -> None:
    config_file(auth_db).unlink(missing_ok=True)
