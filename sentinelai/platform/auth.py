"""Accounts and sessions of the platform: two sources of accounts, three roles, one session cookie.

* With Supabase configured (sentinelai/platform/supabase.py) people register and sign in with their Supabase
  account; role and activation come from its database. Without it, accounts are kept on this computer.
  Accounts that already exist on this computer keep working either way, so a presentation does not depend
  on the internet; an administrator can deactivate them.
* Local passwords are hashed with Argon2id (argon2-cffi). There is no default account.
* The browser holds a random session token in an HttpOnly, SameSite=Strict cookie; only its SHA-256 is
  stored. The Supabase tokens of a session are encrypted with a key made from that cookie, so the
  database file alone does not give access to anything. Cookies are shared by all ports of 127.0.0.1,
  so the Streamlit dashboard receives the same cookie and passes it on to the API as a Bearer token.
* Every path needs a session except the short PUBLIC list, and every path has a lowest role (needed_role).
  A path that nobody listed is for administrators only. Changing requests that rely on the cookie also
  need the session's CSRF token and a same-host Origin.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import urlsplit

from sentinelai.platform import supabase
from sentinelai.platform.supabase import SupabaseError

log = logging.getLogger("sentinelai.auth")
COOKIE = "sentinelai_session"
CSRF_HEADER = "x-csrf-token"
IDLE_S = 2 * 3600                 # signed out after this long without a request
ABSOLUTE_S = 12 * 3600            # and always after this long
REMEMBER_S = 14 * 24 * 3600       # both limits with "Remember me"
RECHECK_S = 60                    # how often role and activation are read again from Supabase
OFFLINE_S = 4 * 3600              # how long the last known role is used while Supabase cannot be reached
RESET_S, SETUP_S = 3600, 24 * 3600
FREE_FAILURES = 5                 # wrong passwords before the login is paused
FAILURE_WINDOW_S = 15 * 60
FIRST_LOCK_S, MAX_LOCK_S = 30, 15 * 60
SIGNUPS_PER_HOUR = 5
MIN_PASSWORD, MAX_PASSWORD = 12, 200
USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,39}$")
EMAIL = re.compile(r"^[^@\s\"<>]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
ROLES = ("viewer", "analyst", "administrator")          # weakest first

PUBLIC = ("/api/health", "/api/auth/login", "/api/auth/state", "/api/auth/register", "/api/auth/forgot",
          "/api/auth/reset", "/api/auth/setup", "/login", "/favicon.ico")
PUBLIC_PREFIXES = ("/static/",)
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
ADMIN_READS = re.compile(r"^/(docs|redoc|openapi\.json|api/(users|auth/audit|accounts))(/|$)")
VIEWER_WRITES = ("/api/auth/logout", "/api/auth/profile", "/api/auth/password",
                 "/api/assistant/ask")          # a question: it is answered from stored evidence and changes nothing
ANALYST_WRITES = re.compile(r"^/api/(reviews|reports|alerts/[^/]+/feedback|incidents/[^/]+/evidence|demo/reset|"
                            r"live/sessions/select|capture/(start|stop)|lab/runs)$")
CONTAINMENT = re.compile(r"^/api/containment/[^/]+/(undo|approve)$")

SCHEMA = """
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY NOT NULL COLLATE NOCASE, password_hash TEXT NOT NULL,
        created_at REAL NOT NULL, changed_at REAL NOT NULL, last_login REAL);
    CREATE TABLE IF NOT EXISTS sessions (
        token_sha256 TEXT PRIMARY KEY NOT NULL, username TEXT NOT NULL, created_at REAL NOT NULL,
        last_seen REAL NOT NULL, expires_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS login_failures (at REAL NOT NULL, client TEXT NOT NULL, username TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS auth_audit (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, event TEXT NOT NULL,
        username TEXT NOT NULL, detail TEXT NOT NULL, client TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS one_time_links (
        token_sha256 TEXT PRIMARY KEY NOT NULL, purpose TEXT NOT NULL, username TEXT NOT NULL, expires_at REAL NOT NULL);
"""
# Added after the first release. Every account made before roles existed was an administrator.
NEW_COLUMNS = {"users": (("email", "TEXT NOT NULL DEFAULT ''"), ("full_name", "TEXT NOT NULL DEFAULT ''"),
                         ("role", "TEXT NOT NULL DEFAULT 'administrator'"), ("active", "INTEGER NOT NULL DEFAULT 1")),
               "sessions": (("provider", "TEXT NOT NULL DEFAULT 'local'"), ("user_id", "TEXT NOT NULL DEFAULT ''"),
                            ("role", "TEXT NOT NULL DEFAULT ''"), ("full_name", "TEXT NOT NULL DEFAULT ''"),
                            ("sealed", "BLOB"), ("checked_at", "REAL NOT NULL DEFAULT 0"),
                            ("confirmed_at", "REAL NOT NULL DEFAULT 0"), ("remember", "INTEGER NOT NULL DEFAULT 0"))}


def needed_role(method: str, path: str, mode: str) -> str:
    """The lowest role that may do this. Unknown changes are for administrators."""
    if method in SAFE_METHODS:
        return "administrator" if ADMIN_READS.match(path) else "viewer"
    if path in VIEWER_WRITES:
        return "viewer"
    if ANALYST_WRITES.match(path) or (CONTAINMENT.match(path) and mode != "live"):
        return "analyst"              # in Demo Mode every action is simulated; in Live Mode it can change the firewall
    return "administrator"


def allowed(role: str | None, needed: str) -> bool:
    return role in ROLES and ROLES.index(role) >= ROLES.index(needed)


class AuthError(Exception):
    def __init__(self, status: int, detail: str, retry_after: int | None = None):
        super().__init__(detail)
        self.status, self.detail, self.retry_after = status, detail, retry_after


def _hasher():
    try:
        from argon2 import PasswordHasher
    except ImportError as exc:
        raise RuntimeError("The login needs argon2-cffi. Run: python -m pip install -r requirements.txt") from exc
    return PasswordHasher()            # Argon2id with the library's recommended cost


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def csrf_token(session_token: str) -> str:
    return hmac.new(session_token.encode(), b"sentinelai-csrf", hashlib.sha256).hexdigest()


def password_problem(password: str, username: str = "") -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters."
    if len(password) > MAX_PASSWORD:
        return f"Use at most {MAX_PASSWORD} characters."
    if len(set(password)) < 5:
        return "Use a less repetitive password."
    if username and username.casefold() in password.casefold():
        return "The password must not contain the username."
    return None


def _seal_key(token: str) -> bytes:
    return base64.urlsafe_b64encode(hmac.new(token.encode(), b"sentinelai-seal", hashlib.sha256).digest())


class AuthStore:
    def __init__(self, path, clock=time.time, cloud=None):
        """cloud: a Supabase client for tests; otherwise it is read from the settings when they change."""
        self.path, self.clock, self._fixed_cloud = Path(path), clock, cloud
        self._cloud_key, self._cloud = None, None
        self.hasher = _hasher()
        self._dummy = self.hasher.hash(secrets.token_urlsafe(16))      # same work for an unknown name
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn, conn:
            conn.executescript(SCHEMA)
            conn.execute("BEGIN IMMEDIATE")                            # the APIs and the dashboard start together
            for table, columns in NEW_COLUMNS.items():
                have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
                for name, kind in columns:
                    if name not in have:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")

    def _connect(self):
        return sqlite3.connect(self.path, timeout=15)

    @property
    def cloud(self) -> supabase.Supabase | None:
        """The configured Supabase project. A change on the website is noticed without a restart."""
        if self._fixed_cloud is not None:
            return self._fixed_cloud
        try:
            key = supabase.config_file(self.path).stat().st_mtime_ns
        except OSError:
            key = 0
        if key != self._cloud_key:
            try:
                self._cloud = supabase.load(self.path)
            except ValueError as exc:
                log.error("Supabase is not used: %s", exc)
                self._cloud = None
            self._cloud_key = key
        return self._cloud

    # ------------------------------------------------------------ accounts on this computer
    def has_admin(self) -> bool:
        with closing(self._connect()) as conn:
            return conn.execute("SELECT 1 FROM users WHERE role = 'administrator' AND active = 1 LIMIT 1").fetchone() is not None

    def usernames(self) -> list[str]:
        with closing(self._connect()) as conn:
            return [r[0] for r in conn.execute("SELECT username FROM users ORDER BY created_at")]

    def set_password(self, username: str, password: str, *, replace: bool = False, role: str = "administrator",
                     email: str = "", full_name: str = "", by: str = "local") -> None:
        """Create a local account, or with replace=True set a new password and end the old sessions."""
        if not (USERNAME.fullmatch(username or "") or EMAIL.fullmatch(username or "")):
            raise ValueError("The username needs 3 to 40 letters, digits, dots, dashes or underscores.")
        if role not in ROLES:
            raise ValueError("Unknown role.")
        if problem := password_problem(password, username):
            raise ValueError(problem)
        now, hashed = self.clock(), self.hasher.hash(password)
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            exists = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
            if exists and not replace:
                raise ValueError(f"{username} already exists. Use --reset to set a new password.")
            if exists:
                conn.execute("UPDATE users SET password_hash = ?, changed_at = ? WHERE username = ?",
                             (hashed, now, username))
                conn.execute("DELETE FROM sessions WHERE username = ? COLLATE NOCASE AND provider = 'local'", (username,))
                conn.execute("DELETE FROM login_failures")
            else:
                conn.execute("INSERT INTO users (username, password_hash, created_at, changed_at, email, full_name, role) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?)", (username, hashed, now, now, email, full_name[:80], role))
        self.audit("password_reset" if exists else "admin_created" if role == "administrator" else "account_created",
                   username, "", by)

    def local_users(self) -> list[dict]:
        with closing(self._connect()) as conn:
            return [{"id": f"local:{r[0]}", "source": "This computer", "email": r[1] or r[0], "full_name": r[2], "role": r[3],
                     "is_active": bool(r[4]), "created_at": r[5], "last_seen_at": r[6]} for r in conn.execute(
                "SELECT username, email, full_name, role, active, created_at, last_login FROM users ORDER BY created_at")]

    def update_local_user(self, username: str, by: dict, role: str | None = None, active: bool | None = None) -> None:
        if role is not None and role not in ROLES:
            raise AuthError(422, "Unknown role.")
        if by["provider"] == "local" and by["username"].casefold() == username.casefold():
            raise AuthError(409, "You cannot change your own role or deactivate yourself.")
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT username, role, active FROM users WHERE username = ?", (username,)).fetchone()
            if row is None:
                raise AuthError(404, "This account does not exist.")
            new = (role or row[1], row[2] if active is None else int(active))
            conn.execute("UPDATE users SET role = ?, active = ? WHERE username = ?", (*new, username))
            if not new[1]:
                conn.execute("DELETE FROM sessions WHERE username = ? COLLATE NOCASE AND provider = 'local'", (username,))
        if new[0] != row[1]:
            self.audit("role_changed", by["username"], f"{row[0]}: {row[1]} to {new[0]}")
        if new[1] != row[2]:
            self.audit("account_activated" if new[1] else "account_deactivated", by["username"], row[0])

    # ------------------------------------------------------------ one-time links (first setup, local password reset)
    def one_time_link(self, purpose: str, username: str = "") -> str:
        token = secrets.token_urlsafe(24)
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM one_time_links WHERE (purpose = ? AND username = ? COLLATE NOCASE) OR expires_at < ?",
                         (purpose, username, self.clock()))
            conn.execute("INSERT INTO one_time_links VALUES (?, ?, ?, ?)",
                         (_digest(token), purpose, username, self.clock() + (SETUP_S if purpose == "setup" else RESET_S)))
        return token

    def _link(self, token: str, purpose: str) -> str:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT username FROM one_time_links WHERE token_sha256 = ? AND purpose = ? AND expires_at > ?",
                               (_digest(str(token)), purpose, self.clock())).fetchone()
        if row is None:
            raise AuthError(410, "This link was already used or has expired. Ask for a new one.")
        return row[0]

    def _used(self, token: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM one_time_links WHERE token_sha256 = ?", (_digest(token),))

    def setup(self, token: str, username: str, password: str, full_name: str = "") -> None:
        """The first administrator. The link is opened by the launcher on this computer and works once."""
        if self.has_admin():
            raise AuthError(409, "There is already an administrator. Sign in instead.")
        self._link(token, "setup")
        self.set_password(username, password, role="administrator", full_name=full_name,
                          email=username if "@" in username else "", by="setup")
        self._used(token)

    # ------------------------------------------------------------ registration and forgotten passwords
    def _limit(self, client: str, kind: str, most: int) -> None:
        now = self.clock()
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            n = conn.execute("SELECT COUNT(*) FROM login_failures WHERE client = ? AND at > ?",
                             (f"{kind}:{client}", now - 3600)).fetchone()[0]
            if n >= most:
                raise AuthError(429, "Too many requests. Try again in an hour.", 3600)
            conn.execute("INSERT INTO login_failures VALUES (?, ?, '')", (now, f"{kind}:{client}"))

    def register(self, email: str, password: str, full_name: str, client: str, page: str) -> dict:
        """A new account, always as Viewer. confirm=True: the person must open a link in their email first."""
        email, full_name = (email or "").strip(), " ".join((full_name or "").split())[:80]
        if not EMAIL.fullmatch(email):
            raise AuthError(422, "Enter a valid email address.")
        if problem := password_problem(password, email.split("@")[0] if len(email.split("@")[0]) > 3 else ""):
            raise AuthError(422, problem)
        self._limit(client, "signup", SIGNUPS_PER_HOUR)
        if self.cloud is None:
            try:
                self.set_password(email, password, role="viewer", email=email, full_name=full_name, by=client)
            except ValueError:
                raise AuthError(409, "This address already has an account. Sign in, or use Forgot password.") from None
            return {"confirm": False}
        try:
            ready = self.cloud.sign_up(email, password, full_name, page)
        except SupabaseError as exc:
            raise _cloud_problem(exc) from exc
        self.audit("account_created", email, "Supabase, role viewer", client)
        return {"confirm": not ready}

    def forgot(self, email: str, client: str, page: str) -> str:
        """What to tell the person. The answer never says whether the account exists."""
        self._limit(client, "forgot", SIGNUPS_PER_HOUR)
        self.audit("reset_requested", (email or "")[:80], "", client)
        if self.cloud is None or not EMAIL.fullmatch((email or "").strip()):
            return ("Accounts on this computer have no email service. Ask an administrator for a reset link: Account, People, "
                    "Reset password.")
        try:
            self.cloud.recover(email.strip(), page)
        except SupabaseError as exc:
            if exc.status is None or exc.status == 429:
                raise _cloud_problem(exc) from exc
        return "If this address has an account, a message with a reset link is on its way. It can take a few minutes."

    def reset(self, token: str, password: str, kind: str, client: str) -> None:
        """Set a new password with a one-time link: ours (kind local) or the one Supabase sent by email."""
        if problem := password_problem(password):
            raise AuthError(422, problem)
        if kind == "local":
            username = self._link(token, "reset")
            try:
                self.set_password(username, password, replace=True, by=client)
            except ValueError as exc:
                raise AuthError(422, str(exc)) from exc
            self._used(token)
            return
        if self.cloud is None:
            raise AuthError(410, "This link does not belong to this installation.")
        try:
            who = self.cloud.user(token)
            self.cloud.set_password(token, password)
            self.cloud.sign_out(token, "global")
        except SupabaseError as exc:
            if exc.status in (401, 403):
                raise AuthError(410, "This link was already used or has expired. Ask for a new one.") from exc
            raise _cloud_problem(exc) from exc
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ? AND provider = 'supabase'", (who["id"],))
        self.audit("password_reset", who.get("email", ""), "by email link", client)

    def change_password(self, token: str, current: str, new: str, client: str) -> None:
        me = self.session(token)
        if me is None:
            raise AuthError(401, "Sign in to continue.")
        if problem := password_problem(new, me["username"].split("@")[0]):
            raise AuthError(422, problem)
        self.check_password(me["username"], current, client, provider=me["provider"])
        if me["provider"] == "local":
            self.set_password(me["username"], new, replace=True, by=client)
            return
        try:
            self.cloud.set_password(self.cloud_token(token), new)
        except SupabaseError as exc:
            raise _cloud_problem(exc) from exc
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ? AND provider = 'supabase'", (me["user_id"],))
        self.audit("password_changed", me["username"], "", client)

    def rename(self, token: str, full_name: str) -> None:
        me, full_name = self.session(token), " ".join((full_name or "").split())[:80]
        if me["provider"] == "supabase":
            try:
                self.cloud.rename(self.cloud_token(token), me["user_id"], full_name)
            except SupabaseError as exc:
                raise _cloud_problem(exc) from exc
        with closing(self._connect()) as conn, conn:
            if me["provider"] == "local":
                conn.execute("UPDATE users SET full_name = ? WHERE username = ?", (full_name, me["username"]))
            conn.execute("UPDATE sessions SET full_name = ? WHERE token_sha256 = ?", (full_name, _digest(token)))

    # ------------------------------------------------------------ login
    def _pause(self, conn, client: str, now: float) -> int:
        """Seconds left before this client may try again (doubles with every further failure)."""
        times = [r[0] for r in conn.execute("SELECT at FROM login_failures WHERE client = ? AND at > ? ORDER BY at",
                                            (client, now - FAILURE_WINDOW_S))]
        if len(times) < FREE_FAILURES:
            return 0
        lock = min(MAX_LOCK_S, FIRST_LOCK_S * 2 ** (len(times) - FREE_FAILURES))
        return max(0, int(times[-1] + lock - now + 0.999))

    def check_password(self, identifier: str, password: str, client: str, provider: str | None = None) -> dict:
        """The account behind a correct name and password. Counts and pauses wrong attempts."""
        from argon2.exceptions import InvalidHashError, VerificationError

        identifier, now = (identifier or "").strip()[:80], self.clock()
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")              # every process shares one failure counter
            wait = self._pause(conn, client, now)
            if not wait:                                 # counted first, so parallel guesses cannot slip through
                attempt = conn.execute("INSERT INTO login_failures VALUES (?, ?, ?)", (now, client, identifier)).lastrowid
            row = conn.execute("SELECT username, password_hash, role, active, full_name FROM users WHERE username = ? "
                               "OR (email <> '' AND email = ? COLLATE NOCASE)", (identifier, identifier)).fetchone()
        if wait:
            self.audit("login_blocked", identifier, f"too many attempts, {wait} s left", client)
            raise AuthError(429, f"Too many attempts. Try again in {wait} seconds.", wait)
        account, problem = None, None
        # An address can have an account here and one in Supabase: the cloud account comes first, then this computer.
        if provider != "local" and self.cloud is not None and "@" in identifier:
            try:
                account = self._cloud_account(identifier, password, conn_attempt=attempt)
            except AuthError as exc:
                if exc.status == 403 or row is None or provider == "supabase":
                    raise
                problem = exc                            # no internet: the account on this computer still works
        if account is None and provider != "supabase":
            try:
                valid = self.hasher.verify(row[1] if row else self._dummy, password[:MAX_PASSWORD]) and row is not None
            except (VerificationError, InvalidHashError):
                valid = False
            if valid:
                if self.hasher.check_needs_rehash(row[1]):
                    with closing(self._connect()) as conn, conn:
                        conn.execute("UPDATE users SET password_hash = ? WHERE username = ?",
                                     (self.hasher.hash(password), row[0]))
                account = {"provider": "local", "username": row[0], "user_id": "", "role": row[2], "active": bool(row[3]),
                           "full_name": row[4], "tokens": None}
        if account is None and problem is not None:
            raise problem
        if account is None:
            self.audit("login_failed", identifier, "wrong name or password", client)
            raise AuthError(401, "The email or password is not correct.")
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM login_failures WHERE client = ? AND (rowid = ? OR at <= ?)", (client, attempt, now))
        return account

    def _cloud_account(self, email: str, password: str, conn_attempt: int) -> dict | None:
        def not_a_wrong_password():                      # an outage must not lock anybody out
            with closing(self._connect()) as conn, conn:
                conn.execute("DELETE FROM login_failures WHERE rowid = ?", (conn_attempt,))
        try:
            tokens = self.cloud.sign_in(email, password)
            profile = self.cloud.profile(tokens["access_token"], tokens["user"]["id"])
        except SupabaseError as exc:
            if exc.code == "email_not_confirmed":
                not_a_wrong_password()
                raise AuthError(403, "Confirm your email address first: open the link in the message we sent you.") from exc
            if exc.status in (400, 401, 422) and exc.code in ("invalid_credentials", "invalid_grant", ""):
                return None
            not_a_wrong_password()
            raise _cloud_problem(exc) from exc
        if profile is None:
            raise AuthError(503, "The account database is not set up yet. Run the SQL file from the setup guide.")
        return {"provider": "supabase", "username": profile["email"], "user_id": profile["id"], "role": profile["role"],
                "active": profile["is_active"], "full_name": profile["full_name"], "tokens": _keep(tokens, self.clock())}

    def login(self, username: str, password: str, client: str = "local", remember: bool = False) -> dict:
        account, now = self.check_password(username, password, client), self.clock()
        if not account["active"]:
            self.audit("login_failed", account["username"], "account is deactivated", client)
            raise AuthError(403, "This account is deactivated. Ask an administrator.")
        token, limit = secrets.token_urlsafe(32), REMEMBER_S if remember else ABSOLUTE_S
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM sessions WHERE expires_at < ? OR (remember = 0 AND last_seen < ?)", (now, now - IDLE_S))
            conn.execute("INSERT INTO sessions (token_sha256, username, created_at, last_seen, expires_at, provider, user_id, role, "
                         "full_name, sealed, checked_at, confirmed_at, remember) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (_digest(token), account["username"], now, now, now + limit, account["provider"], account["user_id"],
                          account["role"], account["full_name"], self._seal(token, account["tokens"]), now, now, int(remember)))
            if account["provider"] == "local":
                conn.execute("UPDATE users SET last_login = ? WHERE username = ?", (now, account["username"]))
        self.audit("login", account["username"], "remembered on this device" if remember else "", client)
        if account["provider"] == "supabase":
            self._cloud_log(account["tokens"]["access"], "login")
        return {"token": token, "username": account["username"], "role": account["role"], "expires_at": now + limit}

    # ------------------------------------------------------------ sessions
    @staticmethod
    def _seal(token: str, tokens: dict | None) -> bytes | None:
        if tokens is None:
            return None
        from cryptography.fernet import Fernet
        return Fernet(_seal_key(token)).encrypt(json.dumps(tokens).encode())

    @staticmethod
    def _open(token: str, sealed: bytes) -> dict:
        from cryptography.fernet import Fernet
        return json.loads(Fernet(_seal_key(token)).decrypt(sealed))

    def session(self, token: str | None, *, touch: bool = True) -> dict | None:
        """The live session of a token with the CURRENT role, or None. touch=False does not count as activity."""
        if not isinstance(token, str) or not token or len(token) > 200:
            return None
        now, digest = self.clock(), _digest(token)
        with closing(self._connect()) as conn, conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT s.*, u.role AS local_role, u.active AS local_active, u.full_name AS local_name FROM sessions s "
                               "LEFT JOIN users u ON s.provider = 'local' AND u.username = s.username WHERE token_sha256 = ?",
                               (digest,)).fetchone()
            if row is None:
                return None
            idle = REMEMBER_S if row["remember"] else IDLE_S
            gone = row["provider"] == "local" and not row["local_active"]
            if gone or now >= row["expires_at"] or now - row["last_seen"] >= idle:
                conn.execute("DELETE FROM sessions WHERE token_sha256 = ?", (digest,))
                return None
            if touch and now - row["last_seen"] > 30:    # at most one write per half minute
                conn.execute("UPDATE sessions SET last_seen = ? WHERE token_sha256 = ?", (now, digest))
        role, name, stale = row["local_role"], row["local_name"], False
        if row["provider"] == "supabase":
            checked = self._recheck(token, row, now)
            if checked is None:
                return None
            role, name, stale = checked
        return {"username": row["username"], "role": role, "full_name": name or "", "provider": row["provider"],
                "user_id": row["user_id"], "signed_in_at": row["created_at"], "expires_at": row["expires_at"],
                "remember": bool(row["remember"]), "offline": stale, "idle_expires_at": (now if touch else row["last_seen"]) + idle}

    def _recheck(self, token: str, row, now: float):
        """Role and activation from Supabase, at most once a minute per session. None ends the session."""
        cached = (row["role"], row["full_name"], now - row["confirmed_at"] > 3 * RECHECK_S)
        if now - row["checked_at"] < RECHECK_S:
            return cached
        digest = row["token_sha256"]
        with closing(self._connect()) as conn, conn:     # one of the processes asks, the others use the last answer
            if conn.execute("UPDATE sessions SET checked_at = ? WHERE token_sha256 = ? AND checked_at = ?",
                            (now, digest, row["checked_at"])).rowcount == 0:
                return cached
        ended = False
        try:
            profile = self.cloud.profile(self.cloud_token(token), row["user_id"]) if self.cloud is not None else None
            ended = profile is None or not profile["is_active"]
        except SupabaseError as exc:
            if exc.status in (400, 401, 403):            # signed out or removed there
                ended = True
            elif now - row["confirmed_at"] < OFFLINE_S:  # no internet: keep working with the last known role
                return row["role"], row["full_name"], True
            else:
                ended = True
        with closing(self._connect()) as conn, conn:
            if ended:
                conn.execute("DELETE FROM sessions WHERE token_sha256 = ?", (digest,))
                return None
            conn.execute("UPDATE sessions SET role = ?, full_name = ?, confirmed_at = ? WHERE token_sha256 = ?",
                         (profile["role"], profile["full_name"], now, digest))
        return profile["role"], profile["full_name"], False

    def cloud_token(self, token: str) -> str:
        """This session's own Supabase access token, renewed when it is about to end."""
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT sealed FROM sessions WHERE token_sha256 = ?", (_digest(token),)).fetchone()
        if row is None or row[0] is None or self.cloud is None:
            raise SupabaseError(401, "This session has no Supabase account.")
        tokens = self._open(token, row[0])
        if tokens["until"] - self.clock() > 90:
            return tokens["access"]
        fresh = _keep(self.cloud.refresh(tokens["refresh"]), self.clock())
        with closing(self._connect()) as conn, conn:
            conn.execute("UPDATE sessions SET sealed = ? WHERE token_sha256 = ?", (self._seal(token, fresh), _digest(token)))
        return fresh["access"]

    def logout(self, token: str, client: str = "local") -> None:
        found = self.session(token, touch=False)
        if found and found["provider"] == "supabase":
            try:
                access = self.cloud_token(token)
                self.cloud.log(access, "logout")
                self.cloud.sign_out(access)
            except SupabaseError:
                pass                                     # the session here ends in any case
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM sessions WHERE token_sha256 = ?", (_digest(token or ""),))
        if found:
            self.audit("logout", found["username"], "", client)

    # ------------------------------------------------------------ people (administrators)
    def people(self, token: str) -> list[dict]:
        me, out = self.session(token), self.local_users()
        if me["provider"] == "supabase":
            out = [{**p, "source": "Supabase"} for p in self.cloud.profiles(self.cloud_token(token))] + out
        return out

    def update_user(self, token: str, target: str, role: str | None, active: bool | None) -> None:
        me = self.session(token)
        if target.startswith("local:"):
            self.update_local_user(target[6:], me, role, active)
            return
        if me["provider"] != "supabase":
            raise AuthError(409, "Sign in with your Supabase account to manage Supabase accounts.")
        try:
            self.cloud.update_user(self.cloud_token(token), target, role, active)      # the database checks the rights again
        except SupabaseError as exc:
            raise AuthError(403 if exc.code == "42501" else 409 if exc.status and exc.status < 500 else 503, exc.detail) from exc
        with closing(self._connect()) as conn, conn:     # takes effect at the person's next request
            conn.execute("UPDATE sessions SET checked_at = 0 WHERE user_id = ?", (target,))

    def _cloud_log(self, access: str, event: str, detail: str = "") -> None:
        def send():
            try:
                self.cloud.log(access, event, detail)
            except (SupabaseError, AttributeError) as exc:
                log.info("audit entry not copied to Supabase: %s", exc)
        threading.Thread(target=send, daemon=True).start()

    def record_action(self, token: str, who: dict, detail: str, client: str) -> None:
        self.audit("action", who["username"], detail, client)
        if who["provider"] == "supabase":
            try:
                self._cloud_log(self.cloud_token(token), "action", detail)
            except SupabaseError:
                pass

    # ------------------------------------------------------------ audit
    def audit(self, event: str, username: str, detail: str, client: str = "local") -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("INSERT INTO auth_audit (at, event, username, detail, client) VALUES (?, ?, ?, ?, ?)",
                         (self.clock(), event, username[:80], detail[:300], client[:60]))

    def audit_log(self, limit: int = 100) -> list[dict]:
        with closing(self._connect()) as conn:
            return [dict(zip(("seq", "at", "event", "username", "detail", "client"), r)) for r in conn.execute(
                "SELECT seq, at, event, username, detail, client FROM auth_audit ORDER BY seq DESC LIMIT ?", (limit,))]


def _keep(tokens: dict, now: float) -> dict:
    return {"access": tokens["access_token"], "refresh": tokens["refresh_token"], "until": now + float(tokens.get("expires_in", 3600))}


def _cloud_problem(exc: SupabaseError) -> AuthError:
    if exc.status is None:
        return AuthError(503, exc.detail)
    if exc.status == 429 or "rate_limit" in exc.code:
        return AuthError(429, "Supabase is limiting messages at the moment. Try again later.", 60)
    if exc.code == "email_address_not_authorized":
        return AuthError(422, "Supabase's built-in email reaches only your Supabase team. Set up your own SMTP there, or turn off "
                              "Confirm email.")
    if exc.code == "signup_disabled":
        return AuthError(403, "New accounts are turned off at the moment.")
    if exc.status < 500:
        return AuthError(422, exc.detail)
    return AuthError(503, "Supabase has a problem at the moment. Try again later.")


# ---------------------------------------------------------------------- HTTP side
def _headers(scope) -> dict[str, str]:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}


def request_token(headers: dict[str, str]) -> tuple[str | None, bool]:
    """(session token, came from the cookie)."""
    scheme, _, value = headers.get("authorization", "").partition(" ")
    if scheme.lower() == "bearer" and value.strip():
        return value.strip(), False
    try:
        morsel = SimpleCookie(headers.get("cookie", "")).get(COOKIE)
    except CookieError:
        morsel = None
    return (morsel.value if morsel else None), True


def same_host(headers: dict[str, str]) -> bool:
    """False when a browser says the request comes from another site or another port."""
    if headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        return False
    origin = headers.get("origin")
    return origin is None or urlsplit(origin).netloc == headers.get("host", "")


class AuthMiddleware:
    """Pure ASGI (it does not buffer the event stream). No session: 401, or the login page for a web page."""

    def __init__(self, app, store: AuthStore, mode: str = "live"):
        self.app, self.store, self.mode = app, store, mode

    async def _reply(self, send, status: int, body: dict, extra=()):
        payload = json.dumps(body).encode()
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", b"application/json"), (b"cache-control", b"no-store"),
            (b"content-length", str(len(payload)).encode()), *extra]})
        await send({"type": "http.response.body", "body": payload})

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        from starlette.concurrency import run_in_threadpool

        path, method = scope["path"], scope["method"]
        headers = _headers(scope)
        if path in PUBLIC or path.startswith(PUBLIC_PREFIXES):
            await self.app(scope, receive, send)
            return
        token, from_cookie = request_token(headers)
        found = await run_in_threadpool(self.store.session, token, touch=path != "/api/live/stream")
        if found is None:
            if path.startswith("/api/") or method not in SAFE_METHODS:
                await self._reply(send, 401, {"detail": "Sign in to continue."})
            else:
                await send({"type": "http.response.start", "status": 303, "headers": [
                    (b"location", b"/login?next=" + path[1:].encode() if path in ("/monitor", "/account") else b"/login"),
                    (b"cache-control", b"no-store"), (b"content-length", b"0")]})
                await send({"type": "http.response.body", "body": b""})
            return
        if from_cookie and method not in SAFE_METHODS and not (
                same_host(headers) and hmac.compare_digest(headers.get(CSRF_HEADER, "").encode(),
                                                           csrf_token(token).encode())):
            await run_in_threadpool(self.store.audit, "csrf_refused", found["username"], f"{method} {path}",
                                    client_of(scope))
            await self._reply(send, 403, {"detail": "This request was refused (CSRF check). Reload the page."})
            return
        needed = needed_role(method, path, self.mode)
        if not allowed(found["role"], needed):
            await run_in_threadpool(self.store.audit, "not_permitted", found["username"], f"{method} {path}", client_of(scope))
            await self._reply(send, 403, {"detail": f"Your role ({found['role']}) does not allow this. It needs: {needed}."})
            return
        scope.setdefault("state", {})
        scope["state"].update(user=found["username"], role=found["role"], session=found, token=token)
        status = {}

        async def watch(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, watch)
        finally:
            if method not in SAFE_METHODS and path not in ("/api/auth/logout", "/api/auth/password", "/api/assistant/ask"):
                await run_in_threadpool(self.store.record_action, token, found,
                                        f"{method} {path} -> {status.get('code', 'no answer')}", client_of(scope))


def client_of(scope) -> str:
    return (scope.get("client") or ("local",))[0]
