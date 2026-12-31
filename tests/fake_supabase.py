"""A stand-in for a Supabase project, for tests only: Auth in memory, and the accounts tables with the same rules
as supabase/migrations. With rest_url the table requests go to a real PostgREST and PostgreSQL instead
(tests/test_supabase_database.py), so the SQL file itself is what decides."""
from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import requests

KEY = "sb_publishable_test_key_0123456789"


class FakeSupabase:
    def __init__(self, rest_url=None, make_token=None, on_signup=None, confirm=False):
        self.rest_url, self.make_token, self.on_signup, self.confirm = rest_url, make_token, on_signup, confirm
        self.users, self.tokens, self.refreshes, self.profiles, self.audit = {}, {}, {}, {}, []
        self.mails, self.down, self.calls, self.seen_keys = [], False, 0, set()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def any(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.calls += 1
                if outer.down:
                    self.close_connection = True
                    self.connection.close()
                    return
                outer.seen_keys.add(self.headers.get("apikey"))
                url = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                token = (self.headers.get("Authorization") or "").removeprefix("Bearer ") or None
                if outer.rest_url and url.path.startswith("/rest/v1/"):
                    r = requests.request(self.command, outer.rest_url + self.path[8:], data=raw, timeout=10, headers={
                        "Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
                    self.send_response(r.status_code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(r.content)))
                    self.end_headers()
                    self.wfile.write(r.content)
                    return
                if self.headers.get("apikey") != KEY:
                    self.answer(401, {"message": "Invalid API key"})
                    return
                self.answer(*outer.handle(self.command, url.path, query, json.loads(raw or b"{}"), token))
            do_GET = do_POST = do_PUT = do_PATCH = any
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()

    def issue(self, user):
        access = self.make_token(user["id"]) if self.make_token else f"access-{uuid.uuid4().hex}"
        refresh = f"refresh-{uuid.uuid4().hex}"
        self.tokens[access], self.refreshes[refresh] = user["id"], user["id"]
        return {"access_token": access, "refresh_token": refresh, "expires_in": 3600,
                "user": {"id": user["id"], "email": user["email"]}}

    def by_id(self, uid):
        return next((u for u in self.users.values() if u["id"] == uid), None)

    def make_admin(self, email):
        self.profiles[self.users[email]["id"]]["role"] = "administrator"

    def handle(self, method, path, query, body, token):
        user = self.by_id(self.tokens.get(token)) if token else None
        if path == "/auth/v1/settings":
            return 200, {"disable_signup": False, "mailer_autoconfirm": not self.confirm}
        if path == "/auth/v1/signup":
            email = body["email"].lower()
            if email in self.users:
                return 422, {"error_code": "user_already_exists", "msg": "User already registered"}
            u = self.users[email] = {"id": str(uuid.uuid4()), "email": email, "password": body["password"], "confirmed": not self.confirm}
            if self.on_signup:
                self.on_signup(u, body.get("data") or {})
            else:                              # what the trigger does: the role in the request is ignored
                self.profiles[u["id"]] = {"id": u["id"], "email": email, "full_name": (body.get("data") or {}).get("full_name", ""),
                                          "role": "viewer", "is_active": True, "last_seen_at": None,
                                          "created_at": datetime.now(timezone.utc).isoformat()}
            return 200, self.issue(u) if u["confirmed"] else {"id": u["id"], "email": email}
        if path == "/auth/v1/token" and query.get("grant_type") == "password":
            u = self.users.get(body["email"].lower())
            if u is None or u["password"] != body["password"]:
                return 400, {"error_code": "invalid_credentials", "msg": "Invalid login credentials"}
            return (200, self.issue(u)) if u["confirmed"] else (400, {"error_code": "email_not_confirmed", "msg": "Email not confirmed"})
        if path == "/auth/v1/token":
            uid = self.refreshes.pop(body["refresh_token"], None)
            return (200, self.issue(self.by_id(uid))) if uid else (400, {"error_code": "refresh_token_not_found", "msg": "Invalid"})
        if path == "/auth/v1/recover":
            if body["email"].lower() in self.users:
                self.mails.append((body["email"], query["redirect_to"], self.issue(self.users[body["email"].lower()])["access_token"]))
            return 200, {}
        if user is None:
            return 401, {"code": "42501", "message": "permission denied"} if path.startswith("/rest") else {"error_code": "no_authorization"}
        if path == "/auth/v1/user":
            if method == "PUT":
                user["password"] = body["password"]
            return 200, {"id": user["id"], "email": user["email"]}
        if path == "/auth/v1/logout":
            for store in (self.tokens, self.refreshes):
                for key in [k for k, uid in store.items() if uid == user["id"] and (query.get("scope") == "global" or k == token)]:
                    del store[key]
            return 204, None
        me = self.profiles[user["id"]]
        admin = me["role"] == "administrator" and me["is_active"]
        if path == "/rest/v1/profiles":
            wanted = query.get("id", "").removeprefix("eq.")
            rows = [p for p in self.profiles.values() if (admin or p["id"] == user["id"]) and (not wanted or p["id"] == wanted)]
            if method == "PATCH":
                me["full_name"] = body["full_name"]
            return 200, rows
        if path == "/rest/v1/rpc/admin_update_user":
            if not admin:
                return 403, {"code": "42501", "message": "Only an administrator can change accounts."}
            if body["target"] == user["id"]:
                return 400, {"code": "22023", "message": "You cannot change your own role or deactivate yourself."}
            target = self.profiles[body["target"]]
            target["role"] = body["new_role"] or target["role"]
            target["is_active"] = target["is_active"] if body["active"] is None else body["active"]
            return 200, target
        if path == "/rest/v1/rpc/log_event":
            self.audit.append({"id": len(self.audit) + 1, "at": datetime.now(timezone.utc).isoformat(), "actor_email": user["email"],
                               "event": body["event"], "detail": body["detail"]})
            return 200, None
        if path == "/rest/v1/audit_log":
            return 200, list(reversed(self.audit)) if admin else []
        return 404, {"code": "PGRST205", "message": "not found"}


def wait_until(check, seconds=5.0):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return True
        time.sleep(.05)
    return False
