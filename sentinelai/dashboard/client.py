"""HTTP client the dashboard uses to reach the SentinelAI API."""
from __future__ import annotations

import copy
import time

import requests


class ApiError(RuntimeError):
    def __init__(self, status: int | None, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


REUSE_S = 1.0      # one page run asks for the same thing several times; it is fetched once


class ApiClient:
    def __init__(self, base_url: str, timeout: float = 30.0, token: str | None = None):  # real networks hold 100k+ alerts
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.trust_env = False  # local API: never route through a system proxy
        self.token = token
        self._recent: dict[tuple, tuple[float, object]] = {}

    def _call(self, method: str, path: str, **kwargs):
        try:
            kwargs.setdefault("timeout", self.timeout)
            if self.token:                  # per request: a session header could survive a redirect
                kwargs["headers"] = {"Authorization": f"Bearer {self.token}"}
            response = self.session.request(method, f"{self.base_url}{path}", **kwargs)
        except requests.RequestException as exc:
            raise ApiError(None, f"Cannot reach the API at {self.base_url} ({type(exc).__name__}).") from exc
        if response.status_code >= 400:
            try:
                body = response.json()
                detail = body.get("detail", response.text)
                if body.get("errors"):
                    detail += ": " + "; ".join(f"{e['field']} {e['problem']}" for e in body["errors"])
            except ValueError:
                detail = response.text or response.reason
            raise ApiError(response.status_code, str(detail))
        return response

    def get(self, path: str, fresh: bool = False, **params):
        params = {k: v for k, v in params.items() if v is not None and v != ""}
        key, now = (path, tuple(sorted((k, str(v)) for k, v in params.items()))), time.monotonic()
        hit = self._recent.get(key)
        if hit is not None and not fresh and now - hit[0] < REUSE_S:
            return copy.deepcopy(hit[1])        # a view may change what it got
        body = self._call("GET", path, params=params).json()
        self._recent = {k: v for k, v in self._recent.items() if now - v[0] < REUSE_S}
        self._recent[key] = (now, copy.deepcopy(body))
        return body

    def post(self, path: str, payload: dict, timeout: float | None = None):
        self._recent.clear()
        response = self._call("POST", path, json=payload, **({"timeout": timeout} if timeout else {}))
        self._recent.clear()
        return response.status_code, response.json()

    def download(self, path: str) -> bytes:
        return self._call("GET", path).content
