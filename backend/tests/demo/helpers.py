"""Shared HTTP client for the demo verification harness (stdlib only)."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

API_BASE = os.environ.get("ACIRO_API", "http://100.64.0.9:8000").rstrip("/")


class ApiError(Exception):
    pass


def _req(method, path, body=None, timeout=30):
    url = f"{API_BASE}{path}"
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw
    except Exception as e:  # connection refused / timeout / DNS
        raise ApiError(f"{method} {path}: {e}")


class Api:
    base = API_BASE

    def get(self, path, timeout=30):
        return _req("GET", path, timeout=timeout)

    def post(self, path, body, timeout=60):
        return _req("POST", path, body, timeout=timeout)

    def up(self):
        try:
            s, _ = self.get("/health", timeout=6)
            return s == 200
        except ApiError:
            return False
