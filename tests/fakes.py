"""Fake HTTP session and providers for tests. No network is ever used."""
from __future__ import annotations

import json
from typing import Any, Callable

import requests

from integrations.base import HttpClient, Observation, Provider, RateLimiter


class FakeResponse:
    def __init__(self, status: int = 200, body: Any = None, headers: dict | None = None, raw: bytes | None = None):
        self.status_code = status
        self.headers = headers or {}
        self._raw = raw if raw is not None else json.dumps(body if body is not None else {}).encode()

    def iter_content(self, chunk_size=65536):
        for i in range(0, len(self._raw), chunk_size):
            yield self._raw[i:i + chunk_size]

    def close(self):
        pass


class FakeSession:
    """Queue of responses (or exceptions); records every call."""

    def __init__(self, *responses):
        self.queue = list(responses)
        self.calls: list[dict[str, Any]] = []

    def request(self, method, url, headers=None, params=None, data=None, timeout=None, allow_redirects=True, stream=False):
        self.calls.append(dict(method=method, url=url, headers=headers or {}, params=params or {}, timeout=timeout,
                               allow_redirects=allow_redirects, stream=stream,
                               json=json.loads(data) if data else None))
        item = self.queue.pop(0) if len(self.queue) > 1 else self.queue[0]
        if isinstance(item, BaseException):
            raise item
        return item

    def get(self, url, headers=None, params=None, timeout=None, allow_redirects=True, stream=False):
        self.calls.append(dict(method="GET", url=url, headers=headers or {}, params=params or {}, timeout=timeout,
                               allow_redirects=allow_redirects, stream=stream))
        item = self.queue.pop(0) if len(self.queue) > 1 else self.queue[0]
        if isinstance(item, BaseException):
            raise item
        return item


def http(*responses) -> tuple[HttpClient, FakeSession]:
    s = FakeSession(*responses)
    return HttpClient(session=s), s


TIMEOUT = requests.exceptions.Timeout("slow")
CONNERR = requests.exceptions.ConnectionError("boom")


class ScriptedProvider(Provider):
    """Provider whose behaviour per indicator is scripted: value is an Observation, an exception, or a callable."""
    name = "scripted"
    display_name = "Scripted"
    supported_types = frozenset({"ip", "domain", "url", "file_hash"})

    def __init__(self, script: dict[str, Any] | None = None, name: str = "scripted", types=None, default=None):
        super().__init__("K" * 16, http=None, limiter=RateLimiter())
        self.name = name
        if types:
            self.supported_types = frozenset(types)
        self.script, self.default, self.calls = script or {}, default, []

    def validate_key(self) -> None:
        pass

    def lookup(self, indicator_type: str, indicator: str) -> Observation:
        self.calls.append((indicator_type, indicator))
        item = self.script.get(indicator, self.default)
        if callable(item):
            item = item()
        if isinstance(item, BaseException):
            raise item
        if item is None:
            return Observation(self.name, indicator, indicator_type, "unknown")
        if isinstance(item, str):
            return Observation(self.name, indicator, indicator_type, item, detections=3 if item != "unknown" else None)
        return item
