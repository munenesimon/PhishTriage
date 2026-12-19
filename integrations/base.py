"""Provider framework: normalised observations, structured errors, safe HTTP, rate limiting.

Provider responses are untrusted data. They are size-limited, parsed defensively, reduced to a small
whitelist of fields, and never interpreted as instructions. API keys travel only in request headers and
redirects are disabled so a key can never be forwarded to another host.
"""
from __future__ import annotations

import json
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

VERDICTS = ("malicious", "suspicious", "clean", "unknown", "error")
INDICATOR_TYPES = ("ip", "domain", "url", "file_hash")
MAX_RESPONSE_BYTES = 1_000_000


# ------------------------------------------------------------------ errors
class ProviderError(Exception):
    """Base error. `code` is stable and safe to display; messages never contain API keys."""
    code = "provider_error"


class InvalidKeyError(ProviderError):
    code = "invalid_key"


class RateLimitedError(ProviderError):
    code = "rate_limited"

    def __init__(self, message: str = "Rate limit reached.", retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class ProviderTimeout(ProviderError):
    code = "timeout"


class ProviderUnavailable(ProviderError):
    code = "unavailable"


class ProviderServerError(ProviderError):
    code = "server_error"


class MalformedResponse(ProviderError):
    code = "malformed_response"


class RejectedIndicator(ProviderError):
    code = "rejected_indicator"


# ------------------------------------------------------------- observation
def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def clip(value: Any, limit: int = 200) -> Any:
    """Keep provider-supplied strings short and plain; drop anything structured."""
    if isinstance(value, str):
        return "".join(ch for ch in value if ch.isprintable())[:limit]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return None


@dataclass
class Observation:
    provider: str
    indicator: str
    indicator_type: str
    verdict: str
    detections: int | None = None
    confidence: float | None = None       # ONLY when the provider supplies one; never derived from counts
    checked_at: str = field(default_factory=now_iso)
    reference: str | None = None
    cache_status: str = "live"            # live | cache
    error: dict[str, Any] | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"invalid verdict {self.verdict!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def error_for(cls, provider: str, indicator: str, indicator_type: str, exc: ProviderError | str) -> "Observation":
        code = exc.code if isinstance(exc, ProviderError) else "error"
        msg = str(exc) if isinstance(exc, ProviderError) else exc
        return cls(provider, indicator, indicator_type, "error", error={"code": code, "message": clip(msg, 200)})


# -------------------------------------------------------------------- HTTP
@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise MalformedResponse("The provider returned something that is not valid JSON.") from None


class HttpClient:
    """Thin wrapper over requests with safe defaults. `session` is injectable for tests."""

    def __init__(self, session: Any | None = None, timeout: tuple[float, float] = (5, 15),
                 user_agent: str = "PhishTriage/0.1 (local analyst tool)") -> None:
        if session is None:
            import requests
            session = requests.Session()
        self.session, self.timeout, self.user_agent = session, timeout, user_agent

    def get(self, url: str, *, headers: dict[str, str], params: dict[str, Any] | None = None) -> HttpResponse:
        return self._send("GET", url, headers=headers, params=params)

    def post(self, url: str, *, headers: dict[str, str], json_body: dict[str, Any]) -> HttpResponse:
        return self._send("POST", url, headers={**headers, "Content-Type": "application/json"},
                          data=json.dumps(json_body).encode("utf-8"))

    def _send(self, method: str, url: str, *, headers: dict[str, str], params: dict[str, Any] | None = None,
              data: bytes | None = None) -> HttpResponse:
        import requests
        hdrs = {"User-Agent": self.user_agent, **headers}
        try:
            kwargs: dict[str, Any] = {"headers": hdrs, "timeout": self.timeout, "allow_redirects": False, "stream": True}
            if params is not None:
                kwargs["params"] = params
            if data is not None:
                kwargs["data"] = data
            r = self.session.request(method, url, **kwargs)
            try:
                chunks, size = [], 0
                for chunk in r.iter_content(chunk_size=65536):
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise MalformedResponse("The provider response was unexpectedly large and was discarded.")
                    chunks.append(chunk)
                return HttpResponse(r.status_code, {k.lower(): v for k, v in r.headers.items()}, b"".join(chunks))
            finally:
                r.close()
        except requests.exceptions.Timeout:
            raise ProviderTimeout("The provider did not respond in time.") from None
        except requests.exceptions.RequestException as exc:
            raise ProviderUnavailable(f"Could not reach the provider ({type(exc).__name__}).") from None


# ------------------------------------------------------------ rate limiting
class RateLimiter:
    """Client-side budget so a long job cannot burn through a daily quota. Thread-safe."""

    def __init__(self, per_minute: int | None = None, per_day: int | None = None,
                 clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 max_wait: float = 30.0) -> None:
        self.per_minute, self.per_day, self.clock, self.sleep, self.max_wait = per_minute, per_day, clock, sleep, max_wait
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        with self._lock:
            now = self.clock()
            while self._calls and now - self._calls[0] > 86400:
                self._calls.popleft()
            if self.per_day is not None and len(self._calls) >= self.per_day:
                raise RateLimitedError("The daily lookup budget for this provider is used up.",
                                       retry_after=86400 - (now - self._calls[0]))
            if self.per_minute is not None:
                recent = [t for t in self._calls if now - t < 60]
                if len(recent) >= self.per_minute:
                    wait = 60 - (now - recent[0])
                    if wait > self.max_wait:
                        raise RateLimitedError("The per-minute limit was reached.", retry_after=wait)
                    self.sleep(wait)
                    now = self.clock()
            self._calls.append(now)


# ----------------------------------------------------------------- provider
class Provider(ABC):
    name: str = ""
    display_name: str = ""
    supported_types: frozenset[str] = frozenset()
    quality_note: str = ""
    key_test_note: str = "Makes one small request to check the key."

    def __init__(self, api_key: str, http: HttpClient | None = None, limiter: RateLimiter | None = None) -> None:
        self._api_key = api_key
        self.http = http or HttpClient()
        self.limiter = limiter

    def __repr__(self) -> str:          # never expose the key
        return f"<{type(self).__name__}>"

    def _throttle(self) -> None:
        if self.limiter:
            self.limiter.acquire()

    @abstractmethod
    def lookup(self, indicator_type: str, indicator: str) -> Observation:
        """Return a normalised observation or raise a ProviderError subclass."""

    @abstractmethod
    def validate_key(self) -> None:
        """Make one cheap request to confirm the key works. Raises ProviderError on failure."""

    def _raise_for_status(self, resp: HttpResponse) -> None:
        s = resp.status
        if s in (401, 403):
            raise InvalidKeyError("The provider rejected the API key.")
        if s == 429:
            ra = resp.headers.get("retry-after", "")
            raise RateLimitedError("The provider's rate limit was reached.", float(ra) if ra.isdigit() else None)
        if s in (400, 422):
            raise RejectedIndicator("The provider rejected this indicator.")
        if 500 <= s < 600:
            raise ProviderServerError(f"The provider reported a server error ({s}).")
        if s >= 300 and s != 404:
            raise ProviderError(f"Unexpected response from the provider ({s}).")
