"""Exercise the REAL requests-based HTTP path against a throwaway server on 127.0.0.1 (no internet)."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from integrations.abuseipdb import AbuseIPDB
from integrations.base import (
    HttpClient, MalformedResponse, ProviderTimeout, ProviderUnavailable, RateLimiter,
)
from integrations.otx import OTX

SEEN: list[dict] = []


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):      # clients hang up on purpose (timeouts); don't print tracebacks
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body=b"{}", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        SEEN.append({"path": self.path, "headers": dict(self.headers)})
        if self.path.startswith("/redirect"):
            self._send(302, headers={"Location": f"http://127.0.0.1:{self.server.server_port}/ok"})
        elif self.path.startswith("/slow"):
            time.sleep(1.5)
            self._send(200)
        elif self.path.startswith("/big"):
            self._send(200, b"{" + b" " * 1_200_000 + b"}")
        elif self.path.startswith("/limited"):
            self._send(429, headers={"Retry-After": "77"})
        elif self.path.startswith("/api/v2/check"):
            self._send(200, json.dumps({"data": {"abuseConfidenceScore": 88, "totalReports": 5, "isWhitelisted": False}}).encode())
        elif self.path.startswith("/api/v1/indicators"):
            self._send(200, json.dumps({"pulse_info": {"count": 4, "pulses": []}}).encode())
        else:
            self._send(200, b'{"hello": "world"}')


@pytest.fixture(scope="module")
def server():
    srv = QuietServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture(autouse=True)
def clear_seen():
    SEEN.clear()


def test_headers_are_sent_and_response_parsed(server):
    r = HttpClient().get(f"{server}/ok", headers={"Key": "K123456789"}, params={"a": "b c"})
    assert r.status == 200 and r.json() == {"hello": "world"}
    assert SEEN[0]["headers"]["Key"] == "K123456789" and "PhishTriage" in SEEN[0]["headers"]["User-Agent"]
    assert SEEN[0]["path"] == "/ok?a=b+c"


def test_redirects_are_never_followed_so_keys_cannot_be_forwarded(server):
    r = HttpClient().get(f"{server}/redirect", headers={"Key": "K123456789"})
    assert r.status == 302
    assert [s["path"] for s in SEEN] == ["/redirect"]            # the redirect target was never requested


def test_timeout_is_enforced(server):
    t0 = time.time()
    with pytest.raises(ProviderTimeout):
        HttpClient(timeout=(1, 0.3)).get(f"{server}/slow", headers={})
    assert time.time() - t0 < 1.4


def test_oversized_response_is_discarded(server):
    with pytest.raises(MalformedResponse, match="large"):
        HttpClient().get(f"{server}/big", headers={})


def test_unreachable_provider_is_a_structured_error_and_message_has_no_url(server):
    # A closed port fails instantly on Linux ("unavailable") but Windows keeps retrying until the connect timeout
    # ("timeout"). Either way the provider is unreachable and the manager treats both identically.
    with pytest.raises((ProviderUnavailable, ProviderTimeout)) as e:
        HttpClient(timeout=(0.5, 0.5)).get("http://127.0.0.1:9/never?apikey=SECRET", headers={})
    assert "SECRET" not in str(e.value) and "127.0.0.1" not in str(e.value) and e.value.code in ("unavailable", "timeout")


def test_rate_limit_headers_are_lowercased(server):
    r = HttpClient().get(f"{server}/limited", headers={})
    assert r.status == 429 and r.headers["retry-after"] == "77"


def test_abuseipdb_adapter_over_real_http(server):
    class Local(AbuseIPDB):
        BASE = f"{server}/api/v2"
    o = Local("K123456789", limiter=RateLimiter()).lookup("ip", "8.8.4.4")
    assert o.verdict == "malicious" and o.confidence == 88.0 and o.detections == 5
    assert SEEN[0]["path"] == "/api/v2/check?ipAddress=8.8.4.4&maxAgeInDays=90"
    assert SEEN[0]["headers"]["Key"] == "K123456789" and "K123456789" not in SEEN[0]["path"]


def test_otx_adapter_over_real_http_and_url_encoding(server):
    class Local(OTX):
        BASE = f"{server}/api/v1/indicators"
    o = Local("K123456789", limiter=RateLimiter()).lookup("url", "http://evil.example/a b?x=1&y=2#f")
    assert o.verdict == "suspicious" and o.detections == 4
    path = SEEN[0]["path"]
    assert path.startswith("/api/v1/indicators/url/http%3A%2F%2Fevil.example%2Fa%20b%3Fx%3D1%26y%3D2%23f")
    assert path.endswith("/general") and SEEN[0]["headers"]["X-OTX-API-KEY"] == "K123456789"
