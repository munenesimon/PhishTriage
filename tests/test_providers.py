import os
import stat

import pytest

from config.secrets import SERVICE, SecretStore, SecretStoreError
from integrations.abuseipdb import AbuseIPDB
from integrations.base import (
    InvalidKeyError, MalformedResponse, Observation, ProviderError, ProviderServerError, ProviderTimeout,
    ProviderUnavailable, RateLimitedError, RateLimiter, RejectedIndicator,
)
from integrations.otx import OTX
from tests.fakes import CONNERR, TIMEOUT, FakeResponse, http

KEY = "SECRETKEY1234567890"


# ------------------------------------------------------------------ secrets
def test_file_fallback_round_trip_and_permissions(tmp_path):
    s = SecretStore(tmp_path, use_default_keyring=False)
    assert not s.is_secure_backend and "weaker" in s.backend_name
    assert s.get("otx") is None and not s.has("otx")
    s.set("otx", KEY)
    assert s.get("otx") == KEY and s.has("otx")
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "secrets.json").stat().st_mode) == 0o600
    s.delete("otx")
    assert s.get("otx") is None


@pytest.mark.parametrize("bad", ["", "short", "has space in key 12345", "x" * 300, "tab\tinside12345", "ünïcödé-key-12345"])
def test_key_validation_rejects_bad_input(tmp_path, bad):
    with pytest.raises(SecretStoreError) as e:
        SecretStore(tmp_path, use_default_keyring=False).set("otx", bad)
    assert bad.strip() not in str(e.value) or bad.strip() == ""


class PasswordDeleteError(Exception):      # same class name the real keyring raises for a missing entry
    pass


class FakeKeyring:
    def __init__(self):
        self.data = {}

    def get_password(self, service, user):
        return self.data.get((service, user))

    def set_password(self, service, user, pw):
        self.data[(service, user)] = pw

    def delete_password(self, service, user):
        if (service, user) not in self.data:
            raise PasswordDeleteError("not found")
        del self.data[(service, user)]


def test_keyring_backend_is_used_and_nothing_written_to_disk(tmp_path):
    kr = FakeKeyring()
    s = SecretStore(tmp_path, backend=kr)
    s.set("abuseipdb", KEY)
    assert kr.data == {(SERVICE, "abuseipdb-api-key"): KEY} and s.is_secure_backend
    assert not (tmp_path / "secrets.json").exists()
    assert s.get("abuseipdb") == KEY
    s.delete("abuseipdb"); s.delete("abuseipdb")       # deleting an absent key is fine
    assert s.get("abuseipdb") is None


def test_keyring_errors_are_reported_not_downgraded_to_file(tmp_path):
    class Broken(FakeKeyring):
        def set_password(self, *a):
            raise RuntimeError(f"locked {KEY}")
    s = SecretStore(tmp_path, backend=Broken())
    with pytest.raises(SecretStoreError) as e:
        s.set("otx", KEY)
    assert KEY not in str(e.value) and not (tmp_path / "secrets.json").exists()


# ---------------------------------------------------------------- AbuseIPDB
def abuse(*responses, **kw):
    client, session = http(*responses)
    return AbuseIPDB(KEY, http=client, limiter=kw.pop("limiter", RateLimiter()), **kw), session


def data(score, reports=7, **extra):
    return FakeResponse(200, {"data": {"ipAddress": "203.0.113.5", "abuseConfidenceScore": score, "totalReports": reports,
                                       "isWhitelisted": False, "countryCode": "ZZ", "isp": "Example ISP", **extra}})


def test_abuseipdb_request_shape():
    p, s = abuse(data(90))
    o = p.lookup("ip", "8.8.4.4")
    call = s.calls[0]
    assert call["url"] == "https://api.abuseipdb.com/api/v2/check"
    assert call["params"] == {"ipAddress": "8.8.4.4", "maxAgeInDays": 90}
    assert call["headers"]["Key"] == KEY and call["headers"]["Accept"] == "application/json"
    assert call["allow_redirects"] is False                      # a redirect could forward the key header
    assert KEY not in call["url"] and KEY not in str(call["params"])
    assert o.reference == "https://www.abuseipdb.com/check/8.8.4.4"


@pytest.mark.parametrize("score,verdict", [(100, "malicious"), (75, "malicious"), (74, "suspicious"), (25, "suspicious"), (24, "unknown"), (0, "unknown")])
def test_abuseipdb_verdict_mapping_and_no_invented_confidence(score, verdict):
    o = abuse(data(score, reports=12))[0].lookup("ip", "8.8.4.4")
    assert o.verdict == verdict and o.confidence == float(score) and o.detections == 12


def test_no_reports_is_unknown_never_clean():
    assert abuse(data(0, reports=0))[0].lookup("ip", "8.8.4.4").verdict == "unknown"


def test_whitelisted_is_clean():
    r = FakeResponse(200, {"data": {"abuseConfidenceScore": 0, "isWhitelisted": True, "totalReports": 0}})
    assert abuse(r)[0].lookup("ip", "8.8.4.4").verdict == "clean"


def test_private_and_invalid_ips_never_leave_the_machine():
    p, s = abuse(data(1))
    for ind in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "not-an-ip", "203.0.113.5"):   # last is documentation range
        with pytest.raises(RejectedIndicator):
            p.lookup("ip", ind)
    with pytest.raises(RejectedIndicator):
        p.lookup("domain", "example.org")
    assert s.calls == []


@pytest.mark.parametrize("resp,exc", [
    (FakeResponse(401, {}), InvalidKeyError), (FakeResponse(403, {}), InvalidKeyError),
    (FakeResponse(429, {}, {"Retry-After": "3600"}), RateLimitedError), (FakeResponse(422, {}), RejectedIndicator),
    (FakeResponse(500, {}), ProviderServerError), (FakeResponse(503, {}), ProviderServerError),
    (FakeResponse(302, {}, {"Location": "https://evil.example"}), ProviderError),
    (FakeResponse(200, raw=b"<html>not json</html>"), MalformedResponse),
    (FakeResponse(200, []), MalformedResponse), (FakeResponse(200, {"data": {}}), MalformedResponse),
    (FakeResponse(200, {"data": {"abuseConfidenceScore": True}}), MalformedResponse),
    (FakeResponse(200, {"data": {"abuseConfidenceScore": "100"}}), MalformedResponse),
    (TIMEOUT, ProviderTimeout), (CONNERR, ProviderUnavailable),
])
def test_abuseipdb_failures_are_structured_and_never_leak_the_key(resp, exc):
    p, _ = abuse(resp)
    with pytest.raises(exc) as e:
        p.lookup("ip", "8.8.4.4")
    assert KEY not in str(e.value) and e.value.code


def test_retry_after_is_parsed():
    p, _ = abuse(FakeResponse(429, {}, {"Retry-After": "120"}))
    with pytest.raises(RateLimitedError) as e:
        p.lookup("ip", "8.8.4.4")
    assert e.value.retry_after == 120.0


def test_oversized_response_is_discarded():
    p, _ = abuse(FakeResponse(200, raw=b"{" + b" " * 1_200_000 + b"}"))
    with pytest.raises(MalformedResponse, match="large"):
        p.lookup("ip", "8.8.4.4")


def test_provider_strings_are_sanitised():
    p, _ = abuse(data(90, isp="Evil\x00\x1b[31m<script>" + "A" * 500, domain={"nested": "object"}))
    o = p.lookup("ip", "8.8.4.4")
    assert "\x00" not in o.details["isp"] and "\x1b" not in o.details["isp"] and len(o.details["isp"]) <= 200
    assert o.details["domain"] is None                          # structured values are dropped


def test_daily_budget_stops_before_any_request():
    p, s = abuse(data(10), limiter=RateLimiter(per_day=2))
    p.lookup("ip", "8.8.4.4"); p.lookup("ip", "8.8.8.8")
    with pytest.raises(RateLimitedError):
        p.lookup("ip", "1.1.1.1")
    assert len(s.calls) == 2


def test_validate_key_and_repr_hide_key():
    p, s = abuse(data(0))
    p.validate_key()
    assert s.calls[0]["params"]["ipAddress"] == "8.8.8.8"
    assert KEY not in repr(p) and KEY not in str(vars(p).get("http", ""))


# --------------------------------------------------------------------- OTX
def otx(*responses):
    client, session = http(*responses)
    return OTX(KEY, http=client, limiter=RateLimiter()), session


@pytest.mark.parametrize("itype,ind,expected", [
    ("ip", "8.8.8.8", "IPv4"), ("ip", "2001:4860:4860::8888", "IPv6"), ("domain", "example.org", "domain"),
    ("domain", "login.example.org", "hostname"), ("domain", "login.example.co.uk", "hostname"),
    ("url", "http://x.example/a?b=c", "url"), ("file_hash", "a" * 64, "file")])
def test_otx_type_mapping(itype, ind, expected):
    assert OTX.otx_type(itype, ind) == expected


def pulses(n, **extra):
    return FakeResponse(200, {"indicator": "x", "pulse_info": {"count": n, "pulses": []}, **extra})


def test_otx_request_shape_and_url_is_path_encoded():
    p, s = otx(pulses(2))
    p.lookup("url", "http://evil.example/a b?x=1&y=2")
    call = s.calls[0]
    assert call["url"].startswith("https://otx.alienvault.com/api/v1/indicators/url/http%3A%2F%2Fevil.example")
    assert call["url"].endswith("/general") and call["headers"]["X-OTX-API-KEY"] == KEY and call["allow_redirects"] is False
    assert KEY not in call["url"]


def test_otx_pulses_mean_suspicious_at_most_and_no_confidence():
    o = otx(pulses(5))[0].lookup("domain", "evil.example")
    assert o.verdict == "suspicious" and o.detections == 5 and o.confidence is None


def test_otx_no_pulses_and_404_are_unknown_not_clean():
    assert otx(pulses(0))[0].lookup("ip", "8.8.4.4").verdict == "unknown"
    o = otx(FakeResponse(404, {}))[0].lookup("file_hash", "b" * 64)
    assert o.verdict == "unknown" and o.details["note"] == "no record"


def test_otx_whitelist_validation_is_clean():
    r = pulses(9, validation=[{"source": "whitelist", "name": "Whitelisted domain example.org", "message": "x"}])
    assert otx(r)[0].lookup("domain", "example.org").verdict == "clean"


@pytest.mark.parametrize("resp,exc", [
    (FakeResponse(403, {}), InvalidKeyError), (FakeResponse(401, {}), InvalidKeyError),
    (FakeResponse(429, {}), RateLimitedError), (FakeResponse(502, {}), ProviderServerError),
    (FakeResponse(200, {"no": "pulse_info"}), MalformedResponse), (FakeResponse(200, {"pulse_info": {"count": "5"}}), MalformedResponse),
    (FakeResponse(200, {"pulse_info": {"count": -1}}), MalformedResponse), (FakeResponse(200, ["x"]), MalformedResponse),
    (FakeResponse(200, raw=b"\xff\xfe"), MalformedResponse), (TIMEOUT, ProviderTimeout), (CONNERR, ProviderUnavailable)])
def test_otx_failures(resp, exc):
    with pytest.raises(exc) as e:
        otx(resp)[0].lookup("domain", "evil.example")
    assert KEY not in str(e.value)


def test_otx_rejects_unsupported_types():
    with pytest.raises(RejectedIndicator):
        otx(pulses(1))[0].lookup("email", "a@b.example")


# -------------------------------------------------------------- rate limiter
def test_per_minute_limiter_sleeps_then_refuses_long_waits():
    t = [1000.0]
    slept = []

    def sleep(n):
        slept.append(n); t[0] += n
    rl = RateLimiter(per_minute=2, clock=lambda: t[0], sleep=sleep, max_wait=30)
    rl.acquire(); t[0] += 10; rl.acquire(); t[0] += 10
    with pytest.raises(RateLimitedError) as e:     # would have to wait ~40s, which is more than max_wait
        rl.acquire()
    assert 39 < e.value.retry_after < 41 and slept == []


def test_per_minute_limiter_waits_when_short():
    t = [1000.0]
    slept = []

    def sleep(n):
        slept.append(n); t[0] += n
    rl = RateLimiter(per_minute=2, clock=lambda: t[0], sleep=sleep, max_wait=60)
    rl.acquire(); t[0] += 10; rl.acquire(); t[0] += 10
    rl.acquire()
    assert slept and 39 < slept[0] < 41


def test_observation_validates_verdict_and_error_helper():
    with pytest.raises(ValueError):
        Observation("p", "i", "ip", "benign")
    o = Observation.error_for("otx", "x", "domain", RateLimitedError("slow down"))
    assert o.verdict == "error" and o.error["code"] == "rate_limited"
