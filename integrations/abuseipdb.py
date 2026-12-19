"""AbuseIPDB: reputation of PUBLIC IP addresses.

Endpoint, header and response fields were checked against AbuseIPDB's published API description:
GET https://api.abuseipdb.com/api/v2/check?ipAddress=...&maxAgeInDays=... with the `Key` header; the response's
`data.abuseConfidenceScore` (0-100) is the provider's own confidence measure; HTTP 429 carries Retry-After.
Free-tier limits change: the default daily budget here is a conservative client-side guard, not a guarantee.
This adapter only ever calls CHECK. It never reports an IP.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from engine.domains import is_public_address
from integrations.base import (
    MalformedResponse, Observation, Provider, RateLimiter, RejectedIndicator, clip, now_iso,
)


class AbuseIPDB(Provider):
    name = "abuseipdb"
    display_name = "AbuseIPDB"
    key_test_note = "Sends the public address 8.8.8.8 to check the key."
    supported_types = frozenset({"ip"})
    BASE = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: str, http=None, limiter: RateLimiter | None = None, max_age_days: int = 90,
                 malicious_at: int = 75, suspicious_at: int = 25) -> None:
        super().__init__(api_key, http, limiter if limiter is not None else RateLimiter(per_day=1000))
        self.max_age_days, self.malicious_at, self.suspicious_at = max_age_days, malicious_at, suspicious_at

    def _get(self, ip: str) -> dict[str, Any]:
        self._throttle()
        resp = self.http.get(f"{self.BASE}/check", headers={"Key": self._api_key, "Accept": "application/json"},
                             params={"ipAddress": ip, "maxAgeInDays": self.max_age_days})
        self._raise_for_status(resp)
        body = resp.json()
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict) or not isinstance(data.get("abuseConfidenceScore"), int) \
                or isinstance(data.get("abuseConfidenceScore"), bool):
            raise MalformedResponse("The response did not contain the expected abuse score.")
        return data

    def validate_key(self) -> None:
        self._get("8.8.8.8")

    def lookup(self, indicator_type: str, indicator: str) -> Observation:
        if indicator_type != "ip":
            raise RejectedIndicator("AbuseIPDB only handles IP addresses.")
        try:
            if not is_public_address(ipaddress.ip_address(indicator)):
                raise RejectedIndicator("Only public IP addresses are sent to AbuseIPDB.")
        except ValueError:
            raise RejectedIndicator("Not a valid IP address.") from None
        d = self._get(indicator)
        score, reports = d["abuseConfidenceScore"], d.get("totalReports")
        if d.get("isWhitelisted") is True:
            verdict = "clean"
        elif score >= self.malicious_at:
            verdict = "malicious"
        elif score >= self.suspicious_at:
            verdict = "suspicious"
        else:
            verdict = "unknown"        # few or no reports is absence of evidence, not a clean bill of health
        return Observation(
            provider=self.name, indicator=indicator, indicator_type="ip", verdict=verdict,
            detections=reports if isinstance(reports, int) and not isinstance(reports, bool) else None,
            confidence=float(score),   # provider-supplied "abuse confidence score"
            checked_at=now_iso(), reference=f"https://www.abuseipdb.com/check/{indicator}",
            details={k: clip(d.get(k)) for k in ("countryCode", "usageType", "isp", "domain", "lastReportedAt",
                                                 "numDistinctUsers", "isWhitelisted")})
