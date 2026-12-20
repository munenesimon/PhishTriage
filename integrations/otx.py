"""AlienVault OTX: community pulses mentioning an indicator.

GET https://otx.alienvault.com/api/v1/indicators/{type}/{indicator}/general with the X-OTX-API-KEY header;
types IPv4, IPv6, domain, hostname, url, file; the response's `pulse_info.count` is the number of community
pulses that reference the indicator. A pulse is a report, not a verdict, so a mention is 'suspicious' at most,
and no pulses means 'unknown'. NOT yet confirmed against the live service (to verify when a key is added):
exact rate limits, the status code for a bad key (401/403 are both treated as invalid key), and how URL
indicators should be encoded in the path.
"""
from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import quote

from engine.domains import registrable_domain
from integrations.base import (
    MalformedResponse, Observation, Provider, RateLimiter, RejectedIndicator, clip, now_iso,
)



MIN_PULSES = 2       # one community pulse often names a big shared service or a victim's own domain

class OTX(Provider):
    name = "otx"
    display_name = "AlienVault OTX"
    key_test_note = "Sends the public address 8.8.8.8 to check the key."
    supported_types = frozenset({"ip", "domain", "url", "file_hash"})
    BASE = "https://otx.alienvault.com/api/v1/indicators"

    def __init__(self, api_key: str, http=None, limiter: RateLimiter | None = None) -> None:
        super().__init__(api_key, http, limiter if limiter is not None else RateLimiter(per_minute=30))

    @staticmethod
    def otx_type(indicator_type: str, indicator: str) -> str:
        if indicator_type == "ip":
            try:
                return "IPv6" if ipaddress.ip_address(indicator).version == 6 else "IPv4"
            except ValueError:
                raise RejectedIndicator("Not a valid IP address.") from None
        if indicator_type == "domain":
            return "domain" if registrable_domain(indicator) == indicator.lower() else "hostname"
        if indicator_type == "url":
            return "url"
        if indicator_type == "file_hash":
            return "file"
        raise RejectedIndicator("Unsupported indicator type.")

    def _get(self, otx_type: str, indicator: str) -> dict[str, Any] | None:
        self._throttle()
        resp = self.http.get(f"{self.BASE}/{otx_type}/{quote(indicator, safe='')}/general",
                             headers={"X-OTX-API-KEY": self._api_key, "Accept": "application/json"})
        if resp.status == 404:
            return None
        self._raise_for_status(resp)
        body = resp.json()
        if not isinstance(body, dict):
            raise MalformedResponse("The response was not a JSON object.")
        return body

    def validate_key(self) -> None:
        self._get("IPv4", "8.8.8.8")

    def lookup(self, indicator_type: str, indicator: str) -> Observation:
        otx_type = self.otx_type(indicator_type, indicator)
        ref = f"https://otx.alienvault.com/indicator/{otx_type}/{quote(indicator, safe='')}"
        body = self._get(otx_type, indicator)
        if body is None:                               # 404: the provider has no record
            return Observation(self.name, indicator, indicator_type, "unknown", checked_at=now_iso(), reference=ref,
                               details={"note": "no record"})
        info = body.get("pulse_info")
        count = info.get("count") if isinstance(info, dict) else None
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise MalformedResponse("The response did not contain a pulse count.")
        validation = body.get("validation") if isinstance(body.get("validation"), list) else []
        whitelisted = any(isinstance(v, dict) and "whitelist" in f"{v.get('source', '')} {v.get('name', '')}".lower()
                          for v in validation)
        if whitelisted:
            verdict = "clean"
        elif count >= MIN_PULSES:
            verdict = "suspicious"
        else:
            verdict = "unknown"           # no pulse, or a single community report: too little to rate it
        return Observation(self.name, indicator, indicator_type, verdict, detections=count, confidence=None,
                           checked_at=now_iso(), reference=ref,
                           details={"pulse_count": count, "whitelisted": whitelisted,
                                    "validation": [clip(f"{v.get('source', '')}: {v.get('name', '')}") for v in validation[:3]
                                                   if isinstance(v, dict)]})
