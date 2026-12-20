"""VirusTotal: reputation of file hashes, domains, IP addresses and (only when approved) URLs.

API v3 (https://docs.virustotal.com/reference/overview): GET /api/v3/files/{sha256}, /domains/{domain},
/ip_addresses/{ip} and /urls/{id}, where id is the URL in unpadded URL-safe base64. The key goes in the `x-apikey`
header. A 404 means VirusTotal has no record. `data.attributes.last_analysis_stats` holds the engine counts.

This adapter only READS existing reports. It never uploads a file and never submits a URL for scanning: an upload
would share the attachment with VirusTotal's community, which can include the sender. The public API's terms limit
its use (for example, no commercial products); the app asks the user to acknowledge them before it is used.

Verdicts: engine detections are counted, not trusted blindly. No detections is reported as 'unknown', never 'clean',
because new or targeted malware is often undetected. VirusTotal supplies no confidence score, so none is invented.
"""
from __future__ import annotations

import base64
import ipaddress
from datetime import datetime, timezone
from typing import Any

from engine.domains import is_public_address
from integrations.base import (
    MalformedResponse, Observation, Provider, RateLimiter, RejectedIndicator, clip, now_iso,
)

SHA256_HEX = set("0123456789abcdef")


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


class VirusTotal(Provider):
    name = "virustotal"
    display_name = "VirusTotal"
    key_test_note = "Looks up the public address 8.8.8.8 to check the key (uses 1 of your 500 daily requests)."
    supported_types = frozenset({"file_hash", "domain", "ip", "url"})
    BASE = "https://www.virustotal.com/api/v3"
    quality_note = "Counts of antivirus engines; no detections does not mean safe."

    def __init__(self, api_key: str, http=None, limiter: RateLimiter | None = None,
                 malicious_at: int = 3, suspicious_at: int = 1) -> None:
        # Public API: 4 requests per minute and 500 per day at the time of writing; kept as a client-side guard.
        super().__init__(api_key, http, limiter if limiter is not None else RateLimiter(per_minute=4, per_day=500, max_wait=65))
        self.malicious_at, self.suspicious_at = malicious_at, suspicious_at

    def _get(self, path: str) -> dict[str, Any] | None:
        self._throttle()
        resp = self.http.get(f"{self.BASE}/{path}", headers={"x-apikey": self._api_key, "Accept": "application/json"})
        if resp.status == 404:
            return None
        self._raise_for_status(resp)
        body = resp.json()
        data = body.get("data") if isinstance(body, dict) else None
        attrs = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attrs, dict):
            raise MalformedResponse("The response did not contain the expected report.")
        return attrs

    def validate_key(self) -> None:
        self._get("ip_addresses/8.8.8.8")

    def lookup(self, indicator_type: str, indicator: str) -> Observation:
        if indicator_type == "file_hash":
            h = indicator.lower()
            if len(h) != 64 or set(h) - SHA256_HEX:
                raise RejectedIndicator("Only SHA-256 hashes are sent to VirusTotal.")
            path, ref = f"files/{h}", f"https://www.virustotal.com/gui/file/{h}"
        elif indicator_type == "ip":
            try:
                if not is_public_address(ipaddress.ip_address(indicator)):
                    raise RejectedIndicator("Only public IP addresses are sent to VirusTotal.")
            except ValueError:
                raise RejectedIndicator("Not a valid IP address.") from None
            path, ref = f"ip_addresses/{indicator}", f"https://www.virustotal.com/gui/ip-address/{indicator}"
        elif indicator_type == "domain":
            if not indicator or "/" in indicator or " " in indicator:
                raise RejectedIndicator("Not a valid domain.")
            path, ref = f"domains/{indicator.lower()}", f"https://www.virustotal.com/gui/domain/{indicator.lower()}"
        elif indicator_type == "url":
            if not indicator.lower().startswith(("http://", "https://")):
                raise RejectedIndicator("Only web addresses are sent to VirusTotal.")
            path, ref = f"urls/{url_id(indicator)}", f"https://www.virustotal.com/gui/url/{url_id(indicator)}"
        else:
            raise RejectedIndicator("VirusTotal does not handle this kind of indicator here.")

        attrs = self._get(path)
        if attrs is None:
            return Observation(self.name, indicator, indicator_type, "unknown", checked_at=now_iso(), reference=ref,
                               details={"note": "VirusTotal has no record of this indicator."})
        stats = attrs.get("last_analysis_stats")
        if not isinstance(stats, dict):
            raise MalformedResponse("The report had no analysis statistics.")

        def count(key: str) -> int:
            v = stats.get(key)
            return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0
        mal, sus = count("malicious"), count("suspicious")
        engines = sum(count(k) for k in ("malicious", "suspicious", "undetected", "harmless", "timeout"))
        if mal >= self.malicious_at:
            verdict = "malicious"
        elif mal >= self.suspicious_at or sus >= 2:
            verdict = "suspicious"
        else:
            verdict = "unknown"           # no detections is absence of evidence, not a clean result
        when = attrs.get("last_analysis_date")
        analysed = (datetime.fromtimestamp(when, timezone.utc).isoformat()
                    if isinstance(when, int) and not isinstance(when, bool) and 0 < when < 10**11 else None)
        reputation = attrs.get("reputation")
        basis = (f"engine votes: {mal} malicious, {sus} suspicious, of {engines} engines"
                 + (f"; community reputation {reputation} (shown only, not used for the verdict)"
                    if isinstance(reputation, int) and not isinstance(reputation, bool) else ""))
        if verdict == "suspicious" and mal == 0:
            basis += "; no engine called it malicious, so this rests on 'suspicious' votes only"
        details = {"malicious": mal, "suspicious": sus, "engines": engines, "last_analysis": analysed,
                   "reputation": clip(reputation), "basis": basis}
        if indicator_type == "file_hash":
            details.update(type=clip(attrs.get("type_description")), name=clip(attrs.get("meaningful_name")))
        return Observation(self.name, indicator, indicator_type, verdict, detections=mal, confidence=None,
                           checked_at=now_iso(), reference=ref, details=details)
