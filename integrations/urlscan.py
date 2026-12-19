"""URLScan.io: what a web page does when a real browser opens it.

API (https://urlscan.io/docs/api/): search with GET /api/v1/search/?q=..., submit with POST /api/v1/scan/ and a JSON
body {"url", "visibility"}, read with GET /api/v1/result/{uuid}/. The key goes in the `API-Key` header (since May 2026
results need it too). A result returns HTTP 404 until the scan has finished and 410 if it was deleted. URLScan
suggests waiting 10-30 seconds after submitting, then polling every 5 seconds.

Privacy and safety, in order:
* URLs are only ever looked up when the analyst has approved sending full URLs for this investigation (the
  enrichment plan enforces this). A URL can contain a per-victim token.
* An existing scan of the same URL is searched for first. Only if there is none is the URL submitted, which makes
  URLScan's own browser visit the page (the visit comes from URLScan, not from this machine).
* Scans are private by default (Settings can choose unlisted or public, with a warning).
* Verdicts come from URLScan's own analysis: 'malicious' when it says so, 'suspicious' for a high score; anything
  else is 'unknown', never 'clean'. Its score (-100..100) is not a confidence, so none is reported as one.
"""
from __future__ import annotations

import time
from typing import Any, Callable

from integrations.base import (
    MalformedResponse, Observation, Provider, ProviderError, RateLimiter, RejectedIndicator, clip, now_iso,
)

VISIBILITIES = ("private", "unlisted", "public")


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


class URLScan(Provider):
    name = "urlscan"
    display_name = "URLScan.io"
    key_test_note = "Runs a search for example.com to check the key; nothing is scanned."
    supported_types = frozenset({"url"})
    BASE = "https://urlscan.io/api/v1"
    quality_note = "A live browser visit by URLScan; pages can behave differently for different visitors."

    def __init__(self, api_key: str, http=None, limiter: RateLimiter | None = None, visibility: str = "private",
                 first_wait: float = 15.0, poll_every: float = 5.0, max_wait: float = 90.0,
                 sleep: Callable[[float], None] = time.sleep, suspicious_score: int = 50) -> None:
        super().__init__(api_key, http, limiter if limiter is not None else RateLimiter(per_minute=10, per_day=100))
        self.visibility = visibility if visibility in VISIBILITIES else "private"
        self.first_wait, self.poll_every, self.max_wait, self.sleep = first_wait, poll_every, max_wait, sleep
        self.suspicious_score = suspicious_score

    def _headers(self) -> dict[str, str]:
        return {"API-Key": self._api_key, "Accept": "application/json"}

    def validate_key(self) -> None:
        self._throttle()
        resp = self.http.get(f"{self.BASE}/search/", headers=self._headers(), params={"q": "domain:example.com", "size": 1})
        self._raise_for_status(resp)

    def _search(self, url: str) -> str | None:
        """uuid of a recent existing scan of exactly this URL, or None."""
        self._throttle()
        resp = self.http.get(f"{self.BASE}/search/", headers=self._headers(),
                             params={"q": f"page.url:{_quote(url)} AND date:>now-30d", "size": 1})
        if resp.status in (400, 404):
            return None                                      # an unparsable query is "no hit", not an error
        self._raise_for_status(resp)
        body = resp.json()
        results = body.get("results") if isinstance(body, dict) else None
        if not isinstance(results, list) or not results or not isinstance(results[0], dict):
            return None
        task = results[0].get("task") if isinstance(results[0].get("task"), dict) else {}
        uuid = results[0].get("_id") or task.get("uuid")
        return uuid if isinstance(uuid, str) and 8 <= len(uuid) <= 64 and uuid.replace("-", "").isalnum() else None

    def _submit(self, url: str) -> str:
        self._throttle()
        resp = self.http.post(f"{self.BASE}/scan/", headers=self._headers(), json_body={"url": url, "visibility": self.visibility})
        self._raise_for_status(resp)
        body = resp.json()
        uuid = body.get("uuid") if isinstance(body, dict) else None
        if not isinstance(uuid, str) or not uuid.replace("-", "").isalnum():
            raise MalformedResponse("The scan was accepted but no scan id was returned.")
        return uuid

    def _result(self, uuid: str, wait: bool) -> dict[str, Any] | None:
        waited = 0.0
        if wait:
            self.sleep(self.first_wait)
            waited = self.first_wait
        while True:
            self._throttle()
            resp = self.http.get(f"{self.BASE}/result/{uuid}/", headers=self._headers())
            if resp.status == 200:
                body = resp.json()
                if not isinstance(body, dict):
                    raise MalformedResponse("The scan result was not in the expected form.")
                return body
            if resp.status == 410:
                raise ProviderError("URLScan deleted this scan result.")
            if resp.status != 404:
                self._raise_for_status(resp)
            if not wait or waited >= self.max_wait:
                return None                                  # still running
            self.sleep(self.poll_every)
            waited += self.poll_every

    def lookup(self, indicator_type: str, indicator: str) -> Observation:
        if indicator_type != "url":
            raise RejectedIndicator("URLScan.io only handles web addresses.")
        if not indicator.lower().startswith(("http://", "https://")) or len(indicator) > 2000:
            raise RejectedIndicator("Only http(s) web addresses are sent to URLScan.io.")
        uuid = self._search(indicator)
        reused = uuid is not None
        if uuid is None:
            uuid = self._submit(indicator)
        result = self._result(uuid, wait=not reused)
        ref = f"https://urlscan.io/result/{uuid}/"
        if result is None:
            return Observation(self.name, indicator, "url", "unknown", checked_at=now_iso(), reference=ref,
                               details={"note": "The scan had not finished; open the reference later.",
                                        "scan": "existing" if reused else f"new ({self.visibility})"})
        verdicts = result.get("verdicts") if isinstance(result.get("verdicts"), dict) else {}
        overall = verdicts.get("overall") if isinstance(verdicts.get("overall"), dict) else {}
        own = verdicts.get("urlscan") if isinstance(verdicts.get("urlscan"), dict) else {}
        score = overall.get("score", own.get("score"))
        score = score if isinstance(score, int) and not isinstance(score, bool) else None
        malicious = overall.get("malicious") is True or own.get("malicious") is True
        if malicious:
            verdict = "malicious"
        elif score is not None and score >= self.suspicious_score:
            verdict = "suspicious"
        else:
            verdict = "unknown"
        cats = overall.get("categories") or own.get("categories") or []
        brands = overall.get("brands") or []
        page = result.get("page") if isinstance(result.get("page"), dict) else {}
        details = {"score": score, "categories": [clip(c, 40) for c in cats[:5] if isinstance(c, str)],
                   "brands": [clip(b, 40) for b in brands[:5] if isinstance(b, str)],
                   "final_domain": clip(page.get("domain"), 120), "final_ip": clip(page.get("ip"), 60),
                   "scan": "existing" if reused else f"new ({self.visibility})"}
        return Observation(self.name, indicator, "url", verdict, detections=None, confidence=None,
                           checked_at=now_iso(), reference=ref, details=details)
