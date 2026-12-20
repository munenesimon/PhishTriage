"""Plan what may leave the machine, then run approved lookups with caching and failure containment.

Privacy rules enforced when building a plan (and shown to the user before anything is sent):
* IPs: public addresses only.
* Domains: the registrable domain only (subdomains can carry per-victim identifiers), never the user's own
  domains, never recipient domains, never well-known brand domains.
* URLs: NEVER unless the user explicitly allows full URLs (they can contain tokens or personal data).
* Files: SHA-256 hashes only. Binaries are never uploaded and are not even stored.
"""
from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from typing import Any, Callable

from config.logging_setup import redact
from config.user_config import UserConfig
from database.repository import Repository
from engine.defang import defang
from engine.context import load_rules
from engine.domains import registrable_domain
from engine.watchlist import build_watchlist
from integrations.base import (
    InvalidKeyError, Observation, Provider, ProviderError, RateLimitedError, RejectedIndicator,
)

log = logging.getLogger("phishtriage.enrichment")
MAX_ITEMS = 50
FAILURES_BEFORE_HALT = 3


@dataclass
class PlanItem:
    provider: str
    indicator_type: str
    indicator: str


@dataclass
class EnrichmentPlan:
    items: list[PlanItem] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    send_urls: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"items": [vars(i) for i in self.items], "skipped": self.skipped, "send_urls": self.send_urls}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EnrichmentPlan":
        return cls([PlanItem(**i) for i in d.get("items", [])], d.get("skipped", []), bool(d.get("send_urls")))

    def disclosure(self) -> dict[str, list[tuple[str, str]]]:
        """provider -> [(indicator_type, indicator)]: exactly what will be sent where."""
        out: dict[str, list[tuple[str, str]]] = {}
        for i in self.items:
            out.setdefault(i.provider, []).append((i.indicator_type, i.indicator))
        return out


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def build_plan(report: dict[str, Any], user: UserConfig, providers: dict[str, Provider], *,
               send_urls: bool = False, max_items: int = MAX_ITEMS) -> EnrichmentPlan:
    plan = EnrichmentPlan(send_urls=send_urls)
    msg = report["message"]
    top = msg["messages"][0]
    own = {registrable_domain(d) for d in user.own_domains}
    brands = {w.domain for w in build_watchlist(user) if w.kind == "brand"}
    webmail = {registrable_domain(d) for d in load_rules().get("detection", {}).get("domain", {}).get("free_webmail_domains", [])}
    candidates: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(itype: str, value: str) -> None:
        if value and (itype, value) not in seen:
            seen.add((itype, value))
            candidates.append((itype, value))

    def skip(itype: str, value: str, reason: str) -> None:
        if (itype, value, reason) not in {(s["type"], s["indicator"], s["reason"]) for s in plan.skipped}:
            plan.skipped.append({"type": itype, "indicator": value, "reason": reason})

    for ip in msg["ips"]:
        if ip["is_public"]:
            add("ip", ip["ip"])
        else:
            skip("ip", ip["ip"], "non-public address (never sent)")

    ins_results = list(((report.get("inspection") or {}).get("results") or {}).values())
    for res in ins_results:                                         # indicators found INSIDE attachments
        for ip in res.get("iocs", {}).get("ips", []):
            add("ip", ip)
    hosts: set[str] = set()
    for res in ins_results:
        hosts.update(res.get("iocs", {}).get("domains", []))
    for key in ("from", "reply_to", "return_path", "sender"):          # NOT to/cc: those identify the recipient
        hosts.update(a["domain"] for a in top[key] if a.get("domain"))
    hosts.update(u["host"] for u in msg["urls"] if u["host"] and not _is_ip(u["host"]))
    for h in sorted(hosts):
        reg = registrable_domain(h)
        if reg in own:
            skip("domain", reg, "your own domain (never sent)")
        elif reg in brands:
            skip("domain", reg, "well-known brand domain (a lookup would not help)")
        elif reg in webmail:
            skip("domain", reg, "free webmail provider (a lookup describes the provider, not this sender)")
        else:
            add("domain", reg)

    for u in msg["urls"]:
        if u["scheme"] not in ("http", "https"):
            continue
        if registrable_domain(u["host"] or "") in brands and urlsplit(u["url"]).path in ("", "/") \
                and not urlsplit(u["url"]).query:
            skip("url", u["defanged"], "home page of a well-known brand (a social or footer link; a lookup would not help)")
            continue
        if send_urls:
            add("url", u["url"])
        else:
            skip("url", u["defanged"], "full URLs not approved (they can contain private tokens)")

    for res in ins_results:
        for u in res.get("iocs", {}).get("urls", []):
            if u.lower().startswith(("http://", "https://")):
                if send_urls:
                    add("url", u)
                else:
                    skip("url", defang(u), "full URLs not approved (they can contain private tokens)")
        for m in res.get("members", []):                            # hashes of risky inner files only
            if m.get("sha256") and (set(m.get("flags", [])) & {"executable_or_script", "vba_project", "type_mismatch"}
                                    or (m.get("detected_type") or "").split(" ")[0] in ("windows-executable", "elf-executable")):
                add("file_hash", m["sha256"])
    for a in msg["attachments"]:
        if a["size"] > 0:
            add("file_hash", a["sha256"])
        else:
            skip("file_hash", a["sha256"], "empty attachment")

    for itype, value in candidates:
        handlers = [p for p in providers.values() if itype in p.supported_types]
        if not handlers:
            skip(itype, value, f"no enabled provider handles {itype} indicators")
            continue
        for p in handlers:
            if len(plan.items) >= max_items:
                skip(itype, value, f"lookup limit of {max_items} reached")
                break
            plan.items.append(PlanItem(p.name, itype, value))
    return plan


@dataclass
class RunResult:
    observations: list[dict[str, Any]]
    summary: dict[str, Any]


class EnrichmentManager:
    def __init__(self, repo: Repository, providers: dict[str, Provider], ttl_hours: dict[str, int]) -> None:
        self.repo, self.providers, self.ttl = repo, providers, ttl_hours

    def run(self, items: list[PlanItem], progress: Callable[[int, int], None] | None = None,
            cancelled: Callable[[], bool] = lambda: False) -> RunResult:
        obs: list[dict[str, Any]] = []
        halted: dict[str, str] = {}
        fails: dict[str, int] = {}
        summary: dict[str, Any] = {"cache_hits": 0, "live": 0, "errors": 0, "halted": {}, "cancelled": False}
        for n, item in enumerate(items, 1):
            if cancelled():
                summary["cancelled"] = True
                break
            obs.append(self._one(item, halted, fails, summary).to_dict())
            if progress:
                progress(n, len(items))
        summary["halted"] = halted
        summary["verdicts"] = {}
        for o in obs:
            summary["verdicts"][o["verdict"]] = summary["verdicts"].get(o["verdict"], 0) + 1
        return RunResult(obs, summary)

    def _one(self, item: PlanItem, halted: dict[str, str], fails: dict[str, int], summary: dict[str, Any]) -> Observation:
        name, itype, ind = item.provider, item.indicator_type, item.indicator
        provider = self.providers.get(name)
        if provider is None:
            summary["errors"] += 1
            return Observation.error_for(name, ind, itype, "Provider is not enabled or has no API key.")
        if name in halted:
            summary["errors"] += 1
            return Observation.error_for(name, ind, itype, f"Skipped: provider stopped for this job ({halted[name]}).")
        cached = self.repo.cache_get(name, itype, ind, self.ttl.get(itype, 24))
        if cached is not None:
            summary["cache_hits"] += 1
            cached["cache_status"] = "cache"            # keeps the ORIGINAL checked_at so its age is visible
            return Observation(**cached)
        try:
            o = provider.lookup(itype, ind)
        except RateLimitedError as exc:
            halted[name] = "rate limited"
            summary["errors"] += 1
            return Observation.error_for(name, ind, itype, exc)
        except InvalidKeyError as exc:
            halted[name] = "API key rejected"
            summary["errors"] += 1
            return Observation.error_for(name, ind, itype, exc)
        except RejectedIndicator as exc:
            summary["errors"] += 1
            return Observation.error_for(name, ind, itype, exc)
        except ProviderError as exc:
            summary["errors"] += 1
            fails[name] = fails.get(name, 0) + 1
            if fails[name] >= FAILURES_BEFORE_HALT:
                halted[name] = "repeated failures"
            return Observation.error_for(name, ind, itype, exc)
        except Exception as exc:                          # a provider bug must never take the job down
            log.error("Unexpected error in provider %s: %s", name, redact(type(exc).__name__))
            summary["errors"] += 1
            return Observation.error_for(name, ind, itype, "Internal error while querying this provider.")
        fails[name] = 0
        summary["live"] += 1
        self.repo.cache_put(name, itype, ind, o.to_dict())
        return o
