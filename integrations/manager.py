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
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from typing import Any, Callable

from config.logging_setup import redact
from config.user_config import UserConfig
from database.repository import Repository
from engine.defang import defang
from engine.context import load_rules
from engine.domains import has_public_suffix, registrable_domain
from engine.indicator_roles import url_class
from engine.url_analyzer import SHORTENERS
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


_LDH = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")


def lookup_domain(host: str) -> str | None:
    """The registrable domain to look up, or None when the host is not a real domain name.

    Look-alike letters (mathematical bold, full-width) are folded to plain ones first, so a disguised 'cp.nl' is looked
    up as cp.nl. Text that only resembles a host ('i.imgurcom', a domain glued to digits) is never sent."""
    h = unicodedata.normalize("NFKC", host or "").strip().strip(".").lower()
    reserved = h.rsplit(".", 1)[-1] in ("example", "test") and "." in h      # RFC 2606 names used in test fixtures
    if not h or _is_ip(h) or not (has_public_suffix(h) or reserved):
        return None
    reg = registrable_domain(h)
    try:
        ascii_reg = reg.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return reg if _LDH.fullmatch(ascii_reg) and len(ascii_reg) <= 253 else None


def infrastructure_domains(rules: dict[str, Any]) -> set[str]:
    """Shared platforms (mail services, clouds, shorteners, image hosts): a lookup describes the platform, not the
    sender, and costs a lookup that a sender or link domain needs."""
    dom = rules.get("detection", {}).get("domain", {})
    names = (list(dom.get("brand_owned_domains", [])) + list(dom.get("free_tenant_domains", []))
             + list(dom.get("lookup_skip_domains", [])) + sorted(SHORTENERS))
    return {registrable_domain(d) for d in names}


def build_plan(report: dict[str, Any], user: UserConfig, providers: dict[str, Provider], *,
               send_urls: bool = False, max_items: int = MAX_ITEMS) -> EnrichmentPlan:
    plan = EnrichmentPlan(send_urls=send_urls)
    msg = report["message"]
    top = msg["messages"][0]
    own = {registrable_domain(d) for d in user.own_domains}
    brands = {w.domain for w in build_watchlist(user) if w.kind == "brand"}
    webmail = {registrable_domain(d) for d in load_rules().get("detection", {}).get("domain", {}).get("free_webmail_domains", [])}
    infra = infrastructure_domains(load_rules())
    # Lookups are spent in order of what they can tell about THIS message: the sender's and the links' own domains
    # first, then attachment hashes, then other hosts (images, footer links), and the relaying servers' IPs last:
    # large mail platforms relay for everyone and are almost never listed, so they must not crowd out the rest.
    tiers: dict[int, list[tuple[str, str]]] = {0: [], 1: [], 2: [], 3: []}
    seen: set[tuple[str, str]] = set()

    def add(itype: str, value: str, tier: int) -> None:
        if value and (itype, value) not in seen:
            seen.add((itype, value))
            tiers[tier].append((itype, value))

    def skip(itype: str, value: str, reason: str) -> None:
        if (itype, value, reason) not in {(s["type"], s["indicator"], s["reason"]) for s in plan.skipped}:
            plan.skipped.append({"type": itype, "indicator": value, "reason": reason})

    for ip in msg["ips"]:
        if ip["is_public"]:
            add("ip", ip["ip"], 3)
        else:
            skip("ip", ip["ip"], "non-public address (never sent)")

    ins_results = list(((report.get("inspection") or {}).get("results") or {}).values())
    for res in ins_results:                                         # indicators found INSIDE attachments
        for ip in res.get("iocs", {}).get("ips", []):
            add("ip", ip, 1)
    hosts: dict[str, int] = {}

    def host(h: str, tier: int) -> None:
        if h and not _is_ip(h):
            hosts[h] = min(tier, hosts.get(h, tier))

    for res in ins_results:
        for h in res.get("iocs", {}).get("domains", []):
            host(h, 1)
    for key in ("from", "reply_to", "return_path", "sender"):          # NOT to/cc: those identify the recipient
        for a in top[key]:
            host(a.get("domain") or "", 0)
    for u in msg["urls"]:
        host(u["host"] or "", 0 if url_class(u, brands) == "destination" else 2)
    for h, tier in sorted(hosts.items(), key=lambda kv: (kv[1], kv[0])):
        reg = lookup_domain(h)
        if reg is None:
            skip("domain", h, "not a valid domain name (never sent)")
        elif reg in own:
            skip("domain", reg, "your own domain (never sent)")
        elif reg in brands:
            skip("domain", reg, "well-known brand domain (a lookup would not help)")
        elif reg in webmail:
            skip("domain", reg, "free webmail provider (a lookup describes the provider, not this sender)")
        elif reg in infra:
            skip("domain", reg, "shared platform such as a mail service, cloud, shortener or image host "
                                "(a lookup describes the platform, not this sender)")
        else:
            add("domain", reg, tier)

    for u in msg["urls"]:
        if u["scheme"] not in ("http", "https"):
            continue
        if registrable_domain(u["host"] or "") in brands and urlsplit(u["url"]).path in ("", "/") \
                and not urlsplit(u["url"]).query:
            skip("url", u["defanged"], "home page of a well-known brand (a social or footer link; a lookup would not help)")
            continue
        if send_urls:
            add("url", u["url"], 0 if url_class(u, brands) == "destination" else 2)
        else:
            skip("url", u["defanged"], "full URLs not approved (they can contain private tokens)")

    for res in ins_results:
        for u in res.get("iocs", {}).get("urls", []):
            if u.lower().startswith(("http://", "https://")):
                if send_urls:
                    add("url", u, 1)
                else:
                    skip("url", defang(u), "full URLs not approved (they can contain private tokens)")
        for m in res.get("members", []):                            # hashes of risky inner files only
            if m.get("sha256") and (set(m.get("flags", [])) & {"executable_or_script", "vba_project", "type_mismatch"}
                                    or (m.get("detected_type") or "").split(" ")[0] in ("windows-executable", "elf-executable")):
                add("file_hash", m["sha256"], 1)
    for a in msg["attachments"]:
        if a["size"] > 0:
            add("file_hash", a["sha256"], 1)
        else:
            skip("file_hash", a["sha256"], "empty attachment")

    for itype, value in tiers[0] + tiers[1] + tiers[2] + tiers[3]:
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
