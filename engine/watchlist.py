"""Brand and own-domain watchlist for lookalike detection. Users extend it via settings.json."""
from __future__ import annotations

from dataclasses import dataclass

from config.user_config import UserConfig
from engine.domains import registrable_domain, split_domain

DEFAULT_BRAND_DOMAINS = [
    "microsoft.com", "office.com", "office365.com", "outlook.com", "live.com", "microsoftonline.com",
    "google.com", "gmail.com", "apple.com", "icloud.com", "paypal.com", "amazon.com", "netflix.com",
    "facebook.com", "instagram.com", "whatsapp.com", "linkedin.com", "twitter.com", "x.com", "youtube.com",
    "tiktok.com", "pinterest.com", "dropbox.com",
    "docusign.com", "adobe.com", "zoom.us", "slack.com", "github.com", "dhl.com", "fedex.com", "ups.com",
    "usps.com", "wellsfargo.com", "chase.com", "bankofamerica.com", "citibank.com", "hsbc.com",
    "barclays.co.uk", "standardchartered.com", "safaricom.co.ke", "kcbgroup.com", "equitybank.co.ke",
    "kra.go.ke", "ecitizen.go.ke", "mpesa.com", "binance.com", "coinbase.com", "stripe.com", "intuit.com",
]


@dataclass(frozen=True)
class WatchEntry:
    domain: str       # registrable domain
    label: str        # the brand label, e.g. "paypal"
    kind: str         # "brand" or "own"


def build_watchlist(user: UserConfig) -> list[WatchEntry]:
    entries: dict[str, WatchEntry] = {}
    for kind, domains in (("brand", DEFAULT_BRAND_DOMAINS + user.extra_watchlist), ("own", user.own_domains)):
        for d in domains:
            reg = registrable_domain(d)
            if not reg:
                continue
            _, label, _ = split_domain(reg)
            # "own" wins if a domain is both
            if reg not in entries or kind == "own":
                entries[reg] = WatchEntry(reg, label, kind)
    return list(entries.values())
