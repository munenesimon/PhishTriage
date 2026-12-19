"""User-editable settings stored in <data_dir>/settings.json. Contains NO secrets (API keys live in
the OS credential store or the protected secrets file; see config/secrets.py)."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_TTL_HOURS = {"url": 24, "domain": 24, "ip": 12, "file_hash": 24 * 7}
PROVIDERS = ("abuseipdb", "otx", "virustotal", "urlscan")


@dataclass
class UserConfig:
    # Authentication provenance: only these authserv-ids are treated as the user's receiving system.
    trusted_authserv_ids: list[str] = field(default_factory=list)
    own_domains: list[str] = field(default_factory=list)
    extra_watchlist: list[str] = field(default_factory=list)
    # Network egress controls. DNS lookups reveal what is being investigated, so they are opt-in.
    dns_lookups_enabled: bool = False
    local_dkim_enabled: bool = False
    cache_ttl_hours: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_TTL_HOURS))
    providers_enabled: dict[str, bool] = field(default_factory=lambda: {p: False for p in PROVIDERS})
    virustotal_terms_acknowledged: bool = False
    urlscan_visibility: str = "private"   # private | unlisted | public (non-private needs explicit consent)
    scanners: dict[str, bool] = field(default_factory=lambda: {"clamav": False, "yara": False})
    # Local scanners. Empty clamav_path = find clamdscan/clamscan on PATH. yara_rules_dir = a folder of .yar files.
    clamav_path: str = ""
    yara_rules_dir: str = ""
    # Opens archive attachments IN MEMORY in a separate restricted process. Never extracts to disk or executes.
    inspect_attachments: bool = False
    # Optional OFFLINE GeoIP databases (MaxMind .mmdb files the user obtained themselves). Empty = not configured.
    geoip_city_db: str = ""
    geoip_asn_db: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "UserConfig":
        base = cls()

        def strs(v: Any) -> list[str]:
            return [str(x).strip().lower() for x in v if str(x).strip()] if isinstance(v, list) else []

        base.trusted_authserv_ids = strs(raw.get("trusted_authserv_ids"))
        base.own_domains = strs(raw.get("own_domains"))
        base.extra_watchlist = strs(raw.get("extra_watchlist"))
        base.dns_lookups_enabled = bool(raw.get("dns_lookups_enabled", False))
        base.local_dkim_enabled = bool(raw.get("local_dkim_enabled", False))
        ttl = raw.get("cache_ttl_hours")
        if isinstance(ttl, dict):
            for k in DEFAULT_TTL_HOURS:
                if isinstance(ttl.get(k), int) and ttl[k] > 0:
                    base.cache_ttl_hours[k] = ttl[k]
        pe = raw.get("providers_enabled")
        if isinstance(pe, dict):
            for p in PROVIDERS:
                base.providers_enabled[p] = bool(pe.get(p, False))
        base.virustotal_terms_acknowledged = bool(raw.get("virustotal_terms_acknowledged", False))
        vis = raw.get("urlscan_visibility", "private")
        base.urlscan_visibility = vis if vis in ("private", "unlisted", "public") else "private"
        base.inspect_attachments = bool(raw.get("inspect_attachments", False))
        for key in ("geoip_city_db", "geoip_asn_db"):
            v = raw.get(key, "")
            setattr(base, key, str(v).strip().strip('"').strip("'").strip()[:500] if isinstance(v, str) else "")
        for key in ("clamav_path", "yara_rules_dir"):
            v = raw.get(key, "")
            setattr(base, key, str(v).strip().strip('"').strip("'").strip()[:500] if isinstance(v, str) else "")
        sc = raw.get("scanners")
        if isinstance(sc, dict):
            base.scanners = {"clamav": bool(sc.get("clamav")), "yara": bool(sc.get("yara"))}
        return base

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def config_path(data_dir: Path) -> Path:
    return data_dir / "settings.json"


def load_user_config(data_dir: Path) -> UserConfig:
    path = config_path(data_dir)
    try:
        return UserConfig.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return UserConfig()


def save_user_config(data_dir: Path, cfg: UserConfig) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    path = config_path(data_dir)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg.to_dict(), indent=2), encoding="utf-8")
    os.replace(tmp, path)
