"""Build the usable provider adapters from user settings and stored keys."""
from __future__ import annotations

from config.secrets import SecretStore, SecretStoreError
from config.user_config import UserConfig
from integrations.abuseipdb import AbuseIPDB
from integrations.base import Provider
from integrations.otx import OTX
from integrations.urlscan import URLScan
from integrations.virustotal import VirusTotal

PROVIDER_CLASSES: dict[str, type[Provider]] = {"abuseipdb": AbuseIPDB, "otx": OTX, "virustotal": VirusTotal,
                                               "urlscan": URLScan}


def build_providers(user: UserConfig, store: SecretStore) -> tuple[dict[str, Provider], dict[str, str]]:
    """Return (usable providers, {name: reason it is unavailable}) for providers the user switched on."""
    usable: dict[str, Provider] = {}
    unavailable: dict[str, str] = {}
    for name, cls in PROVIDER_CLASSES.items():
        if not user.providers_enabled.get(name):
            continue
        try:
            key = store.get(name)
        except SecretStoreError as exc:
            unavailable[name] = str(exc)
            continue
        if not key:
            unavailable[name] = "enabled but no API key is stored"
            continue
        if name == "virustotal" and not user.virustotal_terms_acknowledged:
            unavailable[name] = "its terms of use have not been acknowledged in Settings"
            continue
        usable[name] = URLScan(key, visibility=user.urlscan_visibility) if name == "urlscan" else cls(key)
    return usable, unavailable
