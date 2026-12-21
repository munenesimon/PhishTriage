"""Turn provider observations into scoreable findings. Only malicious/suspicious verdicts score.

'unknown', 'clean' and 'error' never add risk and 'clean' never reduces it: a reputation service has no
record of most indicators, and silence is not safety.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

from engine.domains import registrable_domain
from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.indicator_roles import role_of

def _parse_time(value: str | None) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def result_age(checked_at: str | None, at: datetime | str | None = None) -> str:
    """How old a provider result was at a given moment (default: now), e.g. '7h 14m'. '' when unknown."""
    t = _parse_time(checked_at)
    ref = _parse_time(at) if isinstance(at, str) else (at or datetime.now(timezone.utc))
    if t is None or ref is None:
        return ""
    secs = max(0, int((ref - t).total_seconds()))
    d, rem = divmod(secs, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return f"{d}d {h}h" if d else f"{h}h {m}m" if h else f"{m}m" if m else "<1m"


def freshness_summary(results: list[dict[str, Any]], at: datetime | str | None = None) -> str:
    """'2 live, 3 from cache (oldest checked 7h 14m earlier)'."""
    live = [o for o in results if o.get("cache_status", "live") != "cache"]
    cached = [o for o in results if o.get("cache_status") == "cache"]
    text = f"{len(live)} live, {len(cached)} from cache"
    if cached:
        oldest = min(cached, key=lambda o: str(o.get("checked_at", "")))
        age = result_age(oldest.get("checked_at"), at)
        if age:
            text += f" (oldest checked {age} earlier)"
    return text


NAMES = {"abuseipdb": "AbuseIPDB", "otx": "AlienVault OTX", "virustotal": "VirusTotal", "urlscan": "URLScan.io",
         "clamav": "ClamAV", "yara": "YARA"}


def detection_text(o: dict[str, Any]) -> str:
    """What the detections column shows: both engine vote counts when the provider gives them (VirusTotal)."""
    d = o.get("details") or {}
    if isinstance(d.get("malicious"), int) and isinstance(d.get("suspicious"), int):
        return f"{d['malicious']} malicious, {d['suspicious']} suspicious" + (f" / {d['engines']}" if d.get("engines") else "")
    return "-" if o.get("detections") is None else str(o["detections"])


def lookup_status_text(investigation: dict[str, Any]) -> str:
    """Why there are no provider results: never run (optional, needs approval) or run with nothing returned."""
    when = investigation.get("enriched_at")
    if when:
        return (f"Threat-intelligence lookups were run (last at {str(when)[:16].replace('T', ' ')} UTC) but returned no "
                "results. That is unknown, not clean.")
    return ("Threat-intelligence lookups were not run for this investigation. They are optional and run only after you "
            "approve the plan in the Lookups tab (domains, IPs and hashes; full URLs only if you tick that option). "
            "Their absence is unknown, not clean.")


COUNT_LABEL = {"abuseipdb": "reports", "otx": "pulses"}


def provider_cell(o: dict[str, Any]) -> str:
    """One provider's answer in a few words: 'suspicious, 28/100, 18 reports', 'unknown, 0 pulses', 'error: ...'."""
    if o.get("verdict") == "error" or o.get("error"):
        return "error: " + str((o.get("error") or {}).get("message") or "no answer")[:80]
    parts = [str(o.get("verdict", "unknown"))]
    if isinstance(o.get("confidence"), (int, float)):
        parts.append(f"{o['confidence']:g}/100")
    d = o.get("details") or {}
    if isinstance(d.get("malicious"), int) and isinstance(d.get("suspicious"), int):
        parts.append(f"{d['malicious']} malicious, {d['suspicious']} suspicious votes")
    elif o.get("detections") is not None:
        parts.append(f"{o['detections']} {COUNT_LABEL.get(o.get('provider'), 'detections')}")
    return ", ".join(parts)


def provider_matrix(observations: Iterable[dict[str, Any]]) -> tuple[list[str], list[dict[str, Any]]]:
    """Group results by indicator: (provider names in a fixed order, one row per indicator)."""
    obs = list(observations)
    order = [p for p in NAMES if any(o["provider"] == p for o in obs)]
    order += sorted({o["provider"] for o in obs} - set(order))
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for o in obs:
        row = rows.setdefault((o["indicator_type"], o["indicator"]), {"type": o["indicator_type"], "indicator": o["indicator"],
                                                                      "cells": {}, "checked": []})
        row["cells"][o["provider"]] = provider_cell(o)
        row["checked"].append((o.get("checked_at") or "", o.get("cache_status") == "cache"))
    return order, list(rows.values())


def site_of(itype: str, indicator: str) -> str:
    """Domains and URLs on the same registrable domain are one site: their provider results share a signal group,
    so a domain verdict and a URL verdict about the same place are not counted twice in full."""
    if itype == "url":
        try:
            host = urlsplit(indicator).hostname or ""
        except ValueError:
            host = ""
        return f"site:{registrable_domain(host) or indicator}"
    if itype == "domain":
        return f"site:{registrable_domain(indicator) or indicator}"
    return f"{itype}:{indicator}"


def observations_to_findings(observations: Iterable[dict[str, Any]],
                             roles: dict[tuple[str, str], str] | None = None,
                             weighting: dict[str, Any] | None = None) -> list[Finding]:
    """roles: indicator_roles.indicator_classes(report); without it every result counts as 'found in the message'.
    weighting: {"cfg": rules scoring.ti_weighting, "trusted_ips": set, "at": datetime} (see ti_weighting)."""
    from integrations.ti_weighting import weigh
    out = []
    for o in observations:
        if o["verdict"] not in ("malicious", "suspicious"):
            continue
        name = NAMES.get(o["provider"], o["provider"])
        bits = []
        if o.get("confidence") is not None:
            bits.append(f"provider confidence score {o['confidence']:g}/100")
        basis = (o.get("details") or {}).get("basis")
        if basis:                                              # the provider says exactly what the verdict rests on
            bits.append(str(basis)[:300])
        elif o.get("detections") is not None:
            bits.append(f"{o['detections']} report(s)/detection(s)")
        evidence = {k: o.get(k) for k in ("provider", "indicator", "indicator_type", "verdict", "detections", "confidence",
                                          "checked_at", "cache_status", "reference")}
        role_cls, role_label, factor = role_of(roles or {}, o["indicator_type"], o["indicator"])
        evidence.update(role=role_label, role_class=role_cls, role_factor=factor)
        if weighting:
            ti_factor, ti_note = weigh(o, role_cls, weighting.get("cfg") or {}, weighting.get("trusted_ips") or set(),
                                       weighting.get("at"))
            if ti_note or ti_factor != 1.0:
                evidence.update(ti_factor=ti_factor, ti_factor_note=ti_note)
        d = o.get("details") or {}
        if isinstance(d.get("malicious"), int):                     # keep the ratio, never just "malicious"
            evidence.update(engines_malicious=d["malicious"], engines_suspicious=d.get("suspicious"),
                            engines_total=d.get("engines"))
        out.append(Finding(
            "TI-001" if o["verdict"] == "malicious" else "TI-002", Category.PROVIDER,
            Severity.HIGH if o["verdict"] == "malicious" else Severity.MEDIUM,
            f"{name} rates this {o['indicator_type'].replace('_', ' ')} as {o['verdict']}",
            f"{name} returned a '{o['verdict']}' verdict ({'; '.join(bits) or 'no detail supplied'}), checked at "
            f"{o['checked_at'][:19]} UTC ({o.get('cache_status', 'live')}). In this message it is: {role_label}. "
            "Provider results can be wrong or out of date.",
            f"{o['indicator_type']}:{o['indicator']}"[:100], EvidenceStatus.VERIFIED, evidence,
            signal_group=f"ti:{site_of(o['indicator_type'], o['indicator'])}"))
    return out
