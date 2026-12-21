"""How strongly one threat-intelligence result should count, beyond 'malicious' vs 'suspicious'.

Four factors, each only ever LOWERS a result's weight (never below what the provider said, never above full weight):
  * consensus: VirusTotal by how many engines call it malicious; AbuseIPDB by its own 0-100 confidence score
  * attribution: an IP found only in Received hops that your trusted receiving system did not write is something the
    message CLAIMS relayed it; its reputation is real, its link to this message is not established
  * age: a cached answer counts less the older it is
Configured in config/scoring_rules.json -> scoring.ti_weighting (enabled from rules 1.6.0-rc14; calibration round 26).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from engine.auth_analyzer import trusted_received_hops


def _band(value: float, steps: list[list[float]], below: float) -> float:
    """steps: [[threshold, factor], ...] highest threshold first; `below` when under every threshold."""
    for threshold, factor in steps:
        if value >= threshold:
            return float(factor)
    return float(below)


def consensus(o: dict[str, Any], cfg: dict[str, Any]) -> tuple[float, str]:
    d = o.get("details") or {}
    if o.get("provider") == "virustotal" and isinstance(d.get("malicious"), int):
        mal, sus, eng = d["malicious"], d.get("suspicious") or 0, d.get("engines") or 0
        f = _band(mal, cfg.get("virustotal_malicious_engines", [[5, 1.0], [2, 0.8], [1, 0.5]]),
                  cfg.get("virustotal_suspicious_only", 0.5))
        return f, f"{mal} malicious, {sus} suspicious" + (f" of {eng} engines" if eng else "") + f" x{f:g}"
    if o.get("provider") == "abuseipdb" and isinstance(o.get("confidence"), (int, float)):
        f = _band(o["confidence"], cfg.get("abuseipdb_score", [[75, 1.0], [50, 0.6], [25, 0.3]]), 0.0)
        return f, f"AbuseIPDB score {o['confidence']:g}/100 x{f:g}"
    return 1.0, ""


def age(checked_at: str | None, at: datetime | None, cfg: dict[str, Any]) -> tuple[float, str]:
    try:
        t = datetime.fromisoformat(str(checked_at).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return 1.0, ""
    t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    days = max(0.0, ((at or datetime.now(timezone.utc)) - t).total_seconds() / 86400)
    steps = cfg.get("age_days", [[1, 1.0], [7, 0.75], [30, 0.5]])
    f = next((float(fac) for limit, fac in steps if days <= limit), float(cfg.get("age_older", 0.25)))
    return f, (f"checked {days:.1f} days earlier x{f:g}" if f < 1 else "")


def trusted_relay_ips(report: dict[str, Any], trusted_ids: list[str]) -> set[str]:
    """IPs recorded as the connecting server by a Received hop that your trusted receiving system wrote."""
    top = (report.get("message", {}).get("messages") or [{}])[0]
    received = [str(h.get("value", "")) for h in (top.get("headers") or [])
                if isinstance(h, dict) and str(h.get("name", "")).lower() == "received"]
    hops, _ = trusted_received_hops(received, trusted_ids)
    return {r.get("ip") for r in report.get("message", {}).get("relays", []) if r.get("hop") in hops and r.get("ip")}


def attribution(o: dict[str, Any], role_cls: str, trusted_ips: set[str], cfg: dict[str, Any]) -> tuple[float, str]:
    if o.get("indicator_type") == "ip" and role_cls == "relay" and o.get("indicator") not in trusted_ips:
        f = float(cfg.get("untrusted_relay_ip", 0.5))
        return f, f"IP only claimed by Received headers your trusted receiving system did not write x{f:g}"
    return 1.0, ""


def weigh(o: dict[str, Any], role_cls: str, cfg: dict[str, Any], trusted_ips: set[str],
          at: datetime | None = None) -> tuple[float, str]:
    """Combined factor and an explanation for the score table. (1.0, '') when weighting is off."""
    if not cfg.get("enabled"):
        return 1.0, ""
    parts = [consensus(o, cfg), attribution(o, role_cls, trusted_ips, cfg), age(o.get("checked_at"), at, cfg)]
    factor = 1.0
    for f, _ in parts:
        factor *= f
    return round(factor, 4), "; ".join(n for _, n in parts if n)
