"""Optional local DKIM verification with dkimpy, on the ORIGINAL raw bytes.

Network egress: verification fetches the signer's public key from DNS
(<selector>._domainkey.<domain>), which reveals the signing domain to the resolver in use.
It therefore runs only when the user has enabled both local_dkim_enabled and dns_lookups_enabled,
and every DNS name queried is recorded in the report.

Outcomes are kept distinct: verified, failed (key retrieved but signature invalid),
inconclusive (key or DNS unavailable) and not_run. 'Cannot check' is never reported as 'failed'.
"""
from __future__ import annotations

import re
from typing import Any

from engine.context import AnalysisContext
from engine.domains import registrable_domain
from engine.findings import Category, EvidenceStatus, Finding, Severity

try:  # optional dependency
    import dkim as _dkim
    from dkim.dnsplug import get_txt as _default_get_txt
except Exception:  # pragma: no cover - exercised via the not-installed path
    _dkim = None
    _default_get_txt = None

MAX_SIGNATURES = 5
_TAG = {t: re.compile(rf"(?:^|;)\s*{t}\s*=\s*([^;\s]+)", re.IGNORECASE) for t in ("d", "s")}


def _tag(sig_header: str, tag: str) -> str:
    unfolded = re.sub(r"\s+", "", sig_header)
    m = _TAG[tag].search(unfolded)
    return m.group(1) if m else ""


def dkim_available() -> bool:
    return _dkim is not None


def verify_local_dkim(ctx: AnalysisContext) -> tuple[list[Finding], dict[str, Any]]:
    rec = ctx.parsed.top
    sigs = rec.dkim_signatures
    summary: dict[str, Any] = {"status": "not_run", "signatures": [], "dns_queries": [], "note": ""}
    out: list[Finding] = []

    if not sigs:
        summary.update(status="none", note="The message has no DKIM-Signature header.")
        out.append(Finding("AUTH-013", Category.AUTHENTICATION, Severity.INFO, "No DKIM signature present",
                           "No DKIM-Signature header is present. Many legitimate messages are unsigned; this is "
                           "unavailable evidence, not a failure.", "header:DKIM-Signature", EvidenceStatus.UNAVAILABLE))
        return out, summary

    reason = ""
    fidelity = ctx.parsed.source.get("fidelity", "original")
    if fidelity != "original":
        reason = ("the message was converted from Outlook's format, so the exact signed bytes are not available"
                  if fidelity == "converted" else
                  "the message was pasted as text, so line endings or encoding may differ from the signed original")
    elif not ctx.user.local_dkim_enabled:
        reason = "local DKIM verification is disabled in settings"
    elif not ctx.user.dns_lookups_enabled:
        reason = "DNS lookups are disabled (they would reveal the signing domain to your resolver)"
    elif _dkim is None:
        reason = "the optional dkimpy package is not installed"
    if reason:
        summary["note"] = f"Not run: {reason}."
        out.append(Finding("AUTH-012", Category.AUTHENTICATION, Severity.INFO, "Local DKIM verification not run",
                           f"Not run because {reason}. The message carries {len(sigs)} DKIM-Signature header(s); "
                           "their validity is unknown.", "header:DKIM-Signature", EvidenceStatus.UNAVAILABLE))
        return out, summary

    queried: list[str] = summary["dns_queries"]
    state = {"key": None}
    base = ctx.dns_txt or _default_get_txt

    def dnsfunc(name, timeout=5):  # wrapper: records egress and whether a key came back
        queried.append(name.decode() if isinstance(name, bytes) else str(name))
        state["key"] = None
        value = base(name, timeout=timeout)
        state["key"] = value
        return value

    from_dom = registrable_domain(rec.from_[0].domain) if rec.from_ else ""
    for idx, header in enumerate(sigs[:MAX_SIGNATURES]):
        d, s = _tag(header, "d"), _tag(header, "s")
        entry: dict[str, Any] = {"index": idx, "d": d, "s": s, "result": "", "aligned": None}
        state["key"] = None
        try:
            ok = _dkim.DKIM(ctx.parsed.raw).verify(idx=idx, dnsfunc=dnsfunc)
            if ok:
                entry["result"] = "pass"
            elif state["key"] is None:
                entry["result"] = "inconclusive"
                entry["detail"] = "public key could not be retrieved"
            else:
                entry["result"] = "fail"
        except Exception as exc:  # dkimpy raises on body-hash mismatch, malformed signatures, DNS errors...
            name = type(exc).__name__
            if isinstance(exc, (OSError, TimeoutError)) or "dns" in str(exc).lower():
                entry.update(result="inconclusive", detail=f"lookup error: {name}")
            else:
                entry.update(result="fail", detail=f"{name}: {str(exc)[:120]}")
        if d:
            entry["aligned"] = registrable_domain(d) == from_dom
        summary["signatures"].append(entry)

    results = {e["result"] for e in summary["signatures"]}
    ref = "header:DKIM-Signature"
    if "pass" in results:
        summary["status"] = "verified"
        e = next(x for x in summary["signatures"] if x["result"] == "pass")
        aligned = " and its domain aligns with the From domain" if e["aligned"] else \
            ", but its domain does NOT align with the From domain" if e["aligned"] is False else ""
        out.append(Finding("AUTH-011", Category.AUTHENTICATION, Severity.INFO,
                           "DKIM signature verified locally",
                           f"A DKIM signature (d={e['d']}) verified against its published key{aligned}. This shows the "
                           "signed parts were not altered after signing; it does not show the message is safe.",
                           ref, EvidenceStatus.VERIFIED, {"signatures": summary["signatures"]}, signal_group="dkim-local"))
    elif "fail" in results:
        summary["status"] = "failed"
        out.append(Finding("AUTH-010", Category.AUTHENTICATION, Severity.MEDIUM, "DKIM signature did not verify",
                           "The signing key was retrieved but the signature is invalid for this message. Causes include "
                           "tampering, forwarding or mailing-list modification, and a message re-saved by a mail client.",
                           ref, EvidenceStatus.VERIFIED, {"signatures": summary["signatures"]}, signal_group="dkim-local"))
    else:
        summary["status"] = "inconclusive"
        out.append(Finding("AUTH-012", Category.AUTHENTICATION, Severity.INFO, "DKIM could not be checked",
                           "The signing key could not be retrieved, so the signature's validity is unknown (not a failure).",
                           ref, EvidenceStatus.INCONCLUSIVE, {"signatures": summary["signatures"]}))
    return out, summary
