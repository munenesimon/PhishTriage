"""Authentication evidence: SPF/DKIM/DMARC from Authentication-Results, with explicit provenance.

Trust rule (documented in docs/AUTH_PROVENANCE.md): an Authentication-Results header is treated as
a receiving-server observation only when ALL of these hold:
  1. its authserv-id matches an entry in the user's trusted_authserv_ids;
  2. at least one Received header was added by a trusted host, and every Received header ABOVE the topmost trusted
     one is an internal hand-off of that system (addressed by an IP literal, as Gmail records it). A named,
     unrecognised host above the trusted hop means the chain cannot be trusted;
  3. the header sits above the first Received header added by an untrusted host BELOW the trusted hop.
Compliant receivers strip pre-existing headers carrying their own authserv-id on ingress (RFC 8601), which is what makes
rule 1 meaningful; the position rules only exclude headers that clearly came from the sender's side of the chain.
Anything else is UNVERIFIED and never scored as a pass or a fail.

SPF and DMARC cannot be reconstructed from an exported message, so they are reported only from a
trusted header; otherwise they are 'unavailable'. DKIM can additionally be verified locally (dkim_check).
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from engine.context import AnalysisContext
from engine.email_parser import MessageRecord
from engine.findings import Category, EvidenceStatus, Finding, Severity

_COMMENT = re.compile(r"\([^)]*\)")
_RESULT = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=\s*([A-Za-z0-9_-]+)")
_PROP = re.compile(r"([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\s*=\s*(\"[^\"]*\"|[^\s;]+)")
_BY = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)


def parse_authentication_results(value: str) -> dict[str, Any]:
    cleaned = _COMMENT.sub(" ", value)
    parts = [p.strip() for p in cleaned.split(";") if p.strip()]
    if not parts:
        return {"authserv_id": "", "results": []}
    head = parts[0].split()
    # RFC 8601 puts the receiving system's name (authserv-id) first. Microsoft 365 omits it and starts with
    # "spf=pass ...", so a first part that is already a method result has no authserv-id.
    if _RESULT.match(parts[0]) and "=" in head[0]:
        authserv, method_parts = "", parts
    else:
        authserv, method_parts = (head[0].lower() if head else ""), parts[1:]
    results = []
    for p in method_parts:
        m = _RESULT.match(p)
        if not m:
            continue
        props = {k.lower(): v.strip('"') for k, v in _PROP.findall(p)}
        results.append({"method": m.group(1).lower(), "result": m.group(2).lower(), "props": props})
    return {"authserv_id": authserv, "results": results}


def _host_matches(host: str, trusted: list[str]) -> bool:
    host = host.lower().strip(".")
    return any(host == t or host.endswith("." + t) for t in trusted)


def _received_by(value: str) -> str:
    m = _BY.search(value)
    return m.group(1).lower() if m else ""


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def trusted_received_hops(received: list[str], trusted_ids: list[str]) -> tuple[set[int], str]:
    """Hop numbers (1 = topmost Received header) whose header was written by a trusted receiving system.

    Same provenance rule as for Authentication-Results: the topmost trusted hop must have nothing above it
    except IP-literal internal hops, and trust ends at the first hop below it not added by a trusted host.
    Everything else in the chain may have been written by the sender and is treated as a claim, not a fact.
    Returns (hops, reason-when-empty)."""
    if not trusted_ids:
        return set(), "no trusted receiving system is configured"
    by = [_received_by(v) for v in received]
    first = next((k for k, b in enumerate(by) if _host_matches(b, trusted_ids)), None)
    if first is None:
        return set(), "no Received hop was added by a trusted system"
    stranger = next((b for b in by[:first] if not _is_ip_literal(b)), None)
    if stranger is not None:
        return set(), f"a Received hop above the trusted system was added by an unrecognised host ({stranger or 'unnamed'})"
    hops: set[int] = set()
    for k in range(first, len(by)):
        if not _host_matches(by[k], trusted_ids):
            break
        hops.add(k + 1)
    return hops, ""


def _classify_headers(rec: MessageRecord, trusted_ids: list[str]) -> list[dict[str, Any]]:
    """Return one dict per Authentication-Results header with its trust verdict and the reason."""
    hdrs = rec.headers
    received = [(i, _received_by(v)) for i, (n, v) in enumerate(hdrs) if n.lower() == "received"]
    trusted_hops = [k for k, (_, by) in enumerate(received) if _host_matches(by, trusted_ids)]
    chain_reason = ""
    boundary: int | None = None                     # header index of the first untrusted hop below the trusted one
    if not received:
        chain_reason = "the message has no Received headers to establish provenance"
    elif not trusted_hops:
        chain_reason = "no Received hop was added by a trusted system"
    else:
        first = trusted_hops[0]
        stranger = next((by for _, by in received[:first] if not _is_ip_literal(by)), None)
        if stranger is not None:
            chain_reason = f"a Received hop above the trusted system was added by an unrecognised host ({stranger or 'unnamed'})"
        for i, by in received[first:]:
            if not _host_matches(by, trusted_ids):
                boundary = i
                break
    out = []
    for i, (n, v) in enumerate(hdrs):
        if n.lower() != "authentication-results":
            continue
        parsed = parse_authentication_results(v)
        if not trusted_ids:
            trusted, reason = False, "no trusted authserv-id is configured"
        elif not parsed["authserv_id"]:
            trusted, reason = False, ("the header names no receiving system (authserv-id), as Microsoft 365 writes it, "
                                      "so it cannot be tied to a trusted system")
        elif not _host_matches(parsed["authserv_id"], trusted_ids):
            trusted, reason = False, f"authserv-id {parsed['authserv_id']!r} is not in the trusted list"
        elif chain_reason:
            trusted, reason = False, chain_reason
        elif boundary is not None and i > boundary:
            trusted, reason = False, "the header sits below a Received hop added by an untrusted system"
        else:
            trusted, reason = True, "authserv-id and Received chain match a trusted system"
        out.append({"header_index": i, "raw": v, "trusted": trusted, "reason": reason, **parsed})
    return out


def analyze_authentication(ctx: AnalysisContext) -> tuple[list[Finding], dict[str, Any]]:
    out: list[Finding] = []
    summary: dict[str, Any] = {
        "spf": {"status": "unavailable", "result": None, "source": None},
        "dkim": {"status": "unavailable", "result": None, "source": None},
        "dmarc": {"status": "unavailable", "result": None, "source": None},
        "headers": [],
        "notes": [],
    }
    rec = ctx.parsed.top
    classified = _classify_headers(rec, ctx.user.trusted_authserv_ids)
    summary["headers"] = [{k: v for k, v in c.items() if k != "header_index"} for c in classified]

    if not classified and not rec.received_spf:
        out.append(Finding("AUTH-002", Category.AUTHENTICATION, Severity.INFO,
                           "No authentication results in the file",
                           "The message contains no Authentication-Results header. An exported message may not include "
                           "evidence the mail system did not retain. This is unavailable evidence, not a failure.",
                           "header:Authentication-Results", EvidenceStatus.UNAVAILABLE))
    elif classified and not any(c["trusted"] for c in classified):
        claims = [f"{r['method']}={r['result']}" for c in classified for r in c["results"]]
        out.append(Finding("AUTH-001", Category.AUTHENTICATION, Severity.INFO,
                           "Authentication results present but not verified",
                           "An Authentication-Results header is present, but it could not be tied to a trusted receiving "
                           "system, so it is treated as unverified. A sender can insert a forged header. "
                           f"Reason: {classified[0]['reason']}.",
                           "header:Authentication-Results", EvidenceStatus.UNVERIFIED,
                           {"claimed_results": claims, "authserv_ids": sorted({c['authserv_id'] for c in classified})}))
        for m in ("spf", "dkim", "dmarc"):
            vals = [r["result"] for c in classified for r in c["results"] if r["method"] == m]
            if vals:
                summary[m].update(status="unverified", result="/".join(sorted(set(vals))),
                                  source="Authentication-Results (untrusted)")
    if rec.received_spf and not any(c["trusted"] for c in classified):
        summary["notes"].append("Received-SPF header present but unverified; not used.")

    for c in (c for c in classified if c["trusted"]):
        for r in c["results"]:
            m, res = r["method"], r["result"]
            if m not in ("spf", "dkim", "dmarc"):
                continue
            prev = summary[m]
            if prev["status"] == "verified" and prev["result"] != res:
                prev["result"] = f"{prev['result']}/{res}"
                prev["status"] = "inconclusive"
                continue
            if prev["status"] != "inconclusive":
                summary[m].update(status="verified", result=res, source=f"Authentication-Results ({c['authserv_id']})")
            ref = f"header:Authentication-Results({c['authserv_id']})"
            ev = {"method": m, "result": res, "props": r["props"], "authserv_id": c["authserv_id"]}
            if res in ("fail", "softfail") and m in ("spf", "dkim", "dmarc"):
                sev = Severity.LOW if res == "softfail" else Severity.MEDIUM
                out.append(Finding(f"AUTH-00{ {'spf': 3, 'dkim': 4, 'dmarc': 5}[m] }", Category.AUTHENTICATION, sev,
                                   f"{m.upper()} {res} (trusted receiving system)",
                                   f"The receiving system recorded {m.upper()}={res}. A failure shows the message did not "
                                   "meet the sending domain's published policy; it can also result from forwarding or "
                                   "misconfiguration.", ref, EvidenceStatus.VERIFIED, ev, signal_group=f"auth-{m}"))
            elif res in ("permerror", "temperror"):
                out.append(Finding("AUTH-006", Category.AUTHENTICATION, Severity.INFO, f"{m.upper()} {res}",
                                   f"The receiving system could not evaluate {m.upper()} ({res}); this is inconclusive, "
                                   "not a failure.", ref, EvidenceStatus.INCONCLUSIVE, ev))
    return out, summary
