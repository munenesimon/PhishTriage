"""Where an indicator appears in the message, so a reputation result is read in context.

A suspicious rating for the site a button leads to matters more than one for the service that hosts the logo. Roles
are computed from the stored report (never from the network) and are shown next to every link and every provider
result; provider findings are weighted by them (see weights below and docs/ENRICHMENT.md).
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from engine.domains import registrable_domain

ACTIVE = {"html:a", "html:area", "html:form", "html:iframe", "text", "html:text"}

# role class -> (label, weight factor for provider findings about it)
CLASSES = {
    "destination": ("link the reader is asked to follow", 1.0),
    "sender": ("sender address", 1.0),
    "reply_to": ("reply-to address", 1.0),
    "attachment": ("attachment", 1.0),
    "relay": ("IP in the delivery headers", 1.0),
    "minor_link": ("icon or brand home-page link", 0.5),
    "resource": ("image or other resource only", 0.25),
    "email": ("email address in the body", 0.5),
    "other": ("found in the message", 1.0),
}
ORDER = ["destination", "sender", "reply_to", "attachment", "relay", "other", "email", "minor_link", "resource"]


def url_class(u: dict[str, Any], brands: set[str]) -> str:
    if u.get("scheme") == "mailto":
        return "email"
    sources = set(u.get("sources") or [])
    if not sources & ACTIVE:
        return "resource"
    host = u.get("host") or ""
    try:
        parts = urlsplit(u.get("url", ""))
        bare = parts.path in ("", "/") and not parts.query
    except ValueError:
        bare = False
    if bare and registrable_domain(host) in brands:
        return "minor_link"
    texts = [t for t in (u.get("anchor_texts") or []) if t.strip()]
    if not texts and ("html:a" in sources or not sources & {"text", "html:text"}):
        # A link wrapped around an image or icon, with no words. The plain-text copy of the same email lists such
        # footer links as text too, so 'text' does not make it a call to action when the HTML shows an icon.
        return "minor_link"
    return "destination"


def url_label(u: dict[str, Any], brands: set[str]) -> str:
    cls = url_class(u, brands)
    texts = [t for t in (u.get("anchor_texts") or []) if t.strip()]
    if cls == "destination" and texts:
        return f"link the reader is asked to follow ('{texts[0][:40]}')"
    return CLASSES[cls][0]


def indicator_classes(report: dict[str, Any], brands: set[str]) -> dict[tuple[str, str], str]:
    """(indicator_type, value) -> strongest role class, for every URL, domain, IP and hash in the report."""
    msg = report.get("message", {})
    found: dict[tuple[str, str], set[str]] = {}

    def note(key: tuple[str, str], cls: str) -> None:
        found.setdefault(key, set()).add(cls)

    for u in msg.get("urls", []):
        cls = url_class(u, brands)
        note(("url", u.get("url", "")), cls)
        if u.get("host"):
            note(("domain", registrable_domain(u["host"])), cls)
    top = (msg.get("messages") or [{}])[0]
    for key, cls in (("from", "sender"), ("return_path", "sender"), ("sender", "sender"), ("reply_to", "reply_to")):
        for a in top.get(key, []) or []:
            if a.get("domain"):
                note(("domain", registrable_domain(a["domain"])), cls)
    for ip in msg.get("ips", []):
        note(("ip", ip.get("ip", "")), "relay" if any(str(s).startswith("header") for s in ip.get("sources", [])) else "other")
    for a in msg.get("attachments", []):
        if a.get("sha256"):
            note(("file_hash", a["sha256"]), "attachment")
    return {k: next(c for c in ORDER if c in v) for k, v in found.items()}


def role_of(classes: dict[tuple[str, str], str], itype: str, value: str) -> tuple[str, str, float]:
    """(class, label, factor). Unknown indicators (e.g. found inside an attachment) count in full."""
    cls = classes.get((itype, value))
    if cls is None and itype == "domain":
        cls = classes.get(("domain", registrable_domain(value)))
    cls = cls or "other"
    label, factor = CLASSES[cls]
    return cls, label, factor
