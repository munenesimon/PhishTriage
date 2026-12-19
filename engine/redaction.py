"""Redacted export: mask personal data and URL secrets so a report can be shared more safely.

What it does (best effort; always review before sharing):
* email addresses: local part masked (j***@example.com); domains kept because they are indicators
* URLs: userinfo removed; every query value masked (names kept); fragments dropped; path segments that
  look like tokens/IDs/emails masked
* private/internal IP addresses masked
* message bodies removed entirely (only lengths kept)
* known secret-bearing headers masked

What it deliberately keeps: file hashes, public IPs, domains, rule IDs and findings, because those are
the indicators a recipient needs.
"""
from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any
from email.utils import getaddresses
from urllib.parse import urlsplit, urlunsplit

from engine.defang import defang
from engine.domains import is_public_address

EMAIL_RE = re.compile(r"([A-Za-z0-9._%+\-]+)@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'`\\^{}|]+")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
TOKENISH_RE = re.compile(r"^[A-Za-z0-9_\-=.%]{20,}$")
ADDRESS_HEADERS = {"from", "to", "cc", "bcc", "reply-to", "sender", "return-path", "delivered-to", "x-original-to",
                   "envelope-to", "disposition-notification-to", "resent-from", "resent-to", "x-forwarded-to"}
SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key"}
KEEP_KEYS = {"sha256", "message_sha256", "rule_id", "evidence_ref", "ref", "message_id_hash"}
REDACTED_BODY = "[removed in redacted export]"


def mask_email(local: str, domain: str) -> str:
    return f"{local[:1]}***@{domain}" if local else f"***@{domain}"


def _looks_like_token(seg: str) -> bool:
    if "@" in seg:
        return True
    if HEX_RE.match(seg):
        return True
    if TOKENISH_RE.match(seg) and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg):
        return True
    return False


def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return "[unparseable-url]"
    if not parts.scheme or not host:
        return url
    if _private_ip(host):
        host = "[private-ip]"
    netloc = f"{host}{port}"
    segs = ["[token]" if _looks_like_token(s) else s for s in parts.path.split("/")]
    query = ""
    if parts.query:
        pairs = []
        for pair in parts.query.split("&"):
            key = pair.split("=", 1)[0]
            pairs.append(f"{key}=[redacted]" if "=" in pair else key)
        query = "&".join(pairs)
    return urlunsplit((parts.scheme, netloc, "/".join(segs), query, ""))


def _private_ip(value: str) -> bool:
    try:
        return not is_public_address(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        return False


def redact_text(text: str) -> str:
    """Mask URLs, emails and private IPs inside free text."""
    if not text:
        return text
    text = URL_RE.sub(lambda m: redact_url(m.group(0).rstrip(".,;:!?)")) + (m.group(0)[len(m.group(0).rstrip(".,;:!?)")):]),
                      text)
    text = EMAIL_RE.sub(lambda m: mask_email(m.group(1), m.group(2)), text)
    text = IPV4_RE.sub(lambda m: "[private-ip]" if _private_ip(m.group(0)) else m.group(0), text)
    return text


def redact_address_header(value: str) -> str:
    """'Jane Doe <jane@x.example>' -> '[redacted] <j***@x.example>' (names removed, local parts masked)."""
    out = []
    for name, addr in getaddresses([value]):
        if "@" in addr:
            local, domain = addr.rsplit("@", 1)
            masked = mask_email(local, domain)
        else:
            masked = addr or ""
        out.append(f"[redacted] <{masked}>" if name else f"<{masked}>")
    return ", ".join(out) if out else redact_text(value)


def _walk(obj: Any, key: str = "") -> Any:
    if key in ("display_name", "display_names"):
        if isinstance(obj, list):
            return ["[redacted]" if x else "" for x in obj]
        return "[redacted]" if obj else ""
    if isinstance(obj, dict):
        return {k: _walk(v, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_walk(v, key) for v in obj]
    if isinstance(obj, str):
        if key in KEEP_KEYS or HEX_RE.match(obj) and len(obj) in (32, 40, 64):
            return obj
        return redact_text(obj)
    return obj


def redact_report(report: dict[str, Any]) -> dict[str, Any]:
    r = copy.deepcopy(report)
    msg = r.get("message", {})
    for sec in (r.get("scanners") or {}).values():            # attachment names can identify people
        for res in sec.get("results", []):
            res["name"] = redact_text(res.get("name", ""))
    src = r.get("investigation", {}).get("source")
    if isinstance(src, dict):                       # notes can quote attachment names; the container is a file name
        src["notes"] = [redact_text(n) for n in src.get("notes", [])]
        src["container"] = redact_text(src.get("container", ""))

    for rec in msg.get("messages", []):
        for key in ("from", "to", "cc", "reply_to", "return_path", "sender"):
            for a in rec.get(key, []):
                if a.get("address") and "@" in a["address"]:
                    local, domain = a["address"].rsplit("@", 1)
                    a["address"] = mask_email(local, domain)
                a["display_name"] = "[redacted]" if a.get("display_name") else ""
        def header_value(h: dict[str, str]) -> str:
            name = h["name"].lower()
            if name in SECRET_HEADERS:
                return "[redacted]"
            if name in ADDRESS_HEADERS:
                return redact_address_header(h["value"])
            return redact_text(h["value"])

        rec["headers"] = [{"name": h["name"], "value": header_value(h)} for h in rec.get("headers", [])]
        for key in ("received", "authentication_results", "received_spf", "dkim_signatures"):
            rec[key] = [redact_text(v) for v in rec.get(key, [])]
        rec["subject"] = redact_text(rec.get("subject", ""))
        mid = rec.get("message_id", "")
        rec["message_id"] = re.sub(r"<[^@>]*@", "<[redacted]@", mid) if "@" in mid else ("[redacted]" if mid else "")
        for body in ("text_body", "html_source", "html_visible_text"):
            if body in rec:
                rec[body] = {"text": REDACTED_BODY, "truncated": False, "length": rec[body].get("length", 0)}

    for u in msg.get("urls", []):
        u["url"] = redact_url(u["url"])
        u["defanged"] = defang(u["url"])
        u["anchor_texts"] = [redact_text(t) for t in u.get("anchor_texts", [])]
    for hop in msg.get("relays", []):           # relay hops: hostnames are infrastructure, private addresses are not shared
        if hop.get("ip") and _private_ip(hop["ip"]):
            hop["ip"] = "[private-ip]"
    for ip in msg.get("ips", []):
        if not ip.get("is_public"):
            ip["ip"] = "[private-ip]"
            ip["defanged"] = "[private-ip]"

    # Findings, assessment, provider data: strings only (keys, hashes and rule IDs are preserved)
    hc = r.get("hidden_content") or {}
    for item in hc.get("hidden_text", []) + hc.get("decoded", []):          # message content: removed like the bodies
        if item.get("text"):
            item["text"] = REDACTED_BODY
    for res in ((r.get("inspection") or {}).get("results") or {}).values():
        for m in res.get("members", []):
            for d in m.get("decoded") or []:
                if d.get("text"):
                    d["text"] = REDACTED_BODY
        for h in (res.get("office") or {}).get("hidden_content") or []:
            h["text"] = REDACTED_BODY
    for res in ((r.get("inspection") or {}).get("results") or {}).values():   # document author fields are personal data
        md = (res.get("office") or {}).get("metadata") or {}
        for k in list(md):
            if k not in ("application", "created", "modified"):
                md[k] = "[redacted]"
    for section in ("findings", "provider_results", "authentication", "assessment", "inspection"):
        if section in r:
            r[section] = _walk(r[section])
    for a in msg.get("attachments", []):
        a["raw_filename"] = redact_text(a.get("raw_filename", ""))
    r["redacted"] = True
    r["redaction_notes"] = [
        "Bodies removed; email local parts, display names and URL query values/tokens masked; private IPs masked.",
        "Redaction is best effort. Review the output before sharing it outside your team.",
    ]
    return r
