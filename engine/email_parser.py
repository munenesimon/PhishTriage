"""Safe, bounded parsing of original .eml messages.

Design rules
* The original bytes are never modified or re-serialised: the SHA-256 and (later) DKIM
  verification both use exactly what the user supplied.
* Nothing is executed, rendered or fetched. HTML is only tokenised to find links.
* Header values are preserved verbatim as evidence; decoded/normalised forms are
  stored separately.
* Everything is bounded (size, parts, attachments, nesting, time). When a bound is hit
  the result is marked incomplete and a warning is recorded, rather than failing silently.
* This module records observations only. It does not judge them: trust decisions
  (for example about Authentication-Results) belong to the analyzers.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from dataclasses import dataclass, field
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

from config.settings import Limits
from engine.domains import has_public_suffix, is_public_address, registrable_domain


class IngestError(Exception):
    """Input rejected. The message is safe to show to the user."""


# --------------------------------------------------------------------------- records
@dataclass
class Address:
    display_name: str
    address: str
    domain: str

    def to_dict(self) -> dict[str, str]:
        return {"display_name": self.display_name, "address": self.address, "domain": self.domain}


@dataclass
class MessageRecord:
    path: str                    # "0" for the top-level message, "0.1" for a nested one
    depth: int
    headers: list[tuple[str, str]]
    subject: str = ""
    date: str = ""
    message_id: str = ""
    from_: list[Address] = field(default_factory=list)
    to: list[Address] = field(default_factory=list)
    cc: list[Address] = field(default_factory=list)
    reply_to: list[Address] = field(default_factory=list)
    return_path: list[Address] = field(default_factory=list)
    sender: list[Address] = field(default_factory=list)
    received: list[str] = field(default_factory=list)              # top = most recent hop
    authentication_results: list[str] = field(default_factory=list)  # RAW, untrusted
    received_spf: list[str] = field(default_factory=list)            # RAW, untrusted
    dkim_signatures: list[str] = field(default_factory=list)         # RAW headers
    text_body: str = ""
    html_source: str = ""
    html_visible_text: str = ""

    def to_dict(self, body_limit: int = 20_000) -> dict[str, Any]:
        def cut(s: str) -> dict[str, Any]:
            return {"text": s[:body_limit], "truncated": len(s) > body_limit, "length": len(s)}

        return {
            "path": self.path,
            "depth": self.depth,
            "headers": [{"name": n, "value": v} for n, v in self.headers],
            "subject": self.subject,
            "date": self.date,
            "message_id": self.message_id,
            "from": [a.to_dict() for a in self.from_],
            "to": [a.to_dict() for a in self.to],
            "cc": [a.to_dict() for a in self.cc],
            "reply_to": [a.to_dict() for a in self.reply_to],
            "return_path": [a.to_dict() for a in self.return_path],
            "sender": [a.to_dict() for a in self.sender],
            "received": self.received,
            "authentication_results": self.authentication_results,
            "received_spf": self.received_spf,
            "dkim_signatures": self.dkim_signatures,
            "text_body": cut(self.text_body),
            "html_source": cut(self.html_source),
            "html_visible_text": cut(self.html_visible_text),
        }


@dataclass
class ParsedUrl:
    index: int
    url: str
    host: str
    scheme: str
    sources: list[str] = field(default_factory=list)       # text, html:a, html:img, ...
    anchor_texts: list[str] = field(default_factory=list)  # visible text of <a> elements
    count: int = 0
    message_paths: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": f"url:{self.index}", "url": self.url, "host": self.host, "scheme": self.scheme,
            "sources": self.sources, "anchor_texts": self.anchor_texts, "count": self.count,
            "message_paths": self.message_paths,
        }


@dataclass
class ParsedIp:
    ip: str
    is_public: bool
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"ip": self.ip, "is_public": self.is_public, "sources": self.sources}


@dataclass
class ParsedAttachment:
    index: int
    message_path: str
    filename: str            # sanitised for display and storage
    raw_filename: str        # exactly as found
    filename_flags: list[str]
    declared_mime: str
    detected_type: str
    disposition: str
    size: int
    sha256: str
    note: str = ""
    content_flags: list[str] = field(default_factory=list)
    data: bytes = field(default=b"", repr=False)     # in-memory only, and only when inspection is enabled

    def to_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d.pop("data", None)
        d["ref"] = f"attachment:{self.index}"
        return d


@dataclass
class ParsedMessage:
    sha256: str
    size: int
    messages: list[MessageRecord]
    urls: list[ParsedUrl]
    domains: list[str]
    ips: list[ParsedIp]
    attachments: list[ParsedAttachment]
    warnings: list[str]
    incomplete: bool
    raw: bytes = field(repr=False, default=b"")   # original bytes; never serialised
    relays: list[dict[str, Any]] = field(default_factory=list)   # hops from the top message's Received chain
    skipped_lines: list[str] = field(default_factory=list)   # broken lines skipped before the first valid header
    # Where the bytes came from (engine/ingest.py): format, fidelity (original / converted / pasted), notes.
    source: dict[str, Any] = field(default_factory=lambda: {"format": "eml", "label": "Email file (.eml)",
                                                           "fidelity": "original", "notes": []})

    @property
    def top(self) -> MessageRecord:
        return self.messages[0]

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "size": self.size,
            "incomplete": self.incomplete,
            "warnings": self.warnings,
            "messages": [m.to_dict() for m in self.messages],
            "urls": [u.to_dict() for u in self.urls],
            "domains": self.domains,
            "ips": [i.to_dict() for i in self.ips],
            "attachments": [a.to_dict() for a in self.attachments],
            "relays": self.relays,
        }


# --------------------------------------------------------------------------- helpers
_URL_RE = re.compile(r"""(?i)\b(?:https?|ftp|hxxps?|fxp)(?:\[:\]|:)//[^\s<>"'`\\^{}|]+""")
# Shared samples are often defanged by whoever forwarded them: hxxps://, [.], (.), [dot], [:]. Such links are read
# as the link they stand for, for analysis only (nothing is fetched, and every display defangs again).
_DEFANGED = re.compile(r"(?i)^(?:hxxps?|fxp)(?:\[:\]|:)//|\[\.\]|\(\.\)|\[dot\]")


def undo_defanging(url: str) -> str:
    out = re.sub(r"(?i)^hxxp", "http", url)
    out = re.sub(r"(?i)^fxp", "ftp", out)
    out = re.sub(r"(?i)\[:\]//", "://", out, count=1)
    return re.sub(r"(?i)\[\.\]|\(\.\)|\[dot\]", ".", out)
_TRAILING = ".,;:!?)]}>'\""
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"(?i)(?:\bipv6:|\[)([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})\]?")
_RECV_FROM = re.compile(r"(?i)\bfrom\s+([^\s;()]+)")
_RECV_RDNS = re.compile(r"\(([^\s\[\]()]+?)\.?\s*\[([0-9a-fA-F:.]+)\]\)")
_RECV_BY = re.compile(r"(?i)\bby\s+([^\s;()]+)")
_BIDI = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}
_CTRL = re.compile(r"[\x00-\x1f\x7f]")

_SIGNATURES: list[tuple[bytes, int, str]] = [
    (b"%PDF-", 0, "pdf"),
    (b"MZ", 0, "windows-executable (PE)"),
    (b"\x7fELF", 0, "elf-executable"),
    (b"PK\x03\x04", 0, "zip (or zip-based: docx/xlsx/jar/apk)"),
    (b"PK\x05\x06", 0, "zip (empty)"),
    (b"Rar!\x1a\x07", 0, "rar-archive"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z-archive"),
    (b"\x1f\x8b", 0, "gzip"),
    (b"BZh", 0, "bzip2"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "ole2 (legacy office/msi)"),
    (b"{\\rtf", 0, "rtf"),
    (b"\x89PNG\r\n\x1a\n", 0, "png"),
    (b"\xff\xd8\xff", 0, "jpeg"),
    (b"GIF8", 0, "gif"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "windows-shortcut (LNK)"),
    (b"#!", 0, "script (shebang)"),
    (b"CD001", 0x8001, "iso-image"),
]


def detect_file_type(data: bytes) -> str:
    """Identify content by magic bytes. Never trusts the filename or declared MIME type."""
    for sig, offset, label in _SIGNATURES:
        if data[offset: offset + len(sig)] == sig:
            return label
    head = data[:2048].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script")):
        return "html"
    if head.startswith(b"<?xml"):
        return "xml"
    if not data:
        return "empty"
    sample = data[:2048]
    if all(b in (9, 10, 13) or 32 <= b < 127 or b >= 128 for b in sample) and b"\x00" not in sample:
        return "text"
    return "unknown-binary"


def content_flags(data: bytes, detected: str) -> list[str]:
    """Cheap static markers found by scanning bytes. Nothing is opened, extracted or executed."""
    flags: list[str] = []
    if detected.startswith("zip"):
        if len(data) >= 8 and data[6] & 0x01:
            flags.append("zip_encrypted_entries")
        if b"vbaProject.bin" in data:
            flags.append("office_vba_macros")
    elif detected.startswith("ole2"):
        if b"V\x00B\x00A\x00" in data or b"M\x00a\x00c\x00r\x00o\x00s\x00" in data:
            flags.append("possible_vba_macros")
    elif detected == "html":
        low = data[:500_000].lower()
        if b"<form" in low and (b"type=\"password\"" in low or b"type='password'" in low or b"type=password" in low):
            flags.append("html_password_form")
        if b"<script" in low:
            flags.append("html_script")
    elif detected == "pdf":
        for marker, name in ((b"/JavaScript", "pdf_javascript"), (b"/JS", "pdf_javascript"),
                             (b"/Launch", "pdf_launch_action"), (b"/OpenAction", "pdf_open_action"),
                             (b"/EmbeddedFile", "pdf_embedded_file")):
            if marker in data and name not in flags:
                flags.append(name)
    return flags


def sanitise_filename(raw: str) -> tuple[str, list[str]]:
    """Return a display/storage-safe filename and the oddities found in the original."""
    flags: list[str] = []
    name = raw
    if any(ch in _BIDI for ch in name):
        flags.append("bidi_override")
    if _CTRL.search(name):
        flags.append("control_characters")
    if "/" in name or "\\" in name or ".." in name.split("/")[-1]:
        flags.append("path_components")
    name = re.split(r"[\\/]", name)[-1]
    name = "".join(ch for ch in name if ch not in _BIDI)
    name = _CTRL.sub("", name).strip()
    if name != name.rstrip(". "):
        flags.append("trailing_dots_or_spaces")
        name = name.rstrip(". ")
    parts = name.lower().split(".")
    if len(parts) >= 3 and len(parts[-1]) <= 5 and len(parts[-2]) <= 5 and parts[-2].isalnum():
        flags.append("multiple_extensions")
    if len(name) > 200:
        flags.append("very_long_name")
        name = name[:200]
    return name or "unnamed", flags


_SURROGATE = re.compile("[\ud800-\udfff]")


def clean_text(value: str) -> str:
    """Headers with raw 8-bit bytes (common in spam) come out of the email library with the bytes as placeholder
    'surrogate' characters, which cannot be written to a report or database. Decode them as UTF-8 (invalid sequences
    become U+FFFD), so 'Quote \u2013 plans' reads as sent instead of crashing the save."""
    if not _SURROGATE.search(value):
        return value
    try:
        return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    except UnicodeError:
        return _SURROGATE.sub("\ufffd", value)


def _unfold(value: str) -> str:
    """Undo RFC 5322 line folding for storage. The original bytes remain untouched elsewhere."""
    return re.sub(r"\r?\n[ \t]+", " ", value).strip()


def _host_of(url: str) -> tuple[str, str]:
    try:
        parts = urlsplit(url)
        return (parts.hostname or "").lower(), parts.scheme.lower()
    except ValueError:
        return "", ""


def _as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def _header_text(msg: Message, name: str) -> str:
    try:
        value = msg.get(name)
        return "" if value is None else clean_text(str(value))
    except Exception:
        for n, v in msg.raw_items():
            if n.lower() == name.lower():
                return clean_text(str(v))
        return ""


def _addresses(msg: Message, name: str) -> list[Address]:
    out: list[Address] = []
    values = [clean_text(str(v)) for n, v in msg.raw_items() if n.lower() == name.lower()]
    decoded = []
    for v in values:
        try:
            decoded.append(str(policy.default.header_fetch_parse(name, v)))
        except Exception:
            decoded.append(v)
    for display, addr in getaddresses(decoded):
        if not addr and not display:
            continue
        domain = addr.rsplit("@", 1)[1].lower() if "@" in addr else ""
        out.append(Address(display_name=display, address=addr, domain=domain))
    return out


class _LinkExtractor(HTMLParser):
    """Collects links and visible text from HTML without rendering or fetching anything."""

    _ATTRS = {
        "a": ("href", "html:a"), "area": ("href", "html:area"), "img": ("src", "html:img"),
        "form": ("action", "html:form"), "iframe": ("src", "html:iframe"),
        "script": ("src", "html:script"), "link": ("href", "html:link"),
        "embed": ("src", "html:embed"), "source": ("src", "html:source"),
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str, str]] = []  # (url, source, anchor_text)
        self.text_parts: list[str] = []
        self._anchor_stack: list[list[Any]] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in ("script", "style"):
            self._skip += 1
        spec = self._ATTRS.get(tag)
        if spec:
            attr, source = spec
            for k, v in attrs:
                if k.lower() == attr and v and v.strip():
                    entry = [v.strip(), source, []]
                    self.links.append(entry)  # type: ignore[arg-type]
                    if tag == "a":
                        self._anchor_stack.append(entry)
        if tag in ("br", "p", "div", "tr", "li"):
            self.text_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._anchor_stack:
            self._anchor_stack.pop()

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self.text_parts.append(data)
        for entry in self._anchor_stack:
            entry[2].append(data)


# --------------------------------------------------------------------------- parser
class _Parser:
    def __init__(self, raw: bytes, limits: Limits, keep_payloads: bool = False) -> None:
        self.raw = raw
        self.limits = limits
        self.keep_payloads = keep_payloads
        self.kept_bytes = 0
        self.deadline = time.monotonic() + limits.parse_timeout_seconds
        self.messages: list[MessageRecord] = []
        self.urls: dict[str, ParsedUrl] = {}
        self.ips: dict[str, ParsedIp] = {}
        self.attachments: list[ParsedAttachment] = []
        self.warnings: list[str] = []
        self.skipped_lines: list[str] = []
        self.defanged_links = 0
        self.incomplete = False
        self.parts_seen = 0
        self._stop = False

    # -- bookkeeping -----------------------------------------------------
    def _warn(self, text: str, incomplete: bool = False) -> None:
        if text not in self.warnings:
            self.warnings.append(text)
        if incomplete:
            self.incomplete = True

    def _check_budget(self) -> bool:
        if self._stop:
            return False
        if time.monotonic() > self.deadline:
            self._warn("Parsing time limit reached; analysis is incomplete.", True)
            self._stop = True
            return False
        self.parts_seen += 1
        if self.parts_seen > self.limits.max_parts:
            self._warn(f"MIME part limit ({self.limits.max_parts}) reached; analysis is incomplete.", True)
            self._stop = True
            return False
        return True

    def _add_url(self, url: str, source: str, anchor: str, path: str) -> None:
        url = url.strip()
        if not url:
            return
        defanged = bool(_DEFANGED.search(url))
        if defanged:
            url = undo_defanging(url)
            self.defanged_links += 1
        entry = self.urls.get(url)
        if entry is None:
            if len(self.urls) >= self.limits.max_urls:
                self._warn(f"URL limit ({self.limits.max_urls}) reached; further URLs ignored.", True)
                return
            host, scheme = _host_of(url)
            entry = ParsedUrl(index=len(self.urls) + 1, url=url, host=host, scheme=scheme)
            self.urls[url] = entry
        entry.count += 1
        if source not in entry.sources:
            entry.sources.append(source)
        if defanged and "defanged in source" not in entry.sources:
            entry.sources.append("defanged in source")
        anchor = " ".join(anchor.split())
        if anchor and anchor not in entry.anchor_texts:
            entry.anchor_texts.append(anchor)
        if path not in entry.message_paths:
            entry.message_paths.append(path)

    def _add_ip(self, value: str, source: str) -> None:
        ip = _as_ip(value)
        if ip is None:
            return
        key = str(ip)
        entry = self.ips.get(key)
        if entry is None:
            entry = ParsedIp(ip=key, is_public=is_public_address(ip))
            self.ips[key] = entry
        if source not in entry.sources:
            entry.sources.append(source)

    # -- message / part walking -----------------------------------------
    def parse(self) -> ParsedMessage:
        try:
            msg = BytesParser(policy=policy.default).parsebytes(self.raw)
        except RecursionError as exc:
            raise IngestError("The message structure is nested too deeply to parse safely.") from exc
        except Exception as exc:  # parser bugs on hostile input must not crash the app
            raise IngestError("The file could not be parsed as an email message.") from exc

        if not msg.keys():
            recovered = _skip_broken_leading_lines(self.raw)
            if recovered is None:
                raise IngestError("The file does not look like an email message (no headers were found).")
            body, skipped = recovered
            try:
                msg = BytesParser(policy=policy.default).parsebytes(body)
            except RecursionError as exc:
                raise IngestError("The message structure is nested too deeply to parse safely.") from exc
            except Exception as exc:  # parser bugs on hostile input must not crash the app
                raise IngestError("The file could not be parsed as an email message.") from exc
            if not msg.keys():
                raise IngestError("The file does not look like an email message (no headers were found).")
            self.skipped_lines = [line.decode("utf-8", "replace") for line in skipped]
            shown = "; ".join(_printable(line) for line in skipped)
            lines_word = "the first line was" if len(skipped) == 1 else f"the first {len(skipped)} lines were"
            self._warn(f"The header block starts with malformed text; {lines_word} skipped: {shown}. "
                       "A broken first header can hide a second sender from some mail programs; the message was "
                       "analysed from the first valid header onwards.")
        for defect in list(msg.defects)[:20]:
            self._warn(f"MIME defect: {type(defect).__name__}")

        self._walk_message(msg, path="0", depth=0)

        domains: set[str] = set()
        for rec in self.messages[:1]:
            for group in (rec.from_, rec.to, rec.cc, rec.reply_to, rec.return_path, rec.sender):
                domains.update(a.domain for a in group if a.domain)
        for u in self.urls.values():
            if u.host and _as_ip(u.host) is None:
                domains.add(u.host)
        relays = self._relays(self.messages[0])
        for r in relays:                       # sending-side names recorded by the receiving servers
            for h in (r["rdns"], r["from_host"]):
                if h and has_public_suffix(h):
                    domains.add(registrable_domain(h))

        return ParsedMessage(
            sha256=hashlib.sha256(self.raw).hexdigest(),
            size=len(self.raw),
            messages=self.messages,
            urls=list(self.urls.values()),
            domains=sorted(domains),
            ips=list(self.ips.values()),
            attachments=self.attachments,
            warnings=self.warnings,
            incomplete=self.incomplete,
            raw=self.raw,
            relays=relays,
            skipped_lines=self.skipped_lines,
        )

    @staticmethod
    def _relays(rec: MessageRecord) -> list[dict[str, Any]]:
        """One entry per Received header (top = most recent): who connected, what name/IP the receiver saw, who received."""
        def clean(h: str | None) -> str:
            h = (h or "").strip().strip(".").lower()
            return "" if not h or h == "localhost" or _as_ip(h) is not None or "." not in h else h
        out = []
        for n, value in enumerate(rec.received[:50]):
            m_from, m_rdns, m_by = _RECV_FROM.search(value), _RECV_RDNS.search(value), _RECV_BY.search(value)
            ip = m_rdns.group(2) if m_rdns else ""
            if not ip:
                bracket = _IPV4_RE.search(value) or _IPV6_RE.search(value)
                ip = bracket.group(0).strip("[]") if bracket and _as_ip(bracket.group(0).strip("[]")) else ""
            out.append({"hop": n + 1, "from_host": clean(m_from.group(1)) if m_from else "",
                        "rdns": clean(m_rdns.group(1)) if m_rdns else "", "ip": ip,
                        "by_host": (m_by.group(1).strip(".").lower()[:100] if m_by else "")})
        return out

    def _walk_message(self, msg: Message, path: str, depth: int) -> None:
        headers: list[tuple[str, str]] = []
        for i, (n, v) in enumerate(msg.raw_items()):
            if i >= self.limits.max_headers:
                self._warn(f"Header limit ({self.limits.max_headers}) reached; remaining headers ignored.", True)
                break
            headers.append((clean_text(n), _unfold(clean_text(str(v)))))

        def raw_all(name: str) -> list[str]:
            return [v for n, v in headers if n.lower() == name.lower()]

        rec = MessageRecord(
            path=path, depth=depth, headers=headers,
            subject=_header_text(msg, "Subject"), date=_header_text(msg, "Date"),
            message_id=_header_text(msg, "Message-ID").strip(),
            from_=_addresses(msg, "From"), to=_addresses(msg, "To"), cc=_addresses(msg, "Cc"),
            reply_to=_addresses(msg, "Reply-To"), return_path=_addresses(msg, "Return-Path"),
            sender=_addresses(msg, "Sender"),
            received=raw_all("Received"),
            authentication_results=raw_all("Authentication-Results"),
            received_spf=raw_all("Received-SPF"),
            dkim_signatures=raw_all("DKIM-Signature"),
        )
        self.messages.append(rec)

        if depth == 0:
            for hop in rec.received:
                for m in _IPV4_RE.findall(hop):
                    self._add_ip(m, "header:Received")
                for m in _IPV6_RE.findall(hop):
                    self._add_ip(m, "header:Received")
            for name in ("X-Originating-IP", "X-Sender-IP", "X-Source-IP"):
                for v in raw_all(name):
                    for m in _IPV4_RE.findall(v) + _IPV6_RE.findall(v):
                        self._add_ip(m, f"header:{name}")

        self._walk_part(msg, rec, depth_mime=0)
        self._extract_from_bodies(rec)

    def _walk_part(self, part: Message, rec: MessageRecord, depth_mime: int) -> None:
        if not self._check_budget():
            return
        if depth_mime > self.limits.max_mime_depth:
            self._warn(f"MIME nesting limit ({self.limits.max_mime_depth}) reached; analysis is incomplete.", True)
            return

        ctype = part.get_content_type()
        if part.is_multipart() and ctype != "message/rfc822":
            for sub in part.iter_parts():
                self._walk_part(sub, rec, depth_mime + 1)
            return

        if ctype == "message/rfc822":
            payload = part.get_payload()
            nested = payload[0] if isinstance(payload, list) and payload else None
            if nested is not None and rec.depth + 1 <= self.limits.max_nesting_depth:
                idx = sum(1 for m in self.messages if m.path.startswith(rec.path + ".")) + 1
                self._walk_message(nested, f"{rec.path}.{idx}", rec.depth + 1)
                return
            self._warn(
                f"Nested message deeper than {self.limits.max_nesting_depth} levels was not parsed.", True
            )
            self._record_attachment(part, rec, note="nested message not parsed (depth limit)")
            return

        disposition = (part.get_content_disposition() or "").lower()
        filename = self._filename(part)
        # text/x-amp-html is Gmail's AMP version of the HTML body, sent alongside it in multipart/alternative.
        is_text = ctype in ("text/plain", "text/html", "text/x-amp-html")
        if is_text and disposition != "attachment" and not filename:
            self._read_text_part(part, rec, "text/html" if ctype == "text/x-amp-html" else ctype)
        else:
            self._record_attachment(part, rec)

    @staticmethod
    def _filename(part: Message) -> str:
        try:
            return part.get_filename() or ""
        except Exception:
            return ""

    def _payload(self, part: Message) -> tuple[bytes, str]:
        try:
            data = part.get_payload(decode=True)
        except Exception:
            return b"", "payload could not be decoded"
        if data is None:
            return b"", "no payload"
        return bytes(data), ""

    def _read_text_part(self, part: Message, rec: MessageRecord, ctype: str) -> None:
        data, _err = self._payload(part)
        charset = part.get_content_charset() or "utf-8"
        try:
            text = data.decode(charset, errors="replace")
        except LookupError:
            text = data.decode("utf-8", errors="replace")
            self._warn(f"Unknown charset {charset!r}; decoded as UTF-8 with replacement.")
        cap = self.limits.max_body_chars
        if ctype == "text/plain":
            rec.text_body = (rec.text_body + ("\n" if rec.text_body else "") + text)[:cap]
        else:
            rec.html_source = (rec.html_source + ("\n" if rec.html_source else "") + text)[:cap]

    def _record_attachment(self, part: Message, rec: MessageRecord, note: str = "") -> None:
        if len(self.attachments) >= self.limits.max_attachments:
            self._warn(f"Attachment limit ({self.limits.max_attachments}) reached; others not recorded.", True)
            return
        raw_name = self._filename(part)
        safe, flags = sanitise_filename(raw_name) if raw_name else ("unnamed", [])
        data, err = self._payload(part)
        if part.get_content_type() == "message/rfc822" and not data:
            try:
                data = part.as_bytes()
            except Exception:
                data = b""
        detected = detect_file_type(data)
        keep = (self.keep_payloads and 0 < len(data) <= self.limits.inspect_max_bytes
                and self.kept_bytes + len(data) <= self.limits.inspect_max_total)
        if keep:
            self.kept_bytes += len(data)
        self.attachments.append(
            ParsedAttachment(
                index=len(self.attachments) + 1,
                message_path=rec.path,
                filename=safe,
                raw_filename=raw_name,
                filename_flags=flags,
                declared_mime=part.get_content_type(),
                detected_type=detected,
                disposition=(part.get_content_disposition() or "").lower(),
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                note=note or err,
                content_flags=content_flags(data, detected),
                data=data if keep else b"",
            )
        )

    def _extract_from_bodies(self, rec: MessageRecord) -> None:
        for m in _URL_RE.findall(rec.text_body):
            self._add_url(m.rstrip(_TRAILING), "text", "", rec.path)
        if rec.html_source:
            extractor = _LinkExtractor()
            try:
                extractor.feed(rec.html_source)
                extractor.close()
            except Exception:
                self._warn("HTML body could not be fully tokenised; link extraction may be incomplete.", True)
            for url, source, anchor_parts in extractor.links:  # type: ignore[misc]
                self._add_url(url, source, "".join(anchor_parts), rec.path)
            rec.html_visible_text = re.sub(r"\n\s*\n+", "\n\n", "".join(extractor.text_parts)).strip()
            # URLs that are only visible as text inside HTML (not in an attribute)
            for m in _URL_RE.findall(rec.html_visible_text):
                self._add_url(m.rstrip(_TRAILING), "html:text", "", rec.path)
        for u in list(self.urls.values()):
            if u.host and _as_ip(u.host) is not None:
                self._add_ip(u.host, f"url:{u.index}")


# A message whose first lines are not headers (e.g. "From" alone, then ": address", or a header name with an invalid
# byte) is a known header-injection trick. Rather than refuse it, skip at most a few such lines when what follows is
# clearly a header block, and say so in a parsing note.
_HEADER_LINE = re.compile(rb"^[!-9;-~]+:")
_KNOWN_HEADERS = {b"from", b"to", b"cc", b"subject", b"date", b"message-id", b"received", b"return-path", b"reply-to",
                  b"sender", b"mime-version", b"content-type", b"dkim-signature", b"authentication-results"}
MAX_SKIPPED_LINES = 3
MAX_SKIPPED_BYTES = 2048


def _skip_broken_leading_lines(raw: bytes) -> tuple[bytes, list[bytes]] | None:
    lines = raw[:MAX_SKIPPED_BYTES + 65536].split(b"\n")
    for start in range(1, MAX_SKIPPED_LINES + 1):
        if start >= len(lines):
            return None
        skipped = lines[:start]
        if any(not line.strip(b"\r") for line in skipped):       # a blank line ends the header block: not this case
            return None
        if sum(len(line) + 1 for line in skipped) > MAX_SKIPPED_BYTES:
            return None
        if not _HEADER_LINE.match(lines[start]):
            continue
        names: set[bytes] = set()
        for line in lines[start:start + 60]:
            if not line.strip(b"\r"):
                break
            m = _HEADER_LINE.match(line)
            if m:
                names.add(m.group(0)[:-1].lower())
        if len(names & _KNOWN_HEADERS) >= 2:
            offset = sum(len(line) + 1 for line in skipped)
            return raw[offset:], [line.rstrip(b"\r") for line in skipped]
        return None
    return None


def _printable(line: bytes, limit: int = 80) -> str:
    text = "".join(ch if ch.isprintable() and ch not in "\u2028\u2029" else f"\\x{ord(ch):02x}" if ord(ch) < 256
                   else f"\\u{ord(ch):04x}" for ch in line.decode("utf-8", "replace"))
    text = text.replace("\ufffd", "\\ufffd")
    return '"' + text[:limit] + ("..." if len(text) > limit else "") + '"'


def parse_eml(raw: bytes, limits: Limits | None = None, keep_payloads: bool = False) -> ParsedMessage:
    """Parse an original .eml. Raises IngestError (safe to display) for rejected input."""
    limits = limits or Limits()
    if not raw:
        raise IngestError("The file is empty.")
    if len(raw) > limits.max_eml_bytes:
        mb = limits.max_eml_bytes / (1024 * 1024)
        raise IngestError(f"The file is larger than the {mb:.0f} MB limit and was not analysed.")
    return _Parser(raw, limits, keep_payloads).parse()
