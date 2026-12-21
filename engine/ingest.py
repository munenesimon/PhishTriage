"""Turns whatever the analyst provides into one or more RFC 822 messages for the parser.

Supported: .eml (original bytes), Outlook .msg (converted, see msg_reader), Apple Mail .emlx (original bytes inside a
small wrapper), mbox mailboxes (many messages, analysed as a batch) and raw source pasted from a mail client's
"show original" view. The format is decided from the content, not the file name.

Each message carries a `source` record that the report shows, because the format changes what can be verified:
* fidelity "original": the exact bytes that travelled (DKIM can be re-checked);
* fidelity "converted": rebuilt from Outlook properties (headers kept when Outlook saved them, DKIM cannot be
  re-checked);
* fidelity "pasted": text copied from a screen (line endings and encoding may have changed, so DKIM is not re-checked).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from engine.email_parser import IngestError, Limits
from engine.msg_reader import MsgError, convert_msg_isolated, is_ole

FORMAT_LABELS = {"eml": "Email file (.eml)", "msg": "Outlook message (.msg)", "emlx": "Apple Mail message (.emlx)",
                 "mbox": "Mailbox (mbox)", "pasted": "Pasted message source"}
UPLOAD_TYPES = ["eml", "msg", "emlx", "mbox", "mbx", "txt"]

MAX_BATCH = 200                       # messages analysed from one mailbox
MAX_MAILBOX_BYTES = 200 * 1024 * 1024
MAX_PASTE_CHARS = 5_000_000

_HEADER_LINE = re.compile(rb"^[!-9;-~]+:[ \t]?", re.M)        # a header name: printable chars except ':' and space
_MBOX_FROM = re.compile(rb"^From [^\r\n]*\r?$", re.M)
_EMLX_HEAD = re.compile(rb"^\s*(\d{1,10})[ \t]*\r?\n")


@dataclass
class SourceMessage:
    raw: bytes
    label: str                                    # shown in History and the batch table
    source: dict[str, Any] = field(default_factory=dict)


@dataclass
class Unpacked:
    format: str
    messages: list[SourceMessage]
    skipped: list[tuple[str, str]] = field(default_factory=list)    # (label, reason)
    notes: list[str] = field(default_factory=list)


def _size(n: int) -> str:
    return f"{n // (1024 * 1024)} MB" if n >= 1024 * 1024 else f"{max(1, n // 1024)} KB"


def _looks_like_headers(data: bytes) -> bool:
    head = data.lstrip()[:4096]
    first = head.split(b"\n", 1)[0]
    return bool(_HEADER_LINE.match(first)) and len(_HEADER_LINE.findall(head)) >= 2


def detect_format(data: bytes, filename: str = "") -> str:
    """'msg', 'emlx', 'mbox' or 'eml', from the content (the file name only breaks ties)."""
    if is_ole(data):
        return "msg"
    body = data[3:] if data.startswith(b"\xef\xbb\xbf") else data
    m = _EMLX_HEAD.match(body[:32])
    if m and int(m.group(1)) <= len(body) - m.end() and _looks_like_headers(body[m.end():m.end() + 4096]):
        return "emlx"
    if body.startswith(b"From ") and b"\n" in body[:1024]:
        return "mbox"
    return "eml"


def _source(fmt: str, fidelity: str, container: str, container_sha256: str, notes: list[str] | None = None,
            index: int | None = None, total: int | None = None) -> dict[str, Any]:
    src: dict[str, Any] = {"format": fmt, "label": FORMAT_LABELS[fmt], "fidelity": fidelity, "container": container,
                           "container_sha256": container_sha256, "notes": list(notes or [])}
    if index is not None:
        src.update(index=index, total=total)
    return src


def _split_mbox(data: bytes) -> list[bytes]:
    """Split on 'From ' separator lines at the start of the file or after a blank line; undo >From quoting."""
    # A separator must start the file or follow an empty line ("\n\n" or "\n\r\n"); a plain line ending is not enough.
    starts = [m.start() for m in _MBOX_FROM.finditer(data)
              if m.start() == 0 or data[:m.start()].endswith((b"\n\n", b"\n\r\n"))]
    out = []
    for i, s in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(data)
        chunk = data[s:end]
        nl = chunk.find(b"\n")
        msg = chunk[nl + 1:] if nl >= 0 else b""
        msg = re.sub(rb"(?m)^>(>*From )", rb"\1", msg)          # mboxrd/mboxo quoting of body lines
        out.append(msg.rstrip(b"\r\n") + b"\n")
    return out


def unpack(data: bytes, filename: str, limits: Limits | None = None) -> Unpacked:
    """Unpack an uploaded file into messages. Raises IngestError (safe to show) when nothing can be analysed."""
    limits = limits or Limits()
    if not data:
        raise IngestError("The file is empty.")
    fmt = detect_format(data, filename)
    sha = hashlib.sha256(data).hexdigest()
    name = filename or "upload"

    if fmt == "msg":
        if len(data) > limits.max_eml_bytes:
            raise IngestError(f"The Outlook file is larger than the {limits.max_eml_bytes // (1024 * 1024)} MB limit.")
        try:
            res = convert_msg_isolated(data)           # parsed in the locked-down worker
        except MsgError as exc:
            raise IngestError(str(exc)) from exc
        notes = ["Converted from Outlook's own format: this is not the exact message that travelled, so DKIM "
                 "signatures cannot be re-verified."] + res.notes
        return Unpacked(fmt, [SourceMessage(res.raw, name, _source(fmt, "converted", name, sha, notes))])

    if fmt == "emlx":
        body = data[3:] if data.startswith(b"\xef\xbb\xbf") else data
        m = _EMLX_HEAD.match(body)
        raw = body[m.end():m.end() + int(m.group(1))]
        return Unpacked(fmt, [SourceMessage(raw, name, _source(fmt, "original", name, sha,
                                                               ["Apple Mail wrapper removed; message bytes unchanged."]))])

    if fmt == "mbox":
        if len(data) > MAX_MAILBOX_BYTES:
            raise IngestError(f"The mailbox is larger than the {MAX_MAILBOX_BYTES // (1024 * 1024)} MB limit. Split it "
                              "or export fewer messages.")
        chunks = _split_mbox(data)
        if not chunks:
            raise IngestError("No messages were found in the mailbox.")
        out = Unpacked(fmt, [])
        if len(chunks) > MAX_BATCH:
            out.notes.append(f"The mailbox holds {len(chunks)} messages; only the first {MAX_BATCH} were analysed.")
        total = min(len(chunks), MAX_BATCH)
        for i, raw in enumerate(chunks[:MAX_BATCH], 1):
            label = f"{name} #{i}"
            if len(raw) > limits.max_eml_bytes:
                out.skipped.append((label, f"larger than the {_size(limits.max_eml_bytes)} message limit"))
                continue
            if not _looks_like_headers(raw):
                out.skipped.append((label, "no email headers found"))
                continue
            out.messages.append(SourceMessage(raw, label, _source(fmt, "original", name, sha, index=i, total=total)))
        if not out.messages:
            raise IngestError("None of the messages in the mailbox could be analysed.")
        return out

    return Unpacked("eml", [SourceMessage(data, name, _source("eml", "original", name, sha))])


def from_paste(text: str) -> Unpacked:
    """Raw message source pasted as text (for example Gmail's 'Show original' or Outlook's 'View message source')."""
    if len(text) > MAX_PASTE_CHARS:
        raise IngestError("The pasted text is too long. Save the message as a file and upload it instead.")
    cleaned = text.lstrip("\ufeff").lstrip()
    if cleaned.startswith("Original Message") or cleaned.startswith("Message ID"):
        raise IngestError("This looks like Gmail's summary table. Use 'Download original' or copy the text below the "
                          "table, starting at the first header line.")
    raw = cleaned.encode("utf-8")
    if raw.startswith(b"From ") and not _HEADER_LINE.match(raw):
        raw = raw.split(b"\n", 1)[1] if b"\n" in raw else b""
    if not _looks_like_headers(raw):
        raise IngestError("The pasted text does not start with email headers (lines like 'Received:' or 'From:'). "
                          "Paste the full original source, headers first.")
    sha = hashlib.sha256(raw).hexdigest()
    notes = ["Pasted as text: line endings or encoding may have changed, so DKIM signatures are not re-verified."]
    return Unpacked("pasted", [SourceMessage(raw, "pasted message", _source("pasted", "pasted", "pasted text", sha, notes))])
