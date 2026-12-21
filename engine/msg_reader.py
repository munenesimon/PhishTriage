"""Outlook .msg reader: converts an Outlook message file into RFC 822 (MIME) bytes for the normal parser.

A .msg is an OLE compound file holding MAPI properties (MS-OXMSG), not the message as it travelled. This reader:
* keeps the original transport headers (PR_TRANSPORT_MESSAGE_HEADERS) when Outlook saved them, so Received and
  Authentication-Results headers are analysed exactly as for an .eml;
* rebuilds the body from the plain-text, HTML and compressed-RTF properties, and the attachments from their data;
* unwraps embedded messages (a phishing email forwarded "as attachment") into message/rfc822 parts.

The result is a faithful conversion, not the original bytes, so DKIM signatures cannot be re-verified; the caller
records that. Everything is bounded: input size, OLE entries, bytes read, attachments, nesting and RTF output.
Built on olefile (BSD licence) only.
"""
from __future__ import annotations

import base64
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime, formataddr

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

MAX_ENTRIES = 20_000
MAX_READ = 64 * 1024 * 1024          # bytes read from streams in one file
MAX_ATTACHMENTS = 50                  # per message
MAX_DEPTH = 3                         # embedded messages inside embedded messages
MAX_RTF = 8 * 1024 * 1024
MAX_HEADER_TEXT = 1024 * 1024

# Property IDs (MS-OXPROPS)
PR_SUBJECT = 0x0037
PR_CLIENT_SUBMIT_TIME = 0x0039
PR_SENT_REPRESENTING_NAME = 0x0042
PR_SENT_REPRESENTING_EMAIL = 0x0065
PR_TRANSPORT_HEADERS = 0x007D
PR_SENDER_NAME = 0x0C1A
PR_SENDER_EMAIL = 0x0C1F
PR_SENDER_SMTP = 0x5D01
PR_DELIVERY_TIME = 0x0E06
PR_BODY = 0x1000
PR_RTF_COMPRESSED = 0x1009
PR_HTML = 0x1013
PR_INTERNET_MESSAGE_ID = 0x1035
PR_INTERNET_CPID = 0x3FDE
PR_MESSAGE_CODEPAGE = 0x3FFD
PR_DISPLAY_NAME = 0x3001
PR_EMAIL_ADDRESS = 0x3003
PR_SMTP_ADDRESS = 0x39FE
PR_RECIPIENT_TYPE = 0x0C15
PR_ATTACH_DATA = 0x3701
PR_ATTACH_FILENAME = 0x3704
PR_ATTACH_METHOD = 0x3705
PR_ATTACH_LONG_FILENAME = 0x3707
PR_ATTACH_MIME_TAG = 0x370E
PR_ATTACH_CONTENT_ID = 0x3712

PT_LONG, PT_BOOLEAN, PT_SYSTIME = 0x0003, 0x000B, 0x0040
PT_STRING8, PT_UNICODE, PT_BINARY, PT_OBJECT = 0x001E, 0x001F, 0x0102, 0x000D

# Headers rebuilt from the content; the originals describe a body that no longer exists in that form.
CONTENT_HEADERS = {"content-type", "content-transfer-encoding", "mime-version", "content-disposition", "content-id",
                   "content-description", "content-length"}


class MsgError(Exception):
    """The file is not a readable Outlook message. The text is safe to show."""


@dataclass
class MsgResult:
    raw: bytes
    notes: list[str] = field(default_factory=list)
    has_transport_headers: bool = False
    partial: bool = False


def is_ole(data: bytes) -> bool:
    return data[:8] == OLE_MAGIC


class _Budget:
    def __init__(self) -> None:
        self.read = 0
        self.notes: list[str] = []
        self.partial = False

    def note(self, text: str, partial: bool = False) -> None:
        if text not in self.notes and len(self.notes) < 30:
            self.notes.append(text)
        self.partial = self.partial or partial


class _Msg:
    """One message storage (the file itself, or an embedded message inside an attachment)."""

    def __init__(self, ole, prefix: list[str], budget: _Budget, header_size: int, depth: int) -> None:
        self.ole, self.prefix, self.budget, self.depth = ole, prefix, budget, depth
        self.fixed = _fixed_props(ole, prefix, header_size, budget)
        self.codepage = self._codepage()

    def _path(self, *parts: str) -> list[str]:
        return self.prefix + list(parts)

    def _codepage(self) -> str:
        for pid in (PR_INTERNET_CPID, PR_MESSAGE_CODEPAGE):
            cp = self.fixed.get((pid, PT_LONG))
            if isinstance(cp, int) and cp > 0:
                name = {65001: "utf-8", 1252: "cp1252", 20127: "ascii", 28591: "latin-1"}.get(cp, f"cp{cp}")
                try:
                    "".encode(name)
                    return name
                except LookupError:
                    pass
        return "cp1252"

    def stream(self, pid: int, ptype: int, limit: int = MAX_READ) -> bytes | None:
        path = self._path(f"__substg1.0_{pid:04X}{ptype:04X}")
        if not self.ole.exists("/".join(path)):
            return None
        size = self.ole.get_size("/".join(path))
        room = MAX_READ - self.budget.read
        if size > min(limit, room):
            self.budget.note(f"A property of the message is larger than the read limit and was skipped "
                             f"(0x{pid:04X}).", partial=True)
            return None
        data = self.ole.openstream(path).read(size)
        self.budget.read += len(data)
        return data

    def text(self, pid: int, limit: int = MAX_READ) -> str | None:
        raw = self.stream(pid, PT_UNICODE, limit)
        if raw is not None:
            return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
        raw = self.stream(pid, PT_STRING8, limit)
        if raw is not None:
            return raw.decode(self.codepage, errors="replace").rstrip("\x00")
        return None

    def binary(self, pid: int, limit: int = MAX_READ) -> bytes | None:
        return self.stream(pid, PT_BINARY, limit)

    def substorages(self, kind: str) -> list[str]:
        """Names of __attach_version1.0_#n or __recip_version1.0_#n directly under this message."""
        depth = len(self.prefix)
        names = set()
        for entry in self.ole.listdir(streams=True, storages=True):
            if len(entry) > depth and entry[:depth] == self.prefix and entry[depth].startswith(kind):
                names.add(entry[depth])
        return sorted(names)


def _fixed_props(ole, prefix: list[str], header_size: int, budget: _Budget) -> dict[tuple[int, int], object]:
    """Fixed-length properties from __properties_version1.0 (16-byte entries after a header)."""
    path = prefix + ["__properties_version1.0"]
    out: dict[tuple[int, int], object] = {}
    if not ole.exists("/".join(path)):
        return out
    size = ole.get_size("/".join(path))
    if size > 1024 * 1024:
        budget.note("The message's property table is unusually large; it was not read.", partial=True)
        return out
    data = ole.openstream(path).read(size)
    budget.read += len(data)
    for off in range(header_size, len(data) - 15, 16):
        tag, _flags = struct.unpack_from("<II", data, off)
        ptype, pid = tag & 0xFFFF, tag >> 16
        val = data[off + 8:off + 16]
        if ptype == PT_LONG:
            out[(pid, ptype)] = struct.unpack_from("<i", val)[0]
        elif ptype == PT_BOOLEAN:
            out[(pid, ptype)] = bool(val[0])
        elif ptype == PT_SYSTIME:
            out[(pid, ptype)] = struct.unpack_from("<q", val)[0]
    return out


def _filetime(value: object) -> datetime | None:
    if not isinstance(value, int) or value <= 0:
        return None
    try:
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


# --------------------------------------------------------------------------------------------- compressed RTF
_RTF_PREBUF = (b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript "
               b"\\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par "
               b"\\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx")


def decompress_rtf(data: bytes, limit: int = MAX_RTF) -> bytes:
    """MS-OXRTFCP 'LZFu' decompression (or the uncompressed 'MELA' form). Bounded by limit."""
    if len(data) < 16:
        raise MsgError("compressed RTF header is too short")
    _comp_size, raw_size, magic, _crc = struct.unpack_from("<IIII", data, 0)
    body = data[16:]
    if magic == 0x414C454D:                                  # MELA: stored uncompressed
        return body[:min(raw_size, limit)]
    if magic != 0x75465A4C:                                  # LZFu
        raise MsgError("unknown compressed RTF format")
    dictionary = bytearray(4096)
    dictionary[:len(_RTF_PREBUF)] = _RTF_PREBUF
    write = len(_RTF_PREBUF)
    out = bytearray()
    cap = min(raw_size, limit) if raw_size else limit
    i = 0
    while i < len(body) and len(out) < cap:
        control = body[i]
        i += 1
        for bit in range(8):
            if i >= len(body) or len(out) >= cap:
                break
            if control & (1 << bit):
                if i + 1 >= len(body):
                    return bytes(out)
                ref = (body[i] << 8) | body[i + 1]
                i += 2
                offset, length = ref >> 4, (ref & 0xF) + 2
                if offset == write:                          # end marker
                    return bytes(out)
                for k in range(length):
                    b = dictionary[(offset + k) % 4096]
                    out.append(b)
                    dictionary[write] = b
                    write = (write + 1) % 4096
            else:
                b = body[i]
                i += 1
                out.append(b)
                dictionary[write] = b
                write = (write + 1) % 4096
    return bytes(out[:cap])


_RTF_TOKEN = re.compile(rb"\\([a-zA-Z]+)(-?\d+)? ?|\\'([0-9a-fA-F]{2})|\\(.)|([{}])|([^\\{}]+)", re.S)


def rtf_to_html_or_text(rtf: bytes) -> tuple[str, str]:
    """Return ('html', html) for RTF that encapsulates HTML (\\fromhtml1), else ('text', plain text).

    A small, bounded tokenizer: it keeps text and \\htmltag groups, skips control groups such as font tables and
    pictures, and honours \\htmlrtf on/off. It never executes or embeds anything."""
    is_html = b"\\fromhtml1" in rtf[:2048]
    out: list[str] = []
    stack: list[tuple[bool, bool]] = []                     # (skip, in_htmltag)
    skip = in_tag = htmlrtf = False
    skip_groups = {b"fonttbl", b"colortbl", b"stylesheet", b"info", b"pict", b"object", b"header", b"footer",
                   b"listtable", b"listoverridetable", b"rsidtbl", b"generator", b"xmlnstbl", b"themedata",
                   b"datastore", b"latentstyles", b"mmathPr"}
    pending_destination = False
    for m in _RTF_TOKEN.finditer(rtf):
        word, num, hexbyte, sym, brace, text = m.groups()
        if brace == b"{":
            stack.append((skip, in_tag))
            pending_destination = False
            if len(stack) > 200:
                break
            continue
        if brace == b"}":
            skip, in_tag = stack.pop() if stack else (False, False)
            continue
        if sym is not None:
            if sym == b"*":
                pending_destination = True
            elif not skip and not (htmlrtf and not in_tag):
                out.append({b"\\": "\\", b"{": "{", b"}": "}", b"~": "\u00a0", b"-": "", b"_": "-"}.get(sym, ""))
            continue
        if word is not None:
            if word == b"htmltag":
                in_tag, skip = True, False
            elif word == b"htmlrtf":
                htmlrtf = num != b"0"
            elif word in skip_groups or (pending_destination and word not in (b"htmltag", b"mhtmltag")):
                skip = True
            elif not skip and not (htmlrtf and not in_tag):
                if word in (b"par", b"line") and not is_html:
                    out.append("\n")
                elif word == b"tab":
                    out.append("\t")
                elif word == b"u" and num:
                    try:
                        out.append(chr(int(num) % 0x110000))
                    except ValueError:
                        pass
            pending_destination = False
            continue
        if hexbyte is not None:
            if not skip and not (htmlrtf and not in_tag):
                out.append(bytes([int(hexbyte, 16)]).decode("cp1252", errors="replace"))
            continue
        if text is not None and not skip and not (htmlrtf and not in_tag):
            out.append(text.replace(b"\r", b"").replace(b"\n", b"").decode("cp1252", errors="replace"))
    result = "".join(out)
    return ("html", result) if is_html else ("text", result.strip())


# --------------------------------------------------------------------------------------------- conversion
def _fold_headers(text: str) -> list[str]:
    """Split a transport-header block into header lines (continuation lines kept with their header)."""
    lines: list[str] = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not line:
            if lines:
                break                                       # end of the header block
            continue
        if line[0] in " \t" and lines:
            lines[-1] += "\r\n" + line
        elif ":" in line:
            lines.append(line)
    return lines


def _addr(name: str | None, email: str | None) -> str:
    email = (email or "").strip()
    name = (name or "").strip()
    if not email:
        return name
    return formataddr((name, email)) if name and name != email else email


def _recipients(m: _Msg) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {1: [], 2: [], 3: []}
    for name in m.substorages("__recip_version1.0_#")[:500]:
        r = _Msg(m.ole, m.prefix + [name], m.budget, 8, m.depth)
        email = r.text(PR_SMTP_ADDRESS, 4096) or r.text(PR_EMAIL_ADDRESS, 4096)
        kind = r.fixed.get((PR_RECIPIENT_TYPE, PT_LONG), 1)
        out.setdefault(kind if kind in (1, 2, 3) else 1, []).append(_addr(r.text(PR_DISPLAY_NAME, 4096), email))
    return out


def _synth_headers(m: _Msg) -> list[str]:
    """Headers for a message Outlook saved without its transport headers (a draft, a sent item, some exports)."""
    h: list[str] = []
    sender = _addr(m.text(PR_SENT_REPRESENTING_NAME, 4096) or m.text(PR_SENDER_NAME, 4096),
                   m.text(PR_SENDER_SMTP, 4096) or m.text(PR_SENT_REPRESENTING_EMAIL, 4096) or m.text(PR_SENDER_EMAIL, 4096))
    if sender:
        h.append(f"From: {sender}")
    rec = _recipients(m)
    for kind, label in ((1, "To"), (2, "Cc")):
        if rec.get(kind):
            h.append(f"{label}: " + ", ".join(rec[kind]))
    subject = m.text(PR_SUBJECT, 64 * 1024)
    if subject is not None:
        h.append("Subject: " + subject.replace("\r", " ").replace("\n", " "))
    when = _filetime(m.fixed.get((PR_CLIENT_SUBMIT_TIME, PT_SYSTIME))) or _filetime(m.fixed.get((PR_DELIVERY_TIME, PT_SYSTIME)))
    if when:
        h.append("Date: " + format_datetime(when))
    mid = m.text(PR_INTERNET_MESSAGE_ID, 4096)
    if mid:
        h.append("Message-ID: " + mid.strip())
    return h


def _safe_filename(name: str) -> str:
    return name.replace("\\", "_").replace("\r", " ").replace("\n", " ").replace('"', "'")[:255]


def _b64(data: bytes) -> str:
    enc = base64.b64encode(data).decode("ascii")
    return "\r\n".join(enc[i:i + 76] for i in range(0, len(enc), 76))


def _build(m: _Msg) -> tuple[bytes, bool]:
    """MIME bytes for one message storage; returns (bytes, had_transport_headers)."""
    transport = m.text(PR_TRANSPORT_HEADERS, MAX_HEADER_TEXT)
    header_lines = [ln for ln in _fold_headers(transport or "")
                    if ln.split(":", 1)[0].strip().lower() not in CONTENT_HEADERS]
    had_transport = bool(header_lines)
    if not had_transport:
        header_lines = _synth_headers(m)

    plain = m.text(PR_BODY)
    html_raw = m.binary(PR_HTML)
    html = None
    if html_raw is not None:
        html = html_raw.decode(m.codepage if m.codepage != "cp1252" else "utf-8", errors="replace")
    else:
        html = m.text(PR_HTML)
    if html is None:
        rtf_c = m.binary(PR_RTF_COMPRESSED)
        if rtf_c:
            try:
                kind, value = rtf_to_html_or_text(decompress_rtf(rtf_c))
                if kind == "html" and value.strip():
                    html = value
                elif plain is None and value:
                    plain = value
            except (MsgError, struct.error, IndexError):
                m.budget.note("The message's rich-text (RTF) body could not be decoded.", partial=False)

    boundary_n = [0]

    def boundary() -> str:
        boundary_n[0] += 1
        return f"==PhishTriage-msg-{m.depth}-{boundary_n[0]}=="

    def text_part(subtype: str, text: str) -> str:
        body = _b64(text.encode("utf-8"))
        return (f"Content-Type: text/{subtype}; charset=\"utf-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{body}\r\n")

    parts: list[str] = []
    if plain is not None and html is not None:
        b = boundary()
        parts.append(f"Content-Type: multipart/alternative; boundary=\"{b}\"\r\n\r\n--{b}\r\n" + text_part("plain", plain)
                     + f"--{b}\r\n" + text_part("html", html) + f"--{b}--\r\n")
    elif html is not None:
        parts.append(text_part("html", html))
    else:
        parts.append(text_part("plain", plain or ""))

    attach_names = m.substorages("__attach_version1.0_#")
    if len(attach_names) > MAX_ATTACHMENTS:
        m.budget.note(f"The message has {len(attach_names)} attachments; only the first {MAX_ATTACHMENTS} were "
                      "converted.", partial=True)
    for name in attach_names[:MAX_ATTACHMENTS]:
        a = _Msg(m.ole, m.prefix + [name], m.budget, 8, m.depth)
        method = a.fixed.get((PR_ATTACH_METHOD, PT_LONG), 1)
        fname = _safe_filename(a.text(PR_ATTACH_LONG_FILENAME, 4096) or a.text(PR_ATTACH_FILENAME, 4096)
                               or a.text(PR_DISPLAY_NAME, 4096) or "attachment")
        if method == 5:                                     # embedded message
            if m.depth + 1 > MAX_DEPTH:
                m.budget.note(f"An attached message nested deeper than {MAX_DEPTH} levels was not converted.", partial=True)
                continue
            inner = _Msg(m.ole, m.prefix + [name, "__substg1.0_3701000D"], m.budget, 24, m.depth + 1)
            inner_bytes, _ = _build(inner)
            parts.append(f"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"{fname}.eml\""
                         f"\r\n\r\n{inner_bytes.decode('utf-8', errors='surrogateescape')}\r\n")
            continue
        data = a.binary(PR_ATTACH_DATA)
        if data is None:
            what = {2: "a link to a file", 3: "a link to a file", 4: "a link to a file", 6: "an embedded OLE object"}.get(method, "no data")
            m.budget.note(f"Attachment '{fname}' is {what} and has no content in the file; it was listed but not "
                          "included.", partial=method == 6)
            data = b""
        mime = (a.text(PR_ATTACH_MIME_TAG, 256) or "application/octet-stream").strip()
        if not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", mime):
            mime = "application/octet-stream"
        cid = a.text(PR_ATTACH_CONTENT_ID, 512)
        extra = f"Content-ID: <{cid.strip('<> ')}>\r\n" if cid else ""
        parts.append(f"Content-Type: {mime}; name=\"{fname}\"\r\nContent-Disposition: attachment; filename=\"{fname}\"\r\n"
                     f"{extra}Content-Transfer-Encoding: base64\r\n\r\n{_b64(data)}\r\n")

    if len(parts) == 1:
        body_block = parts[0]
    else:
        b = boundary()
        body_block = f"Content-Type: multipart/mixed; boundary=\"{b}\"\r\n\r\n" + "".join(
            f"--{b}\r\n{p}" for p in parts) + f"--{b}--\r\n"
    head = "\r\n".join(header_lines)
    out = (head + "\r\n" if head else "") + "MIME-Version: 1.0\r\n" + body_block
    return out.encode("utf-8", errors="surrogateescape"), had_transport


def convert_msg(data: bytes) -> MsgResult:
    """Convert an Outlook .msg file to MIME bytes. Raises MsgError for files that are not readable messages."""
    try:
        import olefile
    except ImportError as exc:                              # pragma: no cover - listed in requirements
        raise MsgError("Reading Outlook .msg files needs the 'olefile' package (pip install olefile).") from exc
    if not is_ole(data):
        raise MsgError("This is not an Outlook .msg file.")
    try:
        ole = olefile.OleFileIO(data)
    except Exception as exc:                                # olefile raises several types for damaged input
        raise MsgError(f"The Outlook file is damaged and could not be opened ({type(exc).__name__}).") from exc
    try:
        entries = ole.listdir(streams=True, storages=True)
        if len(entries) > MAX_ENTRIES:
            raise MsgError(f"The Outlook file has more than {MAX_ENTRIES} internal entries and was not read.")
        if not any(e == ["__properties_version1.0"] for e in entries) or not any(e[0].startswith("__substg1.0_") for e in entries):
            raise MsgError("This is an OLE file, but not an Outlook message (it may be an old Office document).")
        budget = _Budget()
        raw, had = _build(_Msg(ole, [], budget, 32, 0))
    except MsgError:
        raise
    except Exception as exc:
        raise MsgError(f"The Outlook file could not be read ({type(exc).__name__}).") from exc
    finally:
        ole.close()
    notes = list(budget.notes)
    if not had:
        notes.insert(0, "Outlook did not keep this message's original headers (it may be a draft, a sent item or an "
                        "export without them). Headers were rebuilt from the message properties, so there is no "
                        "Received chain or authentication result to check.")
    return MsgResult(raw=raw, notes=notes, has_transport_headers=had, partial=budget.partial)


MAX_CONVERTED = 60 * 1024 * 1024


def convert_msg_isolated(data: bytes, cmd: list[str] | None = None) -> MsgResult:
    """convert_msg in the locked-down worker (engine/sandbox.py): olefile never parses the upload in this process.
    Raises MsgError with a message that is safe to show."""
    import base64
    import binascii
    from engine.sandbox import run_worker
    run = run_worker("msg", {}, data, timeout=60, memory_bytes=1_500_000_000, cmd=cmd, max_output=100_000_000)
    if run.status != "ok":
        raise MsgError("The Outlook file could not be opened safely: " + run.note)
    out = run.output if isinstance(run.output, dict) else {}
    if isinstance(out.get("error"), str):
        raise MsgError(out["error"][:300])
    try:
        raw = base64.b64decode(str(out.get("raw_b64", "")), validate=True)
    except (binascii.Error, ValueError):
        raise MsgError("The Outlook file could not be converted (unreadable result).") from None
    if not raw or len(raw) > MAX_CONVERTED:
        raise MsgError("The Outlook file could not be converted (empty or oversized result).")
    notes = [str(n)[:300] for n in out.get("notes", [])[:20]] if isinstance(out.get("notes"), list) else []
    return MsgResult(raw, notes, out.get("has_transport_headers") is True, out.get("partial") is True)
