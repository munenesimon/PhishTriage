"""Bounded, dependency-free PDF reader for the isolated attachment inspector.

What it does, entirely in memory and without rendering:
* collects every object (including those packed in object streams), tolerating broken cross-reference tables;
* decodes content streams (Flate, ASCIIHex, ASCII85, RunLength) with per-stream and total output limits;
* interprets page and form content to extract text and spot text a reader would not see:
  invisible render mode, white text on a page with no background, tiny or squeezed text, text placed outside the
  visible page, and text in layers that are switched off;
* records active-content features (JavaScript, launch/submit actions, XFA, embedded files, obfuscated names).

What it deliberately does not do: run JavaScript, render pages, decrypt encrypted files, follow links, or decide
whether white text sits on a dark image (a page that paints a background before white text is not flagged).
Every loop is bounded by counts and by a cooperative deadline; any failure yields a partial result with a note.
"""
from __future__ import annotations

import hashlib
import math
import re
import time
import zlib
from typing import Any, NamedTuple

# ----------------------------------------------------------------------------------------------- limits
MAX_OBJECTS = 20_000
MAX_OBJSTM = 500
MAX_STREAM_OUT = 8_000_000          # decoded bytes per stream
MAX_DECODED_TOTAL = 48_000_000      # decoded bytes per file
MAX_PAGES = 300
MAX_OPS = 400_000                   # content-stream operators per file
MAX_XOBJ_DEPTH = 4
MAX_FORM_CALLS = 5_000              # forms drawn per file (stops exponential fan-out through nested forms)
MAX_NESTING = 64                    # arrays/dicts inside each other
MAX_TEXT = 512_000                  # characters of extracted text kept for indicator scanning
MAX_HIDDEN = 30
MAX_HIDDEN_TEXT = 300
MAX_CMAP_ENTRIES = 70_000
MAX_JS = 200_000

TINY_PT = 1.0                       # effective font size at or below this is unreadable
SQUEEZE_PCT = 5.0                   # horizontal scaling below this percent is unreadable
WHITE = 0.95                        # colour components at or above this count as white
OCR_IMAGE_SHARE = 0.5               # an image covering half the page makes invisible text an OCR layer


class Ref(NamedTuple):
    num: int
    gen: int


class Name(str):
    """A PDF name (already #-unescaped)."""


class PdfError(Exception):
    pass


class Budget:
    def __init__(self, deadline: float | None) -> None:
        self.deadline = deadline
        self.decoded = 0
        self.ops = 0
        self.form_calls = 0
        self.notes: list[str] = []
        self.partial = False

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < 20:
            self.notes.append(text)

    def expired(self) -> bool:
        if self.deadline is not None and time.monotonic() > self.deadline:
            self.partial = True
            self.note("The PDF time budget was reached; the rest of the document was not examined.")
            return True
        return False


# ----------------------------------------------------------------------------------------------- lexer
WS = b" \t\r\n\x0c\x00"
DELIM = b"()<>[]{}/%"
_WS_RE = re.compile(rb"(?:[ \t\r\n\x0c\x00]+|%[^\r\n]*)+")
_NUM_RE = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)")
_REGULAR_RE = re.compile(rb"[^ \t\r\n\x0c\x00()<>\[\]{}/%]+")
_REF_RE = re.compile(rb"[ \t\r\n\x0c\x00]+(\d{1,5})[ \t\r\n\x0c\x00]+R(?=[ \t\r\n\x0c\x00()<>\[\]{}/%]|$)")
_ESC = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"(": b"(", b")": b")", b"\\": b"\\"}


class Lexer:
    """Tokenises PDF syntax from a bytes buffer. Used for objects and for content streams."""

    def __init__(self, buf: bytes, pos: int = 0) -> None:
        self.buf, self.pos, self.n = buf, pos, len(buf)
        self.escaped_names = 0

    def skip_ws(self) -> None:
        m = _WS_RE.match(self.buf, self.pos)
        if m:
            self.pos = m.end()

    def literal_string(self) -> bytes:
        buf, i, depth, out = self.buf, self.pos + 1, 1, bytearray()
        while i < self.n:
            c = buf[i]
            if c == 0x5C:                                         # backslash
                i += 1
                if i >= self.n:
                    break
                ch = buf[i:i + 1]
                if ch in _ESC:
                    out += _ESC[ch]
                    i += 1
                elif ch in b"01234567":
                    j = i
                    while j < min(i + 3, self.n) and buf[j:j + 1] in b"01234567":
                        j += 1
                    out.append(int(buf[i:j], 8) & 0xFF)
                    i = j
                elif ch == b"\r":
                    i += 2 if buf[i + 1:i + 2] == b"\n" else 1
                elif ch == b"\n":
                    i += 1
                else:
                    out += ch
                    i += 1
                continue
            if c == 0x28:
                depth += 1
            elif c == 0x29:
                depth -= 1
                if depth == 0:
                    self.pos = i + 1
                    return bytes(out)
            out.append(c)
            i += 1
        self.pos = self.n
        return bytes(out)

    def hex_string(self) -> bytes:
        end = self.buf.find(b">", self.pos + 1)
        end = self.n if end < 0 else end
        digits = re.sub(rb"[^0-9A-Fa-f]", b"", self.buf[self.pos + 1:end])
        self.pos = end + 1
        if len(digits) % 2:
            digits += b"0"
        return bytes.fromhex(digits.decode("ascii"))

    def name(self) -> Name:
        m = _REGULAR_RE.match(self.buf, self.pos + 1)
        raw = m.group(0) if m else b""
        self.pos = (m.end() if m else self.pos + 1)
        if b"#" in raw:
            def unhex(mm: re.Match) -> bytes:
                return bytes([int(mm.group(1), 16)])
            decoded = re.sub(rb"#([0-9A-Fa-f]{2})", unhex, raw)
            if re.search(rb"#(?:[46][1-9A-Fa-f]|[57][0-9Aa])", raw):    # a letter written as #xx: obfuscation
                self.escaped_names += 1
            raw = decoded
        return Name(raw.decode("latin-1"))

    def token(self) -> Any:
        """Next token: a value, or ('op', b'...') for keywords/operators, or ('delim', b'[') etc. None at end."""
        self.skip_ws()
        if self.pos >= self.n:
            return None
        c = self.buf[self.pos:self.pos + 1]
        if c == b"(":
            return self.literal_string()
        if c == b"<":
            if self.buf[self.pos + 1:self.pos + 2] == b"<":
                self.pos += 2
                return ("delim", b"<<")
            return self.hex_string()
        if c == b">":
            if self.buf[self.pos + 1:self.pos + 2] == b">":
                self.pos += 2
                return ("delim", b">>")
            self.pos += 1
            return ("op", b">")
        if c in (b"[", b"]", b"{", b"}"):
            self.pos += 1
            return ("delim", c)
        if c == b"/":
            return self.name()
        m = _NUM_RE.match(self.buf, self.pos)
        if m and (m.end() >= self.n or self.buf[m.end():m.end() + 1] in WS + DELIM):
            self.pos = m.end()
            s = m.group(0)
            try:
                return float(s) if b"." in s else int(s)
            except ValueError:
                return 0
        m = _REGULAR_RE.match(self.buf, self.pos)
        if not m:
            self.pos += 1
            return ("op", c)
        self.pos = m.end()
        word = m.group(0)
        if word == b"true":
            return True
        if word == b"false":
            return False
        if word == b"null":
            return ("null",)
        return ("op", word)

    def value(self, depth: int = 0) -> Any:
        """Parse one complete object (with indirect references resolved to Ref)."""
        if depth > MAX_NESTING:
            raise PdfError("nesting too deep")
        tok = self.token()
        return self._from_token(tok, depth)

    def _from_token(self, tok: Any, depth: int) -> Any:
        if isinstance(tok, tuple):
            if tok == ("null",):
                return None
            kind, v = tok if len(tok) == 2 else (tok[0], b"")
            if kind == "delim" and v == b"[":
                arr = []
                while True:
                    self.skip_ws()
                    if self.pos >= self.n:
                        return arr
                    if self.buf[self.pos:self.pos + 1] == b"]":
                        self.pos += 1
                        return arr
                    item = self.value(depth + 1)
                    arr.append(self._maybe_ref(item))
                    if len(arr) > 100_000:
                        raise PdfError("array too long")
            if kind == "delim" and v == b"<<":
                d: dict[str, Any] = {}
                while True:
                    self.skip_ws()
                    if self.pos >= self.n:
                        return d
                    if self.buf[self.pos:self.pos + 2] == b">>":
                        self.pos += 2
                        return d
                    key = self.token()
                    if not isinstance(key, Name):
                        if key is None:
                            return d
                        continue                                 # malformed entry: skip it
                    d[str(key)] = self._maybe_ref(self.value(depth + 1))
                    if len(d) > 10_000:
                        raise PdfError("dictionary too large")
            return tok                                           # stray operator
        return self._maybe_ref(tok)

    def _maybe_ref(self, item: Any) -> Any:
        """After an integer, '<gen> R' makes an indirect reference."""
        if isinstance(item, int) and not isinstance(item, bool):
            m = _REF_RE.match(self.buf, self.pos)
            if m:
                self.pos = m.end()
                return Ref(item, int(m.group(1)))
        return item


# ----------------------------------------------------------------------------------------------- filters
def _flate(data: bytes, limit: int) -> tuple[bytes, bool]:
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(data, limit)
            return out, bool(d.unconsumed_tail)
        except zlib.error:
            continue
    # Damaged stream: keep what decompresses before the damage.
    d = zlib.decompressobj()
    out = bytearray()
    for i in range(0, len(data), 1024):
        try:
            out += d.decompress(data[i:i + 1024], max(1, limit - len(out)))
        except zlib.error:
            break
        if len(out) >= limit:
            return bytes(out), True
    return bytes(out), False


def _ascii85(data: bytes) -> bytes:
    data = re.sub(rb"\s", b"", data)
    if data.startswith(b"<~"):
        data = data[2:]
    end = data.find(b"~>")
    data = data[:end] if end >= 0 else data
    out, group = bytearray(), []
    for ch in data:
        if ch == ord("z") and not group:
            out += b"\0\0\0\0"
            continue
        if not 33 <= ch <= 117:
            continue
        group.append(ch - 33)
        if len(group) == 5:
            v = 0
            for x in group:
                v = v * 85 + x
            out += (v & 0xFFFFFFFF).to_bytes(4, "big")
            group = []
    if group:
        n = len(group)
        group += [84] * (5 - n)
        v = 0
        for x in group:
            v = v * 85 + x
        out += (v & 0xFFFFFFFF).to_bytes(4, "big")[: n - 1]
    return bytes(out)


def _run_length(data: bytes, limit: int) -> bytes:
    out, i = bytearray(), 0
    while i < len(data) and len(out) < limit:
        n = data[i]
        if n == 128:
            break
        if n < 128:
            out += data[i + 1:i + 2 + n]
            i += n + 2
        else:
            out += data[i + 1:i + 2] * (257 - n)
            i += 2
    return bytes(out[:limit])


def _png_unpredict(data: bytes, columns: int, colors: int, bpc: int) -> bytes:
    bpp = max(1, colors * bpc // 8)
    row_len = (columns * colors * bpc + 7) // 8
    out, prev, i = bytearray(), bytearray(row_len), 0
    while i + row_len < len(data) + 1 and i < len(data):
        ft, row = data[i], bytearray(data[i + 1:i + 1 + row_len])
        row += bytes(row_len - len(row))
        for x in range(row_len):
            left = row[x - bpp] if x >= bpp else 0
            up, ul = prev[x], (prev[x - bpp] if x >= bpp else 0)
            if ft == 1:
                row[x] = (row[x] + left) & 0xFF
            elif ft == 2:
                row[x] = (row[x] + up) & 0xFF
            elif ft == 3:
                row[x] = (row[x] + ((left + up) >> 1)) & 0xFF
            elif ft == 4:
                p = left + up - ul
                pa, pb, pc = abs(p - left), abs(p - up), abs(p - ul)
                row[x] = (row[x] + (left if pa <= pb and pa <= pc else up if pb <= pc else ul)) & 0xFF
        out += row
        prev = row
        i += row_len + 1
    return bytes(out)


# ----------------------------------------------------------------------------------------------- document
class Document:
    def __init__(self, data: bytes, budget: Budget) -> None:
        self.data = data
        self.budget = budget
        self.objects: dict[int, tuple[Any, bytes | None]] = {}
        self.trailers: list[dict[str, Any]] = []
        self.escaped_names = 0
        self._decoded_cache: dict[int, bytes] = {}

    # ---- loading
    def load(self) -> None:
        count = 0
        for m in re.finditer(rb"(?<![0-9])(\d{1,10})[ \t\r\n\x0c\x00]+(\d{1,5})[ \t\r\n\x0c\x00]+obj\b", self.data):
            if count >= MAX_OBJECTS:
                self.budget.partial = True
                self.budget.note(f"The PDF has more than {MAX_OBJECTS} objects; the rest were not read.")
                break
            if count % 500 == 0 and self.budget.expired():
                return
            count += 1
            lx = Lexer(self.data, m.end())
            try:
                val = lx.value()
            except (PdfError, RecursionError, ValueError):
                continue
            self.escaped_names += lx.escaped_names
            stream = None
            lx.skip_ws()
            if isinstance(val, dict) and self.data.startswith(b"stream", lx.pos):
                start = lx.pos + 6
                if self.data[start:start + 2] == b"\r\n":
                    start += 2
                elif self.data[start:start + 1] in (b"\n", b"\r"):
                    start += 1
                length = val.get("Length")
                end = -1
                if isinstance(length, int) and 0 <= length <= len(self.data) - start:
                    tail = self.data[start + length:start + length + 20].lstrip(WS)
                    if tail.startswith(b"endstream"):
                        end = start + length
                if end < 0:
                    end = self.data.find(b"endstream", start)
                    end = len(self.data) if end < 0 else end
                    while end > start and self.data[end - 1:end] in (b"\r", b"\n"):
                        end -= 1
                stream = self.data[start:end]
            self.objects[int(m.group(1))] = (val, stream)
            if isinstance(val, dict) and val.get("Type") == "XRef":
                self.trailers.append(val)
        for m in re.finditer(rb"trailer[ \t\r\n\x0c\x00]*<<", self.data):
            lx = Lexer(self.data, m.end() - 2)
            try:
                t = lx.value()
            except (PdfError, RecursionError, ValueError):
                continue
            if isinstance(t, dict):
                self.trailers.append(t)
        self._load_object_streams()

    def _load_object_streams(self) -> None:
        streams = [(num, v) for num, (v, s) in self.objects.items() if isinstance(v, dict) and v.get("Type") == "ObjStm" and s]
        for num, v in streams[:MAX_OBJSTM]:
            if self.budget.expired():
                return
            raw = self.stream_data(num)
            n, first = v.get("N"), v.get("First")
            if not raw or not isinstance(n, int) or not isinstance(first, int) or n <= 0 or first < 0:
                continue
            head = Lexer(raw[:first])
            pairs = []
            for _ in range(min(n, 10_000)):
                a, b = head.token(), head.token()
                if not isinstance(a, int) or not isinstance(b, int):
                    break
                pairs.append((a, b))
            for objnum, off in pairs:
                if objnum in self.objects or len(self.objects) >= MAX_OBJECTS + 5000:
                    continue                                 # a direct definition wins over a packed one
                lx = Lexer(raw, first + off)
                try:
                    self.objects[objnum] = (lx.value(), None)
                except (PdfError, RecursionError, ValueError):
                    continue
                self.escaped_names += lx.escaped_names
        if len(streams) > MAX_OBJSTM:
            self.budget.partial = True
            self.budget.note("The PDF has too many object streams; some objects were not read.")

    # ---- access
    def resolve(self, v: Any, depth: int = 0) -> Any:
        while isinstance(v, Ref) and depth < 20:
            v = self.objects.get(v.num, (None, None))[0]
            depth += 1
        return None if isinstance(v, Ref) else v

    def get(self, d: Any, key: str, default: Any = None) -> Any:
        d = self.resolve(d)
        return self.resolve(d.get(key, default)) if isinstance(d, dict) else default

    def stream_data(self, num: int) -> bytes:
        """Decoded data of an indirect stream object (b'' when unavailable or unsupported)."""
        if num in self._decoded_cache:
            return self._decoded_cache[num]
        val, raw = self.objects.get(num, (None, None))
        out = self._decode(val, raw) if raw is not None else b""
        if len(self._decoded_cache) < 2000:
            self._decoded_cache[num] = out
        return out

    def _decode(self, d: dict[str, Any], raw: bytes) -> bytes:
        filters = self.resolve(d.get("Filter"))
        parms = self.resolve(d.get("DecodeParms"))
        if filters is None:
            filters = []
        if not isinstance(filters, list):
            filters = [filters]
        if not isinstance(parms, list):
            parms = [parms] * len(filters)
        out = raw
        room = min(MAX_STREAM_OUT, MAX_DECODED_TOTAL - self.budget.decoded)
        if room <= 0:
            self.budget.partial = True
            self.budget.note("The PDF decoding budget was reached; some streams were not decoded.")
            return b""
        for i, f in enumerate(filters):
            f = self.resolve(f)
            p = self.resolve(parms[i]) if i < len(parms) else None
            if f in ("FlateDecode", "Fl"):
                out, cut = _flate(out, room)
                if cut:
                    self.budget.partial = True
                    self.budget.note("A PDF stream expands beyond the size limit and was only partly read.")
                if isinstance(p, dict) and isinstance(p.get("Predictor"), int) and p["Predictor"] >= 10:
                    out = _png_unpredict(out, int(p.get("Columns", 1) or 1), int(p.get("Colors", 1) or 1),
                                         int(p.get("BitsPerComponent", 8) or 8))
            elif f in ("ASCIIHexDecode", "AHx"):
                body = out.split(b">", 1)[0]
                body = re.sub(rb"[^0-9A-Fa-f]", b"", body)
                out = bytes.fromhex((body + b"0" if len(body) % 2 else body).decode("ascii"))
            elif f in ("ASCII85Decode", "A85"):
                out = _ascii85(out)
            elif f in ("RunLengthDecode", "RL"):
                out = _run_length(out, room)
            elif f in ("DCTDecode", "JPXDecode", "CCITTFaxDecode", "JBIG2Decode", "DCT"):
                return b""                                   # image data: never needed for text
            else:
                self.budget.note(f"A PDF stream uses an unsupported filter ({str(f)[:30]}); it was not decoded.")
                return b""
            out = out[:room]
        self.budget.decoded += len(out)
        return out

    def stream_of(self, v: Any) -> bytes:
        return self.stream_data(v.num) if isinstance(v, Ref) else b""

    # ---- document-level facts
    def catalog(self) -> dict[str, Any]:
        for t in reversed(self.trailers):
            root = self.resolve(t.get("Root"))
            if isinstance(root, dict):
                return root
        for v, _ in self.objects.values():
            if isinstance(v, dict) and v.get("Type") == "Catalog":
                return v
        return {}

    def encrypted(self) -> bool:
        return any("Encrypt" in t for t in self.trailers)

    def pages(self) -> list[dict[str, Any]]:
        """Pages in reading order from the page tree, falling back to every /Type /Page object."""
        out: list[dict[str, Any]] = []
        seen: set[int] = set()

        def walk(ref: Any, depth: int) -> None:
            if len(out) >= MAX_PAGES or depth > 30:
                return
            if isinstance(ref, Ref):
                if ref.num in seen:
                    return
                seen.add(ref.num)
            node = self.resolve(ref)
            if not isinstance(node, dict):
                return
            if node.get("Type") == "Page" or ("Contents" in node and "Kids" not in node):
                out.append(node)
                return
            kids = self.resolve(node.get("Kids"))
            if isinstance(kids, list):
                for k in kids:
                    walk(k, depth + 1)

        walk(self.catalog().get("Pages"), 0)
        if not out:
            out = [v for v, _ in self.objects.values() if isinstance(v, dict) and v.get("Type") == "Page"][:MAX_PAGES]
        return out

    def inherited(self, page: dict[str, Any], key: str) -> Any:
        node, depth = page, 0
        while isinstance(node, dict) and depth < 30:
            if key in node:
                return self.resolve(node[key])
            node = self.resolve(node.get("Parent"))
            depth += 1
        return None

    def off_layers(self) -> set[int]:
        props = self.get(self.catalog(), "OCProperties")
        d = self.get(props, "D")
        off = self.get(d, "OFF") if isinstance(d, dict) else None
        return {r.num for r in off if isinstance(r, Ref)} if isinstance(off, list) else set()


# ----------------------------------------------------------------------------------------------- fonts
_GLYPHS = {"space": " ", "exclam": "!", "quotedbl": '"', "numbersign": "#", "dollar": "$", "percent": "%",
           "ampersand": "&", "quotesingle": "'", "quoteright": "'", "parenleft": "(", "parenright": ")", "asterisk": "*",
           "plus": "+", "comma": ",", "hyphen": "-", "period": ".", "slash": "/", "colon": ":", "semicolon": ";",
           "less": "<", "equal": "=", "greater": ">", "question": "?", "at": "@", "bracketleft": "[", "backslash": "\\",
           "bracketright": "]", "underscore": "_", "braceleft": "{", "bar": "|", "braceright": "}", "asciitilde": "~",
           "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6", "seven": "7",
           "eight": "8", "nine": "9", "endash": "-", "emdash": "-", "quoteleft": "'", "quotedblleft": '"',
           "quotedblright": '"', "bullet": "*", "nbspace": " "}


def _glyph_to_text(name: str) -> str:
    if len(name) == 1:
        return name
    if name in _GLYPHS:
        return _GLYPHS[name]
    m = re.fullmatch(r"uni([0-9A-Fa-f]{4})", name) or re.fullmatch(r"u([0-9A-Fa-f]{4,6})", name)
    if m:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return ""
    return ""


class Font:
    def __init__(self, doc: Document, fdict: Any) -> None:
        fdict = doc.resolve(fdict) if not isinstance(fdict, dict) else fdict
        fdict = fdict if isinstance(fdict, dict) else {}
        self.composite = fdict.get("Subtype") == "Type0"
        self.width = 2 if self.composite else 1
        self.single: dict[int, str] = {}
        self.ranges: list[tuple[int, int, Any]] = []
        self.has_unicode = False
        self.codec = "cp1252"
        self.differences: dict[int, str] = {}
        tu = fdict.get("ToUnicode")
        if isinstance(tu, Ref):
            self._parse_cmap(doc.stream_data(tu.num))
        if not self.composite:
            enc = doc.resolve(fdict.get("Encoding"))
            if enc == "MacRomanEncoding" or (isinstance(enc, dict) and enc.get("BaseEncoding") == "MacRomanEncoding"):
                self.codec = "mac_roman"
            if isinstance(enc, dict):
                diffs = doc.resolve(enc.get("Differences"))
                code = 0
                for item in (diffs if isinstance(diffs, list) else [])[:512]:
                    if isinstance(item, int):
                        code = item
                    elif isinstance(item, Name):
                        self.differences[code & 0xFF] = _glyph_to_text(str(item))
                        code += 1

    def _parse_cmap(self, data: bytes) -> None:
        if not data:
            return
        widths = [len(re.sub(rb"\s", b"", a)) // 2 for a in re.findall(rb"<([0-9A-Fa-f\s]+)>\s*<[0-9A-Fa-f\s]+>",
                  b" ".join(re.findall(rb"begincodespacerange(.*?)endcodespacerange", data, re.S)))]
        if widths:
            self.width = max(1, min(4, max(widths)))
        entries = 0

        def utf16(h: bytes) -> str:
            raw = bytes.fromhex(re.sub(rb"[^0-9A-Fa-f]", b"", h).decode() or "")
            if len(raw) % 2:
                raw += b"\0"
            return raw.decode("utf-16-be", errors="ignore")

        for block in re.findall(rb"beginbfchar(.*?)endbfchar", data, re.S):
            for src, dst in re.findall(rb"<([0-9A-Fa-f\s]*)>\s*<([0-9A-Fa-f\s]*)>", block):
                entries += 1
                if entries > MAX_CMAP_ENTRIES:
                    return
                try:
                    self.single[int(re.sub(rb"\s", b"", src) or b"0", 16)] = utf16(dst)
                except ValueError:
                    continue
        for block in re.findall(rb"beginbfrange(.*?)endbfrange", data, re.S):
            for lo, hi, dst in re.findall(rb"<([0-9A-Fa-f\s]*)>\s*<([0-9A-Fa-f\s]*)>\s*(<[0-9A-Fa-f\s]*>|\[[^\]]*\])", block):
                entries += 1
                if entries > MAX_CMAP_ENTRIES:
                    return
                try:
                    a, b = int(re.sub(rb"\s", b"", lo) or b"0", 16), int(re.sub(rb"\s", b"", hi) or b"0", 16)
                except ValueError:
                    continue
                if b < a or b - a > 65_535:
                    continue
                if dst.startswith(b"["):
                    self.ranges.append((a, b, [utf16(x) for x in re.findall(rb"<([0-9A-Fa-f\s]*)>", dst)]))
                else:
                    self.ranges.append((a, b, utf16(dst[1:-1])))
        self.has_unicode = bool(self.single or self.ranges)

    def _lookup(self, code: int) -> str | None:
        if code in self.single:
            return self.single[code]
        for a, b, dst in self.ranges:
            if a <= code <= b:
                if isinstance(dst, list):
                    return dst[code - a] if code - a < len(dst) else ""
                if not dst:
                    return ""
                return dst[:-1] + chr(min(0x10FFFF, ord(dst[-1]) + code - a))
        return None

    def decode(self, s: bytes) -> tuple[str, int, int]:
        """Return (text, number of codes, codes that could not be turned into text)."""
        out, codes, unknown = [], 0, 0
        step = self.width
        for i in range(0, len(s) - step + 1 if len(s) >= step else 0, step):
            code = int.from_bytes(s[i:i + step], "big")
            codes += 1
            t = self._lookup(code) if self.has_unicode else None
            if t is None:
                if self.composite:
                    unknown += 1
                    continue
                if code in self.differences and self.differences[code]:
                    t = self.differences[code]
                else:
                    t = bytes([code & 0xFF]).decode(self.codec, errors="replace")
            out.append(t)
        return "".join(out), codes, unknown


# ----------------------------------------------------------------------------------------------- content interpretation
def _mul(m: tuple, n: tuple) -> tuple:
    a, b, c, d, e, f = m
    A, B, C, D, E, F = n
    return (a * A + b * C, a * B + b * D, c * A + d * C, c * B + d * D, e * A + f * C + E, e * B + f * D + F)


IDENTITY = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)


def _num(v: Any, default: float = 0.0) -> float:
    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
        return float(v)
    return default


class GState:
    __slots__ = ("ctm", "fill", "tr", "font", "size", "tz", "tl", "tc", "tw", "rise", "cs")

    def __init__(self) -> None:
        self.ctm, self.fill, self.tr, self.font, self.size = IDENTITY, (0.0,), 0, None, 0.0
        self.tz, self.tl, self.tc, self.tw, self.rise, self.cs = 100.0, 0.0, 0.0, 0.0, 0.0, "DeviceGray"

    def copy(self) -> "GState":
        g = GState()
        for k in self.__slots__:
            setattr(g, k, getattr(self, k))
        return g


def _is_white(fill: tuple | None) -> bool:
    if not fill:
        return False
    if len(fill) == 1:
        return fill[0] >= WHITE
    if len(fill) == 3:
        return all(x >= WHITE for x in fill)
    if len(fill) == 4:
        return all(x <= 1 - WHITE for x in fill)                        # CMYK with no ink
    return False


class PageReader:
    """Interprets one page's content (and the forms it draws) and records visible and hidden text."""

    def __init__(self, doc: Document, page_no: int, page: dict[str, Any], off_layers: set[int], sink: "Collector") -> None:
        self.doc, self.page_no, self.sink, self.off = doc, page_no, sink, off_layers
        box = doc.inherited(page, "CropBox") or doc.inherited(page, "MediaBox")
        box = [_num(x) for x in box] if isinstance(box, list) and len(box) == 4 else [0, 0, 612, 792]
        self.box = (min(box[0], box[2]), min(box[1], box[3]), max(box[0], box[2]), max(box[1], box[3]))
        self.area = max(1.0, (self.box[2] - self.box[0]) * (self.box[3] - self.box[1]))
        self.painted: list[tuple[float, float, float, float]] = []   # areas painted non-white or with an image
        self.painted_overflow = False    # too many areas to track: then white text is never flagged (conservative)
        self.path: list[float] = []      # x0, y0, x1, y1 of the path being built, in page space
        self.big_image = False           # a page-sized image (scanned page)
        self.fonts: dict[int, Font] = {}
        self.page = page
        self.line_break = True           # the next shown text starts a new line (so words and URLs do not run together)

    def run(self) -> None:
        contents = self.doc.resolve(self.page.get("Contents")) if not isinstance(self.page.get("Contents"), Ref) else self.page.get("Contents")
        parts = contents if isinstance(contents, list) else [contents]
        data = b"\n".join(self.doc.stream_of(p) for p in parts[:200] if isinstance(p, Ref))
        res = self.doc.inherited(self.page, "Resources")
        self.interpret(data, res if isinstance(res, dict) else {}, GState(), 0, set(), hidden_layer=False)

    def _font(self, res: dict[str, Any], name: str) -> Font | None:
        fonts = self.doc.get(res, "Font")
        ref = fonts.get(name) if isinstance(fonts, dict) else None
        key = ref.num if isinstance(ref, Ref) else id(ref)
        if key not in self.fonts:
            self.fonts[key] = Font(self.doc, ref) if ref is not None else Font(self.doc, {})
        return self.fonts[key]

    def _layer_off(self, oc: Any) -> bool:
        if isinstance(oc, Ref) and oc.num in self.off:
            return True
        d = self.doc.resolve(oc)
        if isinstance(d, dict) and d.get("Type") == "OCMD":
            ocgs = self.doc.resolve(d.get("OCGs"))
            refs = [r for r in (ocgs if isinstance(ocgs, list) else [d.get("OCGs")]) if isinstance(r, Ref)]
            policy = d.get("P", "AnyOn")
            if refs and policy in ("AnyOn", "AllOn"):
                states = [r.num in self.off for r in refs]
                return all(states) if policy == "AnyOn" else any(states)
        return False

    def interpret(self, data: bytes, res: dict[str, Any], gs: GState, depth: int, active: set[int], hidden_layer: bool) -> None:
        doc, budget = self.doc, self.doc.budget
        lx = Lexer(data)
        stack: list[GState] = []
        operands: list[Any] = []
        tm = tlm = IDENTITY
        mc_stack: list[bool] = []
        while True:
            if budget.ops >= MAX_OPS:
                budget.partial = True
                budget.note("The PDF has more drawing operations than the inspection limit; the rest were not read.")
                return
            try:
                tok = lx.token()
            except (PdfError, ValueError, RecursionError):
                return
            if tok is None:
                return
            if isinstance(tok, tuple) and tok[0] == "delim" and tok[1] in (b"[", b"<<"):
                try:
                    operands.append(lx._from_token(tok, 0))
                except (PdfError, RecursionError):
                    return
                continue
            if not (isinstance(tok, tuple) and tok[0] == "op"):
                if len(operands) < 64:
                    operands.append(tok)
                continue
            op = tok[1]
            budget.ops += 1
            if budget.ops % 5000 == 0 and budget.expired():
                return
            o = operands
            operands = []
            try:
                if op == b"q":
                    if len(stack) < 64:
                        stack.append(gs.copy())
                elif op == b"Q":
                    if stack:
                        gs = stack.pop()
                elif op == b"cm" and len(o) >= 6:
                    gs.ctm = _mul(tuple(_num(x) for x in o[-6:]), gs.ctm)
                elif op in (b"g", b"rg", b"k"):
                    gs.fill = tuple(_num(x) for x in o[-{b"g": 1, b"rg": 3, b"k": 4}[op]:])
                elif op == b"cs" and o:
                    cs = o[-1]
                    if isinstance(cs, Name) and cs not in ("DeviceGray", "DeviceRGB", "DeviceCMYK"):
                        spaces = doc.get(res, "ColorSpace")
                        val = doc.resolve(spaces.get(cs)) if isinstance(spaces, dict) else None
                        if isinstance(val, list) and val and doc.resolve(val[0]) == "ICCBased":
                            cs = Name("ICC")
                    gs.cs = str(cs)
                    gs.fill = (0.0,) if gs.cs in ("DeviceGray", "ICC") else (0.0, 0.0, 0.0) if gs.cs == "DeviceRGB" else (0.0, 0.0, 0.0, 1.0) if gs.cs == "DeviceCMYK" else None
                elif op in (b"sc", b"scn"):
                    nums = [_num(x) for x in o if isinstance(x, (int, float))]
                    gs.fill = tuple(nums) if gs.cs in ("DeviceGray", "DeviceRGB", "DeviceCMYK", "ICC") and len(nums) in (1, 3, 4) else None
                elif op in (b"m", b"l") and len(o) >= 2:
                    self._path_points(gs, o[-2:])
                elif op == b"c" and len(o) >= 6:
                    self._path_points(gs, o[-6:])
                elif op in (b"v", b"y") and len(o) >= 4:
                    self._path_points(gs, o[-4:])
                elif op == b"re" and len(o) >= 4:
                    x, y, w, h = (_num(v) for v in o[-4:])
                    self._path_points(gs, [x, y, x + w, y + h, x, y + h, x + w, y])
                elif op in (b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"):
                    if not _is_white(gs.fill) and self.path:
                        self._painted(tuple(self.path))
                    self.path = []
                elif op in (b"n", b"S", b"s"):
                    self.path = []
                elif op == b"sh":
                    self._painted(self.box)
                elif op == b"BT":
                    tm = tlm = IDENTITY
                    self.line_break = True
                elif op == b"Tf" and len(o) >= 2:
                    gs.font = self._font(res, str(o[-2])) if isinstance(o[-2], Name) else None
                    gs.size = _num(o[-1])
                elif op == b"Tr" and o:
                    gs.tr = int(_num(o[-1]))
                elif op == b"Tz" and o:
                    gs.tz = _num(o[-1], 100.0)
                elif op == b"TL" and o:
                    gs.tl = _num(o[-1])
                elif op == b"Tc" and o:
                    gs.tc = _num(o[-1])
                elif op == b"Tw" and o:
                    gs.tw = _num(o[-1])
                elif op == b"Ts" and o:
                    gs.rise = _num(o[-1])
                elif op in (b"Td", b"TD") and len(o) >= 2:
                    tx, ty = _num(o[-2]), _num(o[-1])
                    if op == b"TD":
                        gs.tl = -ty
                    tlm = _mul((1, 0, 0, 1, tx, ty), tlm)
                    tm = tlm
                    self.line_break = self.line_break or ty != 0 or tx < 0
                elif op == b"Tm" and len(o) >= 6:
                    tlm = tm = tuple(_num(x) for x in o[-6:])
                    self.line_break = True
                elif op == b"T*":
                    tlm = _mul((1, 0, 0, 1, 0, -gs.tl), tlm)
                    tm = tlm
                    self.line_break = True
                elif op in (b"Tj", b"'", b'"', b"TJ"):
                    if op in (b"'", b'"'):
                        if op == b'"' and len(o) >= 3:
                            gs.tw, gs.tc = _num(o[-3]), _num(o[-2])
                        tlm = _mul((1, 0, 0, 1, 0, -gs.tl), tlm)
                        tm = tlm
                        self.line_break = True
                    arg = o[-1] if o else b""
                    pieces = arg if isinstance(arg, list) else [arg]
                    tm = self._show(pieces, gs, tm, hidden_layer or any(mc_stack))
                elif op == b"BDC" and len(o) >= 2:
                    off = False
                    if o[-2] == "OC":
                        prop = o[-1]
                        if isinstance(prop, Name):
                            props = doc.get(res, "Properties")
                            prop = props.get(prop) if isinstance(props, dict) else None
                        off = self._layer_off(prop)
                    if len(mc_stack) < 256:
                        mc_stack.append(off)
                elif op == b"BMC":
                    if len(mc_stack) < 256:
                        mc_stack.append(False)
                elif op == b"EMC":
                    if mc_stack:
                        mc_stack.pop()
                elif op == b"Do" and o and isinstance(o[-1], Name):
                    self._do(res, str(o[-1]), gs, depth, active, hidden_layer or any(mc_stack))
                elif op == b"BI":
                    self._skip_inline_image(lx, gs)
            except (TypeError, ValueError, IndexError, ZeroDivisionError, OverflowError):
                continue

    def _skip_inline_image(self, lx: Lexer, gs: GState) -> None:
        m = re.search(rb"[ \t\r\n\x0c\x00]ID[ \t\r\n\x0c\x00]", lx.buf[lx.pos:lx.pos + 4096])
        start = lx.pos + (m.end() if m else 0)
        end = re.search(rb"[ \t\r\n\x0c\x00]EI(?=[ \t\r\n\x0c\x00]|$)", lx.buf[start:])
        lx.pos = start + (end.end() if end else len(lx.buf) - start)
        self._image_drawn(gs)

    def _image_drawn(self, gs: GState) -> None:
        a, b, c, d, e, f = gs.ctm
        if abs(a * d - b * c) >= OCR_IMAGE_SHARE * self.area:
            self.big_image = True
        xs, ys = [e, e + a, e + c, e + a + c], [f, f + b, f + d, f + b + d]
        self._painted((min(xs), min(ys), max(xs), max(ys)))

    def _path_points(self, gs: GState, nums: list[Any]) -> None:
        a, b, c, d, e, f = gs.ctm
        for i in range(0, len(nums) - 1, 2):
            x, y = _num(nums[i]), _num(nums[i + 1])
            px, py = a * x + c * y + e, b * x + d * y + f
            if self.path:
                p = self.path
                self.path = [min(p[0], px), min(p[1], py), max(p[2], px), max(p[3], py)]
            else:
                self.path = [px, py, px, py]

    def _painted(self, area: tuple) -> None:
        if len(self.painted) < 5000:
            self.painted.append(area)
        else:
            self.painted_overflow = True

    def _on_painted_area(self, x: float, y: float) -> bool:
        if self.painted_overflow:
            return True
        return any(a[0] - 1 <= x <= a[2] + 1 and a[1] - 1 <= y <= a[3] + 1 for a in self.painted)

    def _do(self, res: dict[str, Any], name: str, gs: GState, depth: int, active: set[int], hidden_layer: bool) -> None:
        xobjs = self.doc.get(res, "XObject")
        ref = xobjs.get(name) if isinstance(xobjs, dict) else None
        if not isinstance(ref, Ref):
            return
        xd = self.doc.objects.get(ref.num, (None, None))[0]
        if not isinstance(xd, dict):
            return
        if xd.get("Subtype") == "Image":
            self._image_drawn(gs)
            return
        if xd.get("Subtype") != "Form":
            return
        budget = self.doc.budget
        budget.form_calls += 1
        if budget.form_calls > MAX_FORM_CALLS:
            budget.partial = True
            budget.note("The PDF draws more nested forms than the inspection limit; the rest were not read.")
            budget.ops = MAX_OPS                                  # stop interpreting this file
            return
        if budget.expired():
            budget.ops = MAX_OPS
            return
        if depth >= MAX_XOBJ_DEPTH or ref.num in active:
            budget.partial = True
            self.doc.budget.note("Nested drawing forms in the PDF go deeper than the inspection limit; some were not read.")
            return
        g = gs.copy()
        mtx = self.doc.resolve(xd.get("Matrix"))
        if isinstance(mtx, list) and len(mtx) == 6:
            g.ctm = _mul(tuple(_num(x) for x in mtx), g.ctm)
        fres = self.doc.resolve(xd.get("Resources"))
        off = hidden_layer or self._layer_off(xd.get("OC"))
        self.interpret(self.doc.stream_data(ref.num), fres if isinstance(fres, dict) else res, g, depth + 1, active | {ref.num}, off)

    def _show(self, pieces: list[Any], gs: GState, tm: tuple, hidden_layer: bool) -> tuple:
        font = gs.font or Font(self.doc, {})
        th = gs.tz / 100.0
        texts: list[str] = []
        unknown = 0
        start_tm = tm
        advance = 0.0
        for p in pieces[:5000]:
            if isinstance(p, (bytes, bytearray)):
                t, codes, unk = font.decode(bytes(p))
                unknown += unk
                texts.append(t)
                advance += (codes * 0.5 * gs.size + codes * gs.tc + t.count(" ") * gs.tw) * th
            elif isinstance(p, (int, float)):
                adj = -_num(p) / 1000.0 * gs.size * th
                advance += adj
                if _num(p) < -200:
                    texts.append(" ")
        text = "".join(texts)
        trm = _mul((gs.size * th, 0, 0, gs.size, 0, gs.rise), _mul(start_tm, gs.ctm))
        new_line = self.line_break
        if self.line_break and text:
            self.sink.add_text("\n")
            self.line_break = False
        self.sink.add_text(text)
        if unknown:
            self.sink.unreadable += unknown
        if text.strip() or unknown:
            self._classify(text if text.strip() else f"[{unknown} glyph(s) without a Unicode mapping]", gs, start_tm, trm,
                           advance, hidden_layer, new_line)
        return _mul((1, 0, 0, 1, advance, 0), tm)

    def _classify(self, text: str, gs: GState, tm: tuple, trm: tuple, advance: float, hidden_layer: bool,
                  new_line: bool) -> None:
        how: list[str] = []
        if gs.tr in (3, 7):
            if self.big_image:
                self.sink.ocr_pages.add(self.page_no)            # searchable scan: invisible text over a page image
            else:
                how.append("invisible text (render mode %d)" % gs.tr)
        a, b, c, d, e, f = trm
        y_size = math.hypot(c, d)
        x_size = math.hypot(a, b)
        if gs.tr not in (3, 7):
            if 0 < y_size <= TINY_PT or (gs.size and y_size == 0):
                how.append(f"tiny text ({y_size:.2g}pt)")
            elif 0 <= gs.tz < SQUEEZE_PCT or (y_size > TINY_PT and x_size < y_size * SQUEEZE_PCT / 100):
                how.append(f"squeezed text (horizontal scale {gs.tz:g}%)")
            x0, y0, x1, y1 = self.box
            width = abs(advance) * math.hypot(*_mul(tm, gs.ctm)[:2])
            if gs.tr in (0, 2, 4, 6) and _is_white(gs.fill):
                mid = (e + width / 2, f + y_size / 3)            # a point inside the first line of the text
                if not (self._on_painted_area(e + 0.5, f + y_size / 3) or self._on_painted_area(*mid)):
                    how.append("white text")
            if e > x1 + 2 or f > y1 + 2 or f + max(y_size, 1) < y0 - 2 or e + max(width, 1) < x0 - 2:
                how.append("text outside the visible page")
        if hidden_layer:
            how.append("text in a hidden layer")
        if how:
            self.sink.add_hidden(self.page_no, ", ".join(how), text, new_line)


class Collector:
    def __init__(self) -> None:
        self.text_parts: list[str] = []
        self.text_len = 0
        self.hidden: dict[tuple[int, str], dict[str, Any]] = {}
        self.unreadable = 0
        self.ocr_pages: set[int] = set()

    def add_text(self, t: str) -> None:
        if t and self.text_len < MAX_TEXT:
            t = t[: MAX_TEXT - self.text_len]
            self.text_parts.append(t)
            self.text_len += len(t)

    def add_hidden(self, page: int, technique: str, text: str, new_line: bool = True) -> None:
        key = (page, technique)
        h = self.hidden.get(key)
        if h is None:
            if len(self.hidden) >= MAX_HIDDEN:
                return
            h = self.hidden[key] = {"where": f"page {page}", "technique": technique, "text": "", "chars": 0}
        h["chars"] += len(text)
        if len(h["text"]) < MAX_HIDDEN_TEXT:
            sep = " " if new_line and h["text"] and not h["text"].endswith(" ") and not text.startswith(" ") else ""
            h["text"] = (h["text"] + sep + text)[:MAX_HIDDEN_TEXT]


# ----------------------------------------------------------------------------------------------- features
def _all_dicts(doc: Document, limit: int = 200_000):
    """Every dictionary in the document, including ones nested inside other objects (link actions in annotation
    arrays, for example). Yields (object number or None for nested, dict). Bounded by count and depth."""
    seen = 0
    for num, (v, _s) in list(doc.objects.items()):
        todo = [(v, 0, True)]
        while todo:
            item, depth, top = todo.pop()
            seen += 1
            if seen > limit or depth > 32:
                return
            if isinstance(item, dict):
                yield (num if top else None), item
                todo.extend((x, depth + 1, False) for x in item.values() if isinstance(x, (dict, list)))
            elif isinstance(item, list):
                todo.extend((x, depth + 1, False) for x in item if isinstance(x, (dict, list)))


def _features(doc: Document) -> tuple[list[str], list[str], list[dict[str, Any]], str]:
    """(content flags, URIs, embedded files, JavaScript text) from every parsed object."""
    flags: set[str] = set()
    uris: list[str] = []
    embedded: list[dict[str, Any]] = []
    js_parts: list[str] = []
    js_len = 0
    cat = doc.catalog()
    if "OpenAction" in cat or "AA" in cat:
        flags.add("pdf_open_action")
    acro = doc.resolve(cat.get("AcroForm"))
    if isinstance(acro, dict) and "XFA" in acro:
        flags.add("pdf_xfa")
    for num, v in _all_dicts(doc):
        s = v.get("S")
        if "JS" in v or s == "JavaScript":
            flags.add("pdf_javascript")
            js = doc.resolve(v.get("JS"))
            code = js if isinstance(js, (bytes, bytearray)) else doc.stream_of(v.get("JS")) if isinstance(v.get("JS"), Ref) else b""
            if code and js_len < MAX_JS:
                t = bytes(code[: MAX_JS - js_len]).decode("latin-1", "replace")
                js_parts.append(t)
                js_len += len(t)
        if s == "Launch":
            flags.add("pdf_launch_action")
        if s in ("SubmitForm", "ImportData"):
            flags.add("pdf_submit_form")
        if s == "URI":
            u = doc.resolve(v.get("URI"))
            if isinstance(u, (bytes, bytearray)) and len(uris) < 100:
                uris.append(bytes(u[:500]).decode("latin-1", "replace"))
        if num is not None and v.get("Type") == "EmbeddedFile" and len(embedded) < 10:
            flags.add("pdf_embedded_file")
            data = doc.stream_data(num)
            if data:
                from engine.email_parser import detect_file_type        # local: avoids a module import cycle
                embedded.append({"type": detect_file_type(data), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    if doc.escaped_names:
        flags.add("pdf_obfuscated_names")
    return sorted(flags), uris, embedded, "\n".join(js_parts)


# ----------------------------------------------------------------------------------------------- entry point
def analyze_pdf(data: bytes, deadline: float | None = None) -> dict[str, Any]:
    """Inspect a PDF held in memory. Never raises; problems are reported in 'notes' with partial=True."""
    budget = Budget(deadline)
    out: dict[str, Any] = {"pages": 0, "encrypted": False, "hidden": [], "text": "", "flags": [], "uris": [],
                           "embedded": [], "js": "", "unreadable_glyphs": 0, "ocr_pages": [], "notes": [], "partial": False}
    try:
        doc = Document(data, budget)
        doc.load()
        if b"%%EOF" not in data[-2048:]:
            budget.partial = True
            budget.note("The PDF has no end-of-file marker, so it is probably truncated; some content may be missing.")
        out["flags"], out["uris"], out["embedded"], out["js"] = _features(doc)
        if doc.encrypted():
            out["encrypted"] = True
            budget.partial = True
            budget.note("The PDF is encrypted, so its text could not be examined. Treat its content as unknown, not clean.")
        else:
            pages = doc.pages()
            out["pages"] = len(pages)
            if len(pages) >= MAX_PAGES:
                budget.partial = True
                budget.note(f"Only the first {MAX_PAGES} pages were examined.")
            sink = Collector()
            off = doc.off_layers()
            for i, page in enumerate(pages, 1):
                if budget.expired() or budget.ops >= MAX_OPS:
                    break
                PageReader(doc, i, page, off, sink).run()
            out["text"] = "".join(sink.text_parts)
            out["hidden"] = [{"where": h["where"], "technique": h["technique"], "text": h["text"]} for h in sink.hidden.values()]
            out["unreadable_glyphs"] = sink.unreadable
            out["ocr_pages"] = sorted(sink.ocr_pages)
            if sink.unreadable:
                budget.note(f"{sink.unreadable} character(s) use fonts without a Unicode map and could not be read as text.")
            if not pages and doc.objects:
                budget.note("No pages could be found in the PDF structure.")
            if not doc.objects:
                budget.partial = True
                budget.note("No PDF objects could be read; the file is damaged or not really a PDF.")
    except (RecursionError, MemoryError, PdfError, ValueError, KeyError, TypeError, IndexError, OverflowError) as exc:
        budget.partial = True
        budget.note(f"The PDF could not be fully parsed ({type(exc).__name__}); results are incomplete.")
    out["notes"] = budget.notes
    out["partial"] = budget.partial
    return out

