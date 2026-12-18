"""Tiny synthetic PDF writer for tests (no external tools needed). Builds just enough structure to exercise the parser."""
from __future__ import annotations

import base64
import zlib

HELVETICA = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"


def stream(data: bytes, extra: bytes = b"", *, flate: bool = False) -> tuple[bytes, bytes]:
    if flate:
        data = zlib.compress(data)
        extra += b" /Filter /FlateDecode"
    return (b"<< /Length " + str(len(data)).encode() + b" " + extra + b" >>", data)


def write(objects: dict[int, bytes | tuple[bytes, bytes]], root: int = 1, *, trailer_extra: bytes = b"",
          objstm: bool = False) -> bytes:
    """Serialise objects. With objstm=True every non-stream object is packed into one compressed object stream
    (the PDF 1.5 layout most modern tools produce)."""
    objects = dict(objects)
    if objstm:
        packed = {n: v for n, v in objects.items() if isinstance(v, bytes)}
        if packed:
            head, body = [], b""
            for n, v in packed.items():
                head.append(f"{n} {len(body)}".encode())
                body += v + b"\n"
                del objects[n]
            header = b" ".join(head) + b"\n"
            num = max(list(packed) + list(objects)) + 1
            objects[num] = stream(header + body, b"/Type /ObjStm /N " + str(len(packed)).encode()
                                  + b" /First " + str(len(header)).encode(), flate=True)
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for n in sorted(objects):
        offsets[n] = len(out)
        v = objects[n]
        out += f"{n} 0 obj\n".encode()
        if isinstance(v, tuple):
            out += v[0] + b"\nstream\n" + v[1] + b"\nendstream"
        else:
            out += v
        out += b"\nendobj\n"
    size = max(objects) + 1
    xref = len(out)
    out += f"xref\n0 {size}\n0000000000 65535 f \n".encode()
    for n in range(1, size):
        out += (f"{offsets[n]:010d} 00000 n \n" if n in offsets else "0000000000 00000 f \n").encode()
    out += b"trailer\n<< /Size " + str(size).encode() + b" /Root " + str(root).encode() + b" 0 R " + trailer_extra + b" >>\n"
    out += f"startxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def page_pdf(content: bytes, *, resources: bytes = b"/Font << /F1 5 0 R >>", extra: dict | None = None,
             catalog_extra: bytes = b"", page_extra: bytes = b"", flate: bool = True, objstm: bool = False,
             trailer_extra: bytes = b"") -> bytes:
    """One A4 page: catalog 1, pages 2, page 3, content 4, Helvetica 5. Extra objects start at 6."""
    objs: dict[int, bytes | tuple[bytes, bytes]] = {
        1: b"<< /Type /Catalog /Pages 2 0 R " + catalog_extra + b" >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << " + resources
           + b" >> " + page_extra + b" >>",
        4: stream(content, flate=flate),
        5: HELVETICA,
    }
    objs.update(extra or {})
    return write(objs, objstm=objstm, trailer_extra=trailer_extra)


def text(s: str, x: int = 72, y: int = 700, *, size: float = 12, pre: str = "") -> bytes:
    esc = s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return f"BT /F1 {size:g} Tf {pre} {x} {y} Td ({esc}) Tj ET\n".encode("latin-1")


def type0_font(mapping: dict[int, str], *, with_unicode: bool = True, use_range: bool = False) -> dict[int, bytes | tuple]:
    """Objects 5 (Type0 font), 7 (descendant), 8 (ToUnicode CMap) for 2-byte Identity-H codes."""
    if use_range:
        lo = min(mapping)
        body = (f"1 beginbfrange\n<{lo:04X}> <{lo + len(mapping) - 1:04X}> <{ord(mapping[lo]):04X}>\nendbfrange\n").encode()
    else:
        body = (f"{len(mapping)} beginbfchar\n" + "".join(f"<{c:04X}> <{ord(u):04X}>\n" for c, u in mapping.items())
                + "endbfchar\n").encode()
    cmap = (b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n1 begincodespacerange\n<0000> <FFFF>\n"
            b"endcodespacerange\n" + body + b"endcmap CMapName currentdict /CMap defineresource pop end end")
    font = (b"<< /Type /Font /Subtype /Type0 /BaseFont /Embedded /Encoding /Identity-H /DescendantFonts [7 0 R]"
            + (b" /ToUnicode 8 0 R" if with_unicode else b"") + b" >>")
    objs: dict[int, bytes | tuple] = {5: font, 7: b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Embedded >>"}
    if with_unicode:
        objs[8] = stream(cmap, flate=True)
    return objs


def codes(s: str, mapping: dict[int, str]) -> bytes:
    rev = {u: c for c, u in mapping.items()}
    return b"<" + "".join(f"{rev[ch]:04X}" for ch in s).encode() + b">"


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


MINIMAL = page_pdf(text("Hello"))
