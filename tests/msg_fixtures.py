"""Builds synthetic Outlook .msg files for tests: a minimal OLE compound-file writer plus MS-OXMSG property layout.

Only what the reader needs is produced (version 3, 512-byte sectors, mini stream for small streams). The files are
read by olefile exactly like Outlook's own.
"""
from __future__ import annotations

import struct

FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
SECTOR, MINI, CUTOFF = 512, 64, 4096


def _sort_key(name: str) -> tuple[int, str]:
    return (len(name), name.upper())


class _Node:
    def __init__(self, name: str, data: bytes | None = None) -> None:
        self.name, self.data, self.children = name, data, {}
        self.sid = 0
        self.start = END
        self.size = 0


def compound_file(entries: dict[str, bytes]) -> bytes:
    """entries: {'a/b/stream': bytes}. Storages are created from the paths."""
    root = _Node("Root Entry")
    for path, data in entries.items():
        node = root
        parts = path.split("/")
        for p in parts[:-1]:
            node = node.children.setdefault(p, _Node(p))
        node.children[parts[-1]] = _Node(parts[-1], data)

    nodes: list[_Node] = []

    def walk(n: _Node) -> None:
        n.sid = len(nodes)
        nodes.append(n)
        for c in sorted(n.children.values(), key=lambda x: _sort_key(x.name)):
            walk(c)
    walk(root)

    # mini stream for small streams, regular sectors for the rest
    mini_data, minifat = bytearray(), []
    big: list[_Node] = []
    for n in nodes[1:]:
        if n.data is None:
            continue
        n.size = len(n.data)
        if n.size < CUTOFF:
            if n.size == 0:
                n.start = END
                continue
            n.start = len(mini_data) // MINI
            count = (n.size + MINI - 1) // MINI
            mini_data += n.data + b"\0" * (count * MINI - n.size)
            minifat += [n.start + i + 1 for i in range(count - 1)] + [END]
        else:
            big.append(n)

    sectors: list[bytes] = []
    fat: list[int] = []

    def put(data: bytes) -> int:
        if not data:
            return END
        count = (len(data) + SECTOR - 1) // SECTOR
        first = len(sectors)
        padded = data + b"\0" * (count * SECTOR - len(data))
        for i in range(count):
            sectors.append(padded[i * SECTOR:(i + 1) * SECTOR])
            fat.append(first + i + 1 if i < count - 1 else END)
        return first

    for n in big:
        n.start = put(n.data)
    root.start = put(bytes(mini_data))
    root.size = len(mini_data)
    minifat_bytes = b"".join(struct.pack("<I", x) for x in minifat)
    minifat_start = put(minifat_bytes) if minifat else END
    minifat_count = (len(minifat_bytes) + SECTOR - 1) // SECTOR

    def dir_entry(n: _Node, right: int, child: int) -> bytes:
        name = n.name.encode("utf-16-le") + b"\0\0"
        kind = 5 if n is root else (1 if n.data is None else 2)
        return (name.ljust(64, b"\0") + struct.pack("<HBB", len(name), kind, 1) + struct.pack("<III", NOSTREAM, right, child)
                + b"\0" * 16 + b"\0" * 4 + b"\0" * 16 + struct.pack("<IQ", n.start if (n.data is not None or n is root) else 0,
                                                                     n.size if (n.data is not None or n is root) else 0))

    # siblings as a sorted right-linked chain (a valid binary search tree)
    right_of: dict[int, int] = {}
    child_of: dict[int, int] = {}
    for n in nodes:
        kids = sorted(n.children.values(), key=lambda x: _sort_key(x.name))
        child_of[n.sid] = kids[0].sid if kids else NOSTREAM
        for a, b in zip(kids, kids[1:]):
            right_of[a.sid] = b.sid
    directory = b"".join(dir_entry(n, right_of.get(n.sid, NOSTREAM), child_of[n.sid]) for n in nodes)
    directory += b"\0" * ((-len(directory)) % SECTOR)
    dir_start = put(directory)

    # FAT sectors (each covers 128 sectors, including themselves)
    n_fat = 1
    while n_fat * 128 < len(sectors) + n_fat:
        n_fat += 1
    fat_ids = list(range(len(sectors), len(sectors) + n_fat))
    fat += [FATSECT] * n_fat
    fat += [FREE] * (n_fat * 128 - len(fat))
    for i in range(n_fat):
        sectors.append(b"".join(struct.pack("<I", x) for x in fat[i * 128:(i + 1) * 128]))
    assert n_fat <= 109, "fixture too large for a header-only DIFAT"

    header = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16 + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
              + struct.pack("<IIIIIIIII", 0, n_fat, dir_start, 0, CUTOFF, minifat_start, minifat_count, END, 0))
    difat = fat_ids + [FREE] * (109 - len(fat_ids))
    header += b"".join(struct.pack("<I", x) for x in difat)
    assert len(header) == 512
    return header + b"".join(sectors)


# ----------------------------------------------------------------------------------------------- MS-OXMSG layout
def u(s: str) -> bytes:
    return s.encode("utf-16-le")


def props(entries: list[tuple[int, int, int]], header: int) -> bytes:
    """Fixed property stream: header bytes then 16-byte entries (pid, type, 4-or-8-byte value)."""
    out = b"\0" * header
    for pid, ptype, value in entries:
        out += struct.pack("<II", (pid << 16) | ptype, 6) + struct.pack("<q", value)
    return out


def message_entries(prefix: str, *, headers: str | None = None, subject: str | None = None, body: str | None = None,
                    html: bytes | None = None, rtf: bytes | None = None, sender: tuple[str, str] | None = None,
                    recipients: list[tuple[str, str, int]] = (), attachments: list[dict] = (),
                    header_size: int = 32, string8: dict[int, bytes] | None = None, codepage: int | None = None,
                    submit_filetime: int | None = None) -> dict[str, bytes]:
    p = (prefix + "/") if prefix else ""
    e: dict[str, bytes] = {}
    fixed = []
    if codepage:
        fixed.append((0x3FDE, 0x0003, codepage))
    if submit_filetime:
        fixed.append((0x0039, 0x0040, submit_filetime))
    e[p + "__properties_version1.0"] = props(fixed, header_size)
    if headers is not None:
        e[p + "__substg1.0_007D001F"] = u(headers)
    if subject is not None:
        e[p + "__substg1.0_0037001F"] = u(subject)
    if body is not None:
        e[p + "__substg1.0_1000001F"] = u(body)
    if html is not None:
        e[p + "__substg1.0_10130102"] = html
    if rtf is not None:
        e[p + "__substg1.0_10090102"] = rtf
    if sender:
        e[p + "__substg1.0_0C1A001F"] = u(sender[0])
        e[p + "__substg1.0_0C1F001F"] = u(sender[1])
    for pid, raw in (string8 or {}).items():
        e[p + f"__substg1.0_{pid:04X}001E"] = raw
    for i, (name, addr, kind) in enumerate(recipients):
        r = f"{p}__recip_version1.0_#{i:08X}/"
        e[r + "__properties_version1.0"] = props([(0x0C15, 0x0003, kind)], 8)
        e[r + "__substg1.0_3001001F"] = u(name)
        e[r + "__substg1.0_39FE001F"] = u(addr)
    for i, a in enumerate(attachments):
        ap = f"{p}__attach_version1.0_#{i:08X}"
        e[ap + "/__properties_version1.0"] = props([(0x3705, 0x0003, a.get("method", 1))], 8)
        if "name" in a:
            e[ap + "/__substg1.0_3707001F"] = u(a["name"])
        if "mime" in a:
            e[ap + "/__substg1.0_370E001F"] = u(a["mime"])
        if "data" in a:
            e[ap + "/__substg1.0_37010102"] = a["data"]
        if "embedded" in a:                     # a dict of message_entries kwargs
            e.update(message_entries(ap + "/__substg1.0_3701000D", header_size=24, **a["embedded"]))
    return e


def build_msg(**kw) -> bytes:
    return compound_file(message_entries("", **kw))


def rtf_literal(rtf: bytes) -> bytes:
    """Compressed-RTF (LZFu) made only of literal runs: valid input for the decompressor."""
    body = bytearray()
    for i in range(0, len(rtf), 8):
        chunk = rtf[i:i + 8]
        body.append(0)
        body += chunk
    # end marker: a reference whose offset equals the write position (207 + len) % 4096
    pos = (207 + len(rtf)) % 4096
    body.append(1)
    body += bytes([(pos >> 4) & 0xFF, (pos & 0xF) << 4])
    return struct.pack("<IIII", len(body) + 12, len(rtf), 0x75465A4C, 0) + bytes(body)


HEADERS = ("Received: from mx.corp.example (mx.corp.example [198.51.100.7]) by mail.corp.example with ESMTPS id a1;"
           " Fri, 18 Dec 2026 08:12:50 +0300\r\n"
           "Received: from mailer.invoice-portal.example (unknown [203.0.113.45]) by mx.corp.example with ESMTP id b2;"
           " Fri, 18 Dec 2026 08:12:47 +0300\r\n"
           "Authentication-Results: mx.corp.example; spf=fail smtp.mailfrom=invoice-portal.example; dkim=none;\r\n"
           " dmarc=fail header.from=invoice-portal.example\r\n"
           "DKIM-Signature: v=1; a=rsa-sha256; d=invoice-portal.example; s=s1; h=from:subject; bh=AAAA; b=BBBB\r\n"
           "From: Accounts Payable <billing@invoice-portal.example>\r\n"
           "To: analyst@corp.example\r\n"
           "Subject: Overdue invoice 2026-0457\r\n"
           "Date: Fri, 18 Dec 2026 08:12:44 +0300\r\n"
           "Message-ID: <msg-001@invoice-portal.example>\r\n"
           "MIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=\"old-boundary\"\r\n\r\n")
