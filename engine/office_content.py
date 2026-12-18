"""Safe, bounded extraction of meaningful text from Office Open XML parts, and decoding of base64 payloads.

Everything here works on bytes already in memory (inside the restricted inspector process). Nothing is written,
fetched or executed.

* XML is parsed only after refusing any DOCTYPE or ENTITY declaration (entity-expansion and external-entity attacks).
  Refused or broken XML falls back to plain-text scanning, which cannot expand anything.
* Only text content and attributes that carry user data are scanned. Namespace declarations, schema locations and
  relationship *types* are schema identifiers, not indicators, so they are never reported.
* Base64 decoding is bounded in count, size and depth. Decoded bytes are classified, hashed and scanned for
  indicators; the decoded text itself is never stored.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import xml.etree.ElementTree as ET
from typing import Any

from engine.email_parser import detect_file_type

# --------------------------------------------------------------------- XML
DTD_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
# Hosts that only ever appear in Office/XML files as schema or namespace identifiers.
NAMESPACE_HOSTS = ("schemas.openxmlformats.org", "schemas.microsoft.com", "www.w3.org", "w3.org", "purl.org",
                   "ns.adobe.com", "openoffice.org", "schemas.android.com", "www.openxmlformats.org")
SKIP_ATTRS = {"type", "schemalocation", "nonamespaceschemalocation", "requires", "ignorable", "mustunderstand",
              "processcontent", "contenttype", "uri", "algorithmname"}
REL_REMOTE_TYPES = ("attachedtemplate", "oleobject", "frame", "subdocument", "externallinkpath", "image", "package",
                    "externallink", "slideupdateinfo")


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag.rsplit(":", 1)[-1]


def is_namespace_url(url: str) -> bool:
    host = re.sub(r"^[a-z]+://", "", url.strip(), flags=re.I).split("/")[0].lower()
    return any(host == h or host.endswith("." + h) for h in NAMESPACE_HOSTS)


def parse_xml(data: bytes) -> tuple[ET.Element | None, str]:
    """Return (root, problem). Refuses DTDs and entities before the parser sees them."""
    if DTD_RE.search(data[:65536]) or DTD_RE.search(data):
        return None, "xml_dtd_refused"
    try:
        return ET.fromstring(data), ""
    except ET.ParseError:
        return None, "xml_malformed"


def xml_text(root: ET.Element, limit: int = 512_000) -> str:
    """Text nodes plus user-data attribute values; namespace/schema identifiers excluded."""
    parts: list[str] = []
    size = 0
    for el in root.iter():
        for k, v in el.attrib.items():
            name = local(k).lower()
            if k.startswith("{http://www.w3.org/2000/xmlns") or name.startswith("xmlns") or name in SKIP_ATTRS:
                continue
            if v and not is_namespace_url(v):
                parts.append(v)
        if el.text and el.text.strip():
            parts.append(el.text)
        size += sum(len(p) for p in parts[-3:])
        if size > limit:
            break
    return "\n".join(parts)


def relationships(root: ET.Element) -> list[dict[str, str]]:
    out = []
    for el in root.iter():
        if local(el.tag) != "Relationship":
            continue
        out.append({"type": el.attrib.get("Type", "").rsplit("/", 1)[-1].lower(), "target": el.attrib.get("Target", ""),
                    "external": el.attrib.get("TargetMode", "").lower() == "external"})
    return out


# ------------------------------------------------------------ spreadsheets
FORMULA_FUNCS = re.compile(r"(?i)\b(EXEC|CALL|REGISTER|REGISTER\.ID|FORMULA|FORMULA\.FILL|RUN|HALT|WEBSERVICE|FILTERXML|"
                           r"HYPERLINK|DDE|FOPEN|FWRITE|FWRITELN|URLDOWNLOADTOFILE|SHELL)\s*\(")
HIGH_FUNCS = {"EXEC", "CALL", "REGISTER", "REGISTER.ID", "RUN", "FORMULA", "FORMULA.FILL", "FOPEN", "FWRITE", "FWRITELN",
              "URLDOWNLOADTOFILE", "SHELL", "DDE"}


def workbook_sheets(root: ET.Element) -> tuple[list[str], list[str]]:
    hidden, very = [], []
    for el in root.iter():
        if local(el.tag) == "sheet":
            state = el.attrib.get("state", "visible")
            name = el.attrib.get("name", "?")[:100]
            if state == "hidden":
                hidden.append(name)
            elif state == "veryHidden":
                very.append(name)
    return hidden, very


def formulas(root: ET.Element, cap: int = 50) -> list[dict[str, str]]:
    out = []
    for el in root.iter():
        if local(el.tag) == "f" and el.text:
            m = FORMULA_FUNCS.search(el.text)
            if m:
                out.append({"function": m.group(1).upper(), "formula": el.text.strip()[:300]})
                if len(out) >= cap:
                    break
    return out


META_FIELDS = {"title": "title", "subject": "subject", "creator": "creator", "lastModifiedBy": "last_modified_by",
               "description": "description", "keywords": "keywords", "created": "created", "modified": "modified",
               "Company": "company", "Manager": "manager", "Application": "application"}


def metadata(root: ET.Element) -> dict[str, str]:
    out = {}
    for el in root.iter():
        key = META_FIELDS.get(local(el.tag))
        if key and el.text and el.text.strip():
            out[key] = el.text.strip()[:200]
    return out


# ----------------------------------------------------------------- base64
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_\-])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])")
B64URL_PREFIX = re.compile(r"[A-Za-z0-9.\-]+/[^\s]*$")
MAX_BLOBS = 10
MAX_ENCODED = 700_000
MAX_DECODED_TOTAL = 2_000_000
INTERESTING_BINARY = ("windows-executable", "elf-executable", "windows-shortcut", "script", "zip", "ole2", "pdf",
                      "rar-archive", "7z-archive", "html", "rtf")


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:4096]
    good = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 0xC2)
    return good / len(sample)


def candidate_blobs(text: str) -> list[str]:
    out = []
    for m in B64_RE.finditer(text):
        s = m.group(1)
        start = m.start(1)
        before = text[max(0, start - 200):start]
        if re.search(r"(?i)[a-z][a-z0-9+.-]*://\S*$", before):          # part of a URL, not a payload
            continue
        if len(set(s)) < 10:                                           # "aaaa..." and similar runs
            continue
        if re.fullmatch(r"[0-9a-fA-F]+", s.rstrip("=")):                # hex digests
            continue
        out.append(s)
    return out


def decode_blob(s: str) -> bytes | None:
    s = s.strip()
    if len(s) > MAX_ENCODED:
        return None
    pad = (-len(s.rstrip("="))) % 4
    try:
        return base64.b64decode(s.rstrip("=") + "=" * pad, validate=True)
    except (binascii.Error, ValueError):
        return None


def classify_decoded(data: bytes) -> tuple[str, bool]:
    """(type, meaningful). Meaningful = a recognised file format worth reporting, or readable text."""
    kind = detect_file_type(data)
    family = kind.split()[0]
    if any(kind.startswith(x) for x in INTERESTING_BINARY):
        return kind, True
    if _printable_ratio(data) >= 0.95:
        return "text", True
    return family, False


# ---------------------------------------------------------- hidden content
HIDDEN_SNIPPET = 300
MAX_HIDDEN = 30


def _snip(text: str) -> str:
    t = " ".join(text.split())
    return t if len(t) <= HIDDEN_SNIPPET else t[:HIDDEN_SNIPPET] + "..."


def _is_white(rgb: str | None, theme: str | None) -> bool:
    return bool((rgb and rgb.upper().endswith("FFFFFF")) or theme == "0")


def xlsx_hidden(read: Any) -> list[dict[str, str]]:
    """Cells a reader of the workbook would not see: hidden rows/columns, white or tiny font, the ';;;' number format.

    `read(name)` returns a part's bytes or None. Formatting tricks are judged from styles.xml; a white font is reported
    as hidden even though a cell fill could make it visible, so the result is a lead to check, not proof."""
    def tree(name: str) -> ET.Element | None:
        data = read(name)
        if not data:
            return None
        root, _problem = parse_xml(data)
        return root

    styles = tree("xl/styles.xml")
    fonts: list[tuple[str | None, str | None, float | None]] = []
    xfs: list[tuple[int, int]] = []
    numfmts: dict[int, str] = {}
    if styles is not None:
        for el in styles.iter():
            if local(el.tag) == "numFmt":
                try:
                    numfmts[int(el.attrib.get("numFmtId", "-1"))] = el.attrib.get("formatCode", "")
                except ValueError:
                    pass
        for group in styles.iter():
            if local(group.tag) == "fonts":
                for font in group:
                    rgb = theme = None
                    size = None
                    for prop in font:
                        if local(prop.tag) == "color":
                            rgb, theme = prop.attrib.get("rgb"), prop.attrib.get("theme")
                        elif local(prop.tag) == "sz":
                            try:
                                size = float(prop.attrib.get("val", ""))
                            except ValueError:
                                pass
                    fonts.append((rgb, theme, size))
            if local(group.tag) == "cellXfs":
                for xf in group:
                    try:
                        xfs.append((int(xf.attrib.get("fontId", "0")), int(xf.attrib.get("numFmtId", "0"))))
                    except ValueError:
                        xfs.append((0, 0))

    shared: list[str] = []
    sst = tree("xl/sharedStrings.xml")
    if sst is not None:
        for si in sst:
            if local(si.tag) == "si":
                shared.append("".join(t.text or "" for t in si.iter() if local(t.tag) == "t"))

    names: dict[str, str] = {}
    wb, rels = tree("xl/workbook.xml"), tree("xl/_rels/workbook.xml.rels")
    targets = {}
    if rels is not None:
        for el in rels.iter():
            if local(el.tag) == "Relationship":
                targets[el.attrib.get("Id", "")] = "xl/" + el.attrib.get("Target", "").lstrip("/").removeprefix("xl/")
    if wb is not None:
        for el in wb.iter():
            if local(el.tag) == "sheet":
                rid = next((v for k, v in el.attrib.items() if local(k) == "id"), "")
                if rid in targets:
                    names[targets[rid]] = el.attrib.get("name", "?")[:60]

    items: list[dict[str, str]] = []
    for part in sorted(set(names) | {f"xl/worksheets/sheet{i}.xml" for i in range(1, 21)}):
        sheet = tree(part)
        if sheet is None:
            continue
        label = names.get(part, part.rsplit("/", 1)[-1])
        hidden_cols: list[tuple[int, int]] = []
        for el in sheet.iter():
            if local(el.tag) == "col" and el.attrib.get("hidden") in ("1", "true"):
                try:
                    hidden_cols.append((int(el.attrib["min"]), int(el.attrib["max"])))
                except (KeyError, ValueError):
                    pass
        for row in sheet.iter():
            if local(row.tag) != "row":
                continue
            row_hidden = row.attrib.get("hidden") in ("1", "true")
            for c in row:
                if local(c.tag) != "c":
                    continue
                ref, t = c.attrib.get("r", "?"), c.attrib.get("t", "")
                v = next((x.text for x in c if local(x.tag) == "v"), None)
                if t == "s":
                    try:
                        text = shared[int(v or "")]
                    except (ValueError, IndexError):
                        text = ""
                elif t == "inlineStr":
                    text = "".join(x.text or "" for x in c.iter() if local(x.tag) == "t")
                else:
                    text = v or ""
                if not text.strip():
                    continue
                reasons = []
                if row_hidden:
                    reasons.append("hidden row")
                col_letters = re.match(r"[A-Z]+", ref)
                if col_letters and hidden_cols:
                    n = 0
                    for ch in col_letters.group(0):
                        n = n * 26 + ord(ch) - 64
                    if any(lo <= n <= hi for lo, hi in hidden_cols):
                        reasons.append("hidden column")
                try:
                    font_id, fmt_id = xfs[int(c.attrib.get("s", "0"))]
                    rgb, theme, size = fonts[font_id]
                except (ValueError, IndexError):
                    font_id = fmt_id = 0
                    rgb = theme = size = None
                if _is_white(rgb, theme):
                    reasons.append("white font")
                if size is not None and size <= 2:
                    reasons.append(f"tiny font ({size:g}pt)")
                if re.sub(r'["\s]', "", numfmts.get(fmt_id, "")) == ";;;":
                    reasons.append("';;;' number format hides the value")
                if reasons:
                    items.append({"where": f"sheet '{label}' {ref}", "technique": ", ".join(reasons), "text": _snip(text)})
                    if len(items) >= MAX_HIDDEN:
                        return items
    return items


def docx_hidden(read: Any) -> list[dict[str, str]]:
    """Runs of Word text marked hidden (vanish), coloured white, or set to a 1pt-or-smaller font."""
    data = read("word/document.xml")
    if not data:
        return []
    root, _problem = parse_xml(data)
    if root is None:
        return []
    buckets: dict[str, list[str]] = {}
    for run in root.iter():
        if local(run.tag) != "r":
            continue
        text = "".join(t.text or "" for t in run if local(t.tag) == "t")
        if not text.strip():
            continue
        reasons = []
        for rpr in run:
            if local(rpr.tag) != "rPr":
                continue
            for p in rpr:
                tag = local(p.tag)
                val = next((v for k, v in p.attrib.items() if local(k) == "val"), None)
                if tag in ("vanish", "specVanish") and val not in ("0", "false"):
                    reasons.append("hidden (vanish)")
                elif tag == "color" and val and val.upper() == "FFFFFF":
                    reasons.append("white text")
                elif tag == "sz" and val and val.isdigit() and int(val) <= 2:
                    reasons.append(f"tiny font ({int(val) / 2:g}pt)")
        if reasons:
            buckets.setdefault(", ".join(reasons), []).append(text)
    return [{"where": "document body", "technique": k, "text": _snip(" ".join(v))} for k, v in buckets.items()][:MAX_HIDDEN]


def printable_preview(text: str, n: int = 1000) -> str:
    """A bounded, display-safe preview: control characters become a replacement mark."""
    t = "".join(c if (c.isprintable() or c in "\n\t") else "\N{REPLACEMENT CHARACTER}" for c in text)
    return t if len(t) <= n else t[:n] + "..."
