"""Static inspection of archive attachments (ZIP and ZIP-based files such as Office documents).

Safety properties
* Works on bytes in memory. Nothing is extracted to disk, opened with another program, or executed.
* Every read is capped. Sizes and compression ratios come from the archive's central directory first, so a
  member that looks like a decompression bomb is never read beyond a small header sample.
* Encrypted members are not read (there is no password); they are reported as unavailable evidence.
* Nested archives are followed only to a small depth.
* Findings from here are LEADS from static content, not proof: a script marker is not a verdict.

This module is normally run inside a separate, restricted process (see inspect_runner / inspect_worker).
"""
from __future__ import annotations

import hashlib
import io
import re
import time
import zipfile
from dataclasses import asdict, dataclass
from typing import Any

from engine.attachment_analyzer import ARCHIVE_EXT, DANGEROUS_EXT, DOC_EXT, EXEC_FAMILIES, EXT_TYPES, MACRO_EXT
from engine import office_content as oc
from engine import pdf_content as pc
from engine.domains import has_public_suffix, is_public_address, registrable_domain
from engine.email_parser import content_flags, detect_file_type, sanitise_filename

import ipaddress


@dataclass(frozen=True)
class InspectLimits:
    max_members: int = 1000
    max_listed: int = 300                # members included in the output (the rest are counted)
    max_total_read: int = 20_000_000     # bytes decompressed across the whole attachment
    max_member_read: int = 2_000_000
    max_text_scan: int = 512_000
    max_depth: int = 2                   # archives inside archives
    max_ratio: float = 100.0             # declared size / compressed size above this is never fully read
    max_declared_total: int = 1_000_000_000
    max_iocs: int = 100
    budget_seconds: float = 8.0          # cooperative time budget inside the inspector
    timeout_seconds: float = 20.0        # hard kill by the parent process


ENCRYPTED_FLAG = 0x1
READABLE_METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA}
SCRIPT_EXT = {"js", "jse", "vbs", "vbe", "ps1", "bat", "cmd", "hta", "wsf", "wsh", "sh", "py", "sct", "reg"}
TEXT_TYPES = {"text", "html", "xml", "script"}
# Class/ProgID names that look like domains (some end in real TLDs such as .shell)
NOT_DOMAINS = {"wscript.shell", "wscript.network", "shell.application", "scripting.filesystemobject", "scripting.dictionary",
               "msxml2.xmlhttp", "microsoft.xmlhttp", "winhttp.winhttprequest", "adodb.stream", "system.net", "system.io",
               "system.text", "system.diagnostics", "system.reflection", "system.convert", "net.webclient"}
FILE_LIKE_TLDS = {"zip", "mov", "sh", "py", "pl", "rs", "md", "cc", "so", "ps", "app", "bin", "dll", "exe"}

URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'`\\^{}|)\]]{3,500}")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+\b")
BARE_DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b")
REL_EXTERNAL = [re.compile(r'(?i)Target="(https?://[^"]+)"[^>]*TargetMode="External"'),
                re.compile(r'(?i)TargetMode="External"[^>]*Target="(https?://[^"]+)"')]
PDF_URI = re.compile(rb"/URI\s*\(([^)]{1,300})\)")

OFFICE_EXTS = (".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".pptx", ".pptm", ".potx", ".ppsx")
SCRIPT_MARKERS = {
    "powershell": re.compile(r"(?i)\bpowershell(\.exe)?\b"),
    "encoded command": re.compile(r"(?i)\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}"),
    "invoke-expression": re.compile(r"(?i)\b(invoke-expression|iex)\b"),
    "download call": re.compile(r"(?i)\b(downloadstring|downloadfile|invoke-webrequest|urldownloadtofile|xmlhttp)\b"),
    "base64 decode": re.compile(r"(?i)(frombase64string|certutil[^\n]{0,40}-decode)"),
    "wscript shell": re.compile(r"(?i)\b(wscript\.shell|cscript|mshta|shell\.application|scripting\.filesystemobject)\b"),
    "living-off-the-land binary": re.compile(r"(?i)\b(certutil|bitsadmin|regsvr32|rundll32|msiexec)\b[^\n]{0,60}(http|-urlcache|/i:|\.dll)"),
    "cmd execution": re.compile(r"(?i)\bcmd(\.exe)?\s+/c\b"),
}


def _ext(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def _decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def _dedupe(seq: list[str], cap: int) -> list[str]:
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
        if len(out) >= cap:
            break
    return out


def extract_iocs(text: str, exclude_names: set[str], cap: int = 100) -> dict[str, list[str]]:
    urls = _dedupe([u.rstrip(".,;:!?)") for u in URL_RE.findall(text)], cap)
    ips = []
    for m in IPV4_RE.findall(text):
        try:
            if is_public_address(ipaddress.ip_address(m)):
                ips.append(m)
        except ValueError:
            pass
    emails = _dedupe(EMAIL_RE.findall(text), cap)
    url_hosts = {re.sub(r"^[a-z]+://", "", u, flags=re.I).split("/")[0].split(":")[0].lower() for u in urls}
    domains = []
    for d in BARE_DOMAIN_RE.findall(text):
        d = d.lower()
        if (d in exclude_names or d in NOT_DOMAINS or d.rsplit(".", 1)[-1] in FILE_LIKE_TLDS
                or d.startswith(("system.", "microsoft.", "net.")) and d.count(".") <= 2 and d not in url_hosts
                or not has_public_suffix(d)):
            continue
        domains.append(registrable_domain(d))
    for h in url_hosts:                       # a host inside an explicit URL always counts
        if not h:
            continue
        try:
            if is_public_address(ipaddress.ip_address(h.strip("[]"))):
                ips.append(h.strip("[]"))
            continue
        except ValueError:
            pass
        if "." in h:
            domains.append(registrable_domain(h))
    return {"urls": urls, "ips": _dedupe(ips, cap), "domains": _dedupe(domains, cap), "emails": _dedupe(emails, cap)}


def display_name(raw_name: str) -> str:
    """A printable form of a member name: control and direction-override characters become visible escapes."""
    return "".join(c if (c.isprintable() and c not in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069") else f"\\u{ord(c):04x}"
                   for c in raw_name.replace("\\", "/"))


def _path_flags(raw_name: str) -> list[str]:
    flags = []
    norm = raw_name.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if ".." in parts:
        flags.append("path_traversal")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
        flags.append("absolute_path")
    if "\\" in raw_name:
        flags.append("backslash_in_name")
    return flags


class _State:
    def __init__(self, limits: InspectLimits) -> None:
        self.limits = limits
        self.deadline = time.monotonic() + limits.budget_seconds
        self.total_read = 0
        self.members: list[dict[str, Any]] = []
        self.omitted = 0
        self.notes: list[str] = []
        self.iocs: dict[str, list[str]] = {"urls": [], "ips": [], "domains": [], "emails": []}
        self.flags: set[str] = set()
        self.archive: dict[str, Any] = {"members": 0, "dirs": 0, "declared_total": 0, "compressed_total": 0,
                                        "max_ratio": 0.0, "encrypted_members": 0, "nested_archives": 0}
        self.names: set[str] = set()
        self.partial = False
        self.office: dict[str, Any] = {"metadata": {}, "hidden_sheets": [], "very_hidden_sheets": [], "macro_sheets": [],
                                        "external_links": [], "risky_formulas": [], "hidden_content": []}
        self.decoded_total = 0

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def out_of_budget(self) -> bool:
        if time.monotonic() > self.deadline:
            self.partial = True
            self.note("The time budget was reached; the rest of the archive was not inspected.")
            return True
        return False


def _walk(zf: zipfile.ZipFile, prefix: str, depth: int, st: _State) -> None:
    lim = st.limits
    infos = zf.infolist()
    if len(infos) > lim.max_members:
        st.partial = True
        st.flags.add("many_members")
        st.note(f"The archive has {len(infos)} entries; only the first {lim.max_members} were examined.")
        infos = infos[: lim.max_members]
    st.names.update(i.filename.rsplit("/", 1)[-1].lower() for i in infos)
    _office_hidden(zf, prefix, st)

    for info in infos:
        if st.out_of_budget():
            return
        raw_name = info.filename
        full = f"{prefix}{raw_name}"
        flags = _path_flags(raw_name)
        _safe, name_flags = sanitise_filename(raw_name.replace("\\", "/"))
        flags += [f for f in name_flags if f not in ("path_components", "multiple_extensions")]
        base_parts = raw_name.replace("\\", "/").rsplit("/", 1)[-1].lower().split(".")
        if len(base_parts) >= 3 and base_parts[-2] in DOC_EXT and (base_parts[-1] in DANGEROUS_EXT or base_parts[-1] in MACRO_EXT
                                                                    or base_parts[-1] in ARCHIVE_EXT):
            flags.append("double_extension")      # looks like a document but really ends in something runnable or an archive
        st.archive["members"] += 1
        if info.is_dir():
            st.archive["dirs"] += 1
            if flags and any(f in flags for f in ("path_traversal", "absolute_path")):
                st.flags.add("path_traversal")
            continue
        declared, compressed = info.file_size, info.compress_size
        ratio = (declared / compressed) if compressed else (float("inf") if declared else 0.0)
        st.archive["declared_total"] += declared
        st.archive["compressed_total"] += compressed
        st.archive["max_ratio"] = max(st.archive["max_ratio"], 0.0 if ratio == float("inf") else round(ratio, 1))
        encrypted = bool(info.flag_bits & ENCRYPTED_FLAG)
        if encrypted:
            st.archive["encrypted_members"] += 1
            flags.append("encrypted")
        if {"path_traversal", "absolute_path"} & set(flags):
            st.flags.add("path_traversal")

        entry: dict[str, Any] = {
            "path": (prefix + display_name(raw_name))[:300], "size": declared, "compressed": compressed,
            "ratio": None if ratio == float("inf") else round(ratio, 1), "crc32": f"{info.CRC:08x}",
            "flags": flags, "sha256": None, "detected_type": None, "content_flags": [], "script_markers": [],
            "external_targets": [], "read": "none", "decoded": [],
        }
        ext = _ext(raw_name)
        entry["ext"] = ext

        bomb = (ratio > lim.max_ratio and declared > 100_000) or declared > lim.max_member_read * 50
        if bomb:
            st.flags.add("bomb_risk")
            flags.append("high_compression_ratio")
        if declared > lim.max_declared_total or st.archive["declared_total"] > lim.max_declared_total:
            st.flags.add("bomb_risk")
        if encrypted or info.compress_type not in READABLE_METHODS:
            entry["read"] = "encrypted" if encrypted else "unsupported_compression"
            _add(st, entry)
            continue

        # How much to read: a small sample for suspicious sizes, otherwise up to the per-member cap.
        want = 4096 if bomb else min(declared, lim.max_member_read)
        want = min(want, max(0, lim.max_total_read - st.total_read))
        if want <= 0 and declared > 0:
            st.partial = True
            st.note("The total read budget was reached; remaining members were not read.")
            break
        try:
            with zf.open(info) as fh:
                data = fh.read(want)
        except Exception as exc:                       # corrupt member, bad CRC, unsupported method...
            entry["read"] = f"unreadable ({type(exc).__name__})"
            flags.append("unreadable")
            _add(st, entry)
            continue
        st.total_read += len(data)
        complete = (len(data) == declared) and not bomb
        entry["read"] = "full" if complete else "sample"
        detected = detect_file_type(data)
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):         # UTF-16 text contains NULs, so the signature check calls it binary
            detected = "text"
        entry["detected_type"] = detected
        family = detected.split()[0]
        entry["content_flags"] = content_flags(data, detected) if complete else []
        if complete:
            entry["sha256"] = hashlib.sha256(data).hexdigest()

        expected = EXT_TYPES.get(ext)
        if expected is not None and family not in expected and family != "empty" and not (family in TEXT_TYPES and "text" in expected):
            flags.append("type_mismatch")
        if family in EXEC_FAMILIES or ext in DANGEROUS_EXT:
            flags.append("executable_or_script")
        if ext in MACRO_EXT:
            flags.append("macro_enabled_extension")
        if raw_name.rsplit("/", 1)[-1].lower() == "vbaproject.bin" or "office_vba_macros" in entry["content_flags"]:
            flags.append("vba_project")
        if "/embeddings/" in raw_name.lower() or "oleobject" in raw_name.lower():
            flags.append("embedded_object")

        # Text content: indicators, script markers, Office structure and encoded payloads
        is_textual = family in TEXT_TYPES or data[:2] in (b"\xff\xfe", b"\xfe\xff") or ext in SCRIPT_EXT | {"rels", "xml", "html", "htm", "txt", "csv", "json", "url", "lnk", "vml"}
        if complete and is_textual and len(data) <= lim.max_text_scan:
            text = _scan_text(raw_name, ext, data, entry, flags, st)
            found = extract_iocs(text, st.names, lim.max_iocs)
            for k in st.iocs:
                st.iocs[k] = _dedupe(st.iocs[k] + found[k], lim.max_iocs)
            entry["script_markers"] = [n for n, rx in SCRIPT_MARKERS.items() if rx.search(text)]
            _decode_payloads(text, entry, flags, st, depth=1)
        elif complete and family == "pdf":
            try:
                _inspect_pdf(data, entry, flags, st)
            except Exception as exc:                             # a parser bug must not end the whole inspection
                st.partial = True
                st.note(f"{entry['path']}: the PDF could not be read ({type(exc).__name__}); treat it as unknown, not clean.")

        # Archives inside archives (Office files are ZIP packages too)
        if complete and family == "zip":
            st.archive["nested_archives"] += 1
            if depth + 1 > lim.max_depth:
                flags.append("nested_depth_limit")
                st.partial = True
                st.note(f"A nested archive ({entry['path']}) was not opened: depth limit {lim.max_depth}.")
            else:
                _add(st, entry)
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as inner:
                        _walk(inner, f"{entry['path']}!/", depth + 1, st)
                except Exception as exc:
                    flags.append("nested_unreadable")
                    st.partial = True             # something inside was not examined: the result is incomplete
                    kind = "Office document" if entry["path"].lower().endswith(OFFICE_EXTS) else "nested archive"
                    st.note(f"{entry['path']}: this {kind} is damaged or malformed and could not be opened "
                            f"({type(exc).__name__}); its contents were not inspected. Treat it as unknown, not clean.")
                continue
        _add(st, entry)
    for e in st.members:
        for f in e["flags"]:
            if f in ("executable_or_script", "type_mismatch", "external_relationship", "vba_project", "path_traversal", "absolute_path",
                     "excel4_macro_sheet", "encoded_executable", "encoded_content", "double_extension"):
                st.flags.add(f)


NS_URL_RE = re.compile(r"(?i)\b(?:https?|urn)://?(?:[a-z0-9-]+\.)*(?:" + "|".join(re.escape(h) for h in oc.NAMESPACE_HOSTS)
                       + r")\b[^\s\"'<>]*")


def _scan_text(raw_name: str, ext: str, data: bytes, entry: dict[str, Any], flags: list[str], st: _State) -> str:
    """Return the text worth scanning for indicators. XML is read structurally; schema identifiers are dropped."""
    text = _decode(data)
    lname = raw_name.replace("\\", "/").lower()
    looks_xml = ext in ("xml", "rels", "vml") or text.lstrip("\ufeff \r\n\t").startswith("<?xml")
    if not looks_xml:
        return text
    root, problem = oc.parse_xml(data)
    if root is None:
        flags.append(problem)
        return NS_URL_RE.sub(" ", text)          # plain-text fallback, cannot expand entities
    office = st.office
    if ext == "rels":
        for rel in oc.relationships(root):
            if not rel["external"] or not rel["target"].lower().startswith(("http://", "https://", "file:", "\\\\")):
                continue
            target = rel["target"][:500]
            if rel["type"] == "hyperlink":
                st.iocs["urls"] = _dedupe(st.iocs["urls"] + [target], st.limits.max_iocs) if target.lower().startswith("http") else st.iocs["urls"]
                continue
            if "externallinks/_rels/" in lname or rel["type"] in ("externallinkpath", "externallink"):
                office["external_links"] = _dedupe(office["external_links"] + [target], 20)
            entry["external_targets"] = _dedupe(entry["external_targets"] + [target], 10)
            if "external_relationship" not in flags:
                flags.append("external_relationship")
            if target.lower().startswith("http"):
                st.iocs["urls"] = _dedupe(st.iocs["urls"] + [target], st.limits.max_iocs)
        return ""                                   # relationship types and internal targets are not indicators
    if lname.endswith("xl/workbook.xml"):
        hidden, very = oc.workbook_sheets(root)
        office["hidden_sheets"] = _dedupe(office["hidden_sheets"] + hidden, 50)
        office["very_hidden_sheets"] = _dedupe(office["very_hidden_sheets"] + very, 50)
    if "xl/macrosheets/" in lname:
        office["macro_sheets"] = _dedupe(office["macro_sheets"] + [display_name(raw_name)[:200]], 50)
        flags.append("excel4_macro_sheet")
    if "xl/worksheets/" in lname or "xl/macrosheets/" in lname:
        office["risky_formulas"] = (office["risky_formulas"] + oc.formulas(root))[:50]
    if lname.endswith(("docprops/core.xml", "docprops/app.xml")):
        office["metadata"].update(oc.metadata(root))
    return oc.xml_text(root)


def _office_hidden(zf: zipfile.ZipFile, prefix: str, st: _State) -> None:
    """For a Word or Excel package, list text a reader would not see (hidden rows/columns/runs, white or tiny fonts)."""
    infos = {i.filename: i for i in zf.infolist()[: st.limits.max_members]}
    if "xl/workbook.xml" not in infos and "word/document.xml" not in infos:
        return

    def read(name: str) -> bytes | None:
        info = infos.get(name)
        if (info is None or info.flag_bits & ENCRYPTED_FLAG or info.file_size > st.limits.max_member_read
                or (info.compress_size and info.file_size / info.compress_size > st.limits.max_ratio and info.file_size > 100_000)
                or st.total_read + info.file_size > st.limits.max_total_read):
            return None
        try:
            with zf.open(info) as fh:
                data = fh.read(info.file_size)
        except Exception:
            return None
        st.total_read += len(data)
        return data

    try:
        items = oc.xlsx_hidden(read) if "xl/workbook.xml" in infos else oc.docx_hidden(read)
    except Exception as exc:                       # malformed package: note it, never fail the inspection
        st.note(f"Hidden-content check could not complete ({type(exc).__name__}).")
        return
    where = prefix.rstrip("!/") or "attachment"
    for it in items:
        if len(st.office["hidden_content"]) >= oc.MAX_HIDDEN:
            break
        st.office["hidden_content"].append({**it, "where": f"{where}: {it['where']}"})


def _decode_payloads(text: str, entry: dict[str, Any], flags: list[str], st: _State, depth: int) -> None:
    """Decode bounded base64 runs in memory; record type, size, hash and indicators. Decoded text is never stored."""
    if depth > 2:
        return
    for blob in oc.candidate_blobs(text):
        if len(entry["decoded"]) >= oc.MAX_BLOBS or st.decoded_total >= oc.MAX_DECODED_TOTAL:
            st.note("Some encoded content was not decoded: the decoding budget was reached.")
            return
        raw = oc.decode_blob(blob)
        if not raw or len(raw) < 32:
            continue
        kind, meaningful = oc.classify_decoded(raw)
        if not meaningful:
            continue
        st.decoded_total += len(raw)
        rec: dict[str, Any] = {"type": kind, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                               "depth": depth, "script_markers": [], "indicators": 0, "text": ""}
        family = kind.split()[0]
        if family in EXEC_FAMILIES:
            flags.append("encoded_executable") if "encoded_executable" not in flags else None
        if kind == "text" or family in ("html", "script", "rtf"):
            inner = raw[: st.limits.max_text_scan].decode("utf-8", errors="replace")
            found = extract_iocs(NS_URL_RE.sub(" ", inner), st.names, st.limits.max_iocs)
            rec["indicators"] = sum(len(v) for v in found.values())
            for k in st.iocs:
                st.iocs[k] = _dedupe(st.iocs[k] + found[k], st.limits.max_iocs)
            rec["script_markers"] = [n for n, rx in SCRIPT_MARKERS.items() if rx.search(inner)]
            rec["text"] = oc.printable_preview(inner)        # bounded preview for the analyst; removed from redacted exports
            entry["decoded"].append(rec)
            _decode_payloads(inner, entry, flags, st, depth + 1)
        elif family in ("png", "jpeg", "gif"):
            continue                                # embedded images are ordinary in documents
        else:
            entry["decoded"].append(rec)
        if "encoded_content" not in flags:
            flags.append("encoded_content")


PDF_ACTIVE = {"pdf_javascript", "pdf_launch_action", "pdf_submit_form", "pdf_xfa", "pdf_embedded_file",
              "pdf_open_action", "pdf_obfuscated_names", "pdf_embedded_executable"}


def _inspect_pdf(data: bytes, entry: dict[str, Any], flags: list[str], st: _State) -> None:
    """Parse a PDF in memory (see pdf_content): text for indicators and payloads, hidden text, active content."""
    lim = st.limits
    where = entry["path"] or "attachment"
    r = pc.analyze_pdf(data, deadline=st.deadline)
    pdf_flags = list(r["flags"])
    if any(e["type"].split()[0] in EXEC_FAMILIES for e in r["embedded"]):
        pdf_flags.append("pdf_embedded_executable")
    entry["content_flags"] = sorted(set(entry["content_flags"]) | set(pdf_flags))
    entry["pdf"] = {"pages": r["pages"], "encrypted": r["encrypted"], "ocr_pages": r["ocr_pages"][:50],
                    "unreadable_glyphs": r["unreadable_glyphs"], "embedded": r["embedded"][:10]}
    for n in r["notes"]:
        st.note(f"{where}: {n}")
    if r["partial"]:
        st.partial = True
    for h in r["hidden"]:
        if len(st.office["hidden_content"]) >= oc.MAX_HIDDEN:
            break
        st.office["hidden_content"].append({**h, "where": f"{where}: {h['where']}"})
    # Indicators: link annotations (parsed, plus a raw scan in case the structure is damaged), text and JavaScript.
    uris = r["uris"] + [m.decode("latin-1", "replace") for m in PDF_URI.findall(data[: lim.max_member_read])]
    st.iocs["urls"] = _dedupe(st.iocs["urls"] + [u for u in uris if u.lower().startswith(("http://", "https://"))], lim.max_iocs)
    scan = (r["text"] + "\n" + r["js"])[: lim.max_text_scan]
    if scan.strip():
        found = extract_iocs(scan, st.names, lim.max_iocs)
        for k in st.iocs:
            st.iocs[k] = _dedupe(st.iocs[k] + found[k], lim.max_iocs)
        _decode_payloads(scan, entry, flags, st, depth=1)
    if r["js"]:
        entry["script_markers"] = [n for n, rx in SCRIPT_MARKERS.items() if rx.search(r["js"])]


def _inspect_single_pdf(data: bytes, filename: str, result: dict[str, Any], limits: InspectLimits) -> dict[str, Any]:
    """A PDF attachment (not inside an archive) is reported as one member: the file itself."""
    st = _State(limits)
    entry: dict[str, Any] = {
        "path": display_name(filename)[:300] or "attachment.pdf", "size": len(data), "compressed": len(data), "ratio": 1.0,
        "crc32": "", "flags": [], "sha256": hashlib.sha256(data).hexdigest(), "detected_type": "pdf",
        "content_flags": content_flags(data, "pdf"), "script_markers": [], "external_targets": [], "read": "full",
        "decoded": [], "ext": _ext(filename)}
    st.total_read = len(data)
    _inspect_pdf(data, entry, entry["flags"], st)
    st.members.append(entry)
    result.update(status="partial" if st.partial else "inspected", format="pdf", notes=st.notes,
                  archive={"members": 1, "bytes_read": len(data)}, members=st.members, iocs=st.iocs,
                  flags=sorted(st.flags), office=st.office)
    return result


def _add(st: _State, entry: dict[str, Any]) -> None:
    if len(st.members) < st.limits.max_listed:
        st.members.append(entry)
    else:
        st.omitted += 1


def inspect_archive(data: bytes, filename: str = "", limits: InspectLimits | None = None) -> dict[str, Any]:
    """Inspect a ZIP-format or PDF attachment held in memory. Never raises: failures are reported in the result."""
    limits = limits or InspectLimits()
    result: dict[str, Any] = {"status": "inspected", "format": "zip", "notes": [], "archive": {}, "members": [],
                              "members_omitted": 0, "iocs": {"urls": [], "ips": [], "domains": [], "emails": []},
                              "flags": [], "limits": asdict(limits), "office": {}}
    if detect_file_type(data[:4096]) == "pdf":
        try:
            return _inspect_single_pdf(data, filename, result, limits)
        except Exception as exc:                                    # never let a parser bug end the analysis
            result.update(status="failed", format="pdf", notes=[f"The PDF could not be read ({type(exc).__name__})."])
            return result
    st = _State(limits)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            comment = zf.comment or b""
            _walk(zf, "", 0, st)
            st.archive["comment_bytes"] = len(comment)
    except zipfile.BadZipFile:
        result.update(status="failed", notes=["The file is not a valid ZIP archive (or is truncated)."])
        return result
    except Exception as exc:
        result.update(status="failed", notes=[f"The archive could not be read ({type(exc).__name__})."])
        return result
    if st.archive["declared_total"] > limits.max_declared_total:
        st.note("The archive declares more than the allowed total uncompressed size; content was not read.")
    result.update(status="partial" if st.partial else "inspected", notes=st.notes, archive=st.archive,
                  members=st.members, members_omitted=st.omitted, iocs=st.iocs, flags=sorted(st.flags), office=st.office)
    result["archive"]["bytes_read"] = st.total_read
    return result
