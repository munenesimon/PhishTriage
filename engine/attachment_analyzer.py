"""Attachment metadata checks. Attachments are never opened, previewed, extracted or executed."""
from __future__ import annotations

from engine.context import AnalysisContext
from engine.findings import Category, EvidenceStatus, Finding, Severity

DANGEROUS_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
                 "lnk", "msi", "jar", "cpl", "reg", "iso", "img", "dll", "chm", "one", "appx", "msix"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam", "xltm", "ppam"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "bz2", "cab", "iso", "img"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "rtf"}
EXEC_FAMILIES = {"windows-executable", "elf-executable", "windows-shortcut", "script"}
ARCHIVE_FAMILIES = {"zip", "rar-archive", "7z-archive", "gzip", "bzip2", "iso-image"}
EXT_TYPES = {
    "pdf": {"pdf"}, "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"}, "zip": {"zip"}, "doc": {"ole2"}, "xls": {"ole2"},
    "ppt": {"ole2"}, "png": {"png"}, "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "gif": {"gif"}, "rtf": {"rtf"},
    "txt": {"text"}, "csv": {"text"}, "exe": {"windows-executable"}, "dll": {"windows-executable"},
    "rar": {"rar-archive"}, "7z": {"7z-archive"},
}
MIME_FAMILY = {"application/pdf": "pdf", "image/png": "png", "image/jpeg": "jpeg", "image/gif": "gif",
               "text/plain": "text", "application/zip": "zip", "application/x-zip-compressed": "zip"}


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def analyze_attachments(ctx: AnalysisContext) -> list[Finding]:
    out: list[Finding] = []
    for a in ctx.parsed.attachments:
        ref, grp = f"attachment:{a.index}", f"attachment:{a.index}"
        ext = _ext(a.filename)
        family = a.detected_type.split()[0]
        base = {"filename": a.filename, "declared_mime": a.declared_mime, "detected_type": a.detected_type,
                "sha256": a.sha256, "size": a.size}

        def add(rule: str, sev: Severity, title: str, why: str, status=EvidenceStatus.VERIFIED, **extra) -> None:
            out.append(Finding(rule, Category.ATTACHMENT, sev, title, why, ref, status, {**base, **extra}, signal_group=grp))

        if family in EXEC_FAMILIES:
            add("ATT-001", Severity.HIGH, f"Attachment content is an executable or script ({a.detected_type})",
                "The file's actual content (by signature, not by name) is runnable code. Executables are rarely sent as "
                "legitimate email attachments.")
        if ext in DANGEROUS_EXT:
            add("ATT-003", Severity.HIGH, f"Risky file extension '.{ext}'",
                "This extension is commonly used to run code or mount content and is frequently blocked by mail systems.")
        expected = EXT_TYPES.get(ext)
        declared_family = MIME_FAMILY.get(a.declared_mime)
        mismatch = (expected is not None and family not in expected and family != "empty") or \
                   (declared_family is not None and declared_family != family and family != "empty")
        if mismatch:
            # An executable, or an archive posing as a document/image, is a deliberate disguise
            add("ATT-002", Severity.HIGH if family in EXEC_FAMILIES or family in ARCHIVE_FAMILIES else Severity.MEDIUM,
                "File name, declared type and actual content disagree",
                f"Filename suggests {ext or 'no extension'!r}, the mail declares {a.declared_mime!r}, but the content is "
                f"{a.detected_type!r}. Disguising the true type is a common evasion technique.")
        parts = a.filename.lower().split(".")
        if len(parts) >= 3 and parts[-2] in DOC_EXT and (parts[-1] in DANGEROUS_EXT or parts[-1] in MACRO_EXT or parts[-1] in ARCHIVE_EXT):
            add("ATT-004", Severity.HIGH if parts[-1] in DANGEROUS_EXT else Severity.MEDIUM, "Double extension disguises the file type",
                f"The name looks like a .{parts[-2]} file but really ends in .{parts[-1]}.")
        flags = set(a.filename_flags)
        if "bidi_override" in flags:
            add("ATT-005", Severity.HIGH, "Filename contains a text-direction override",
                "Unicode direction-override characters can make a file name display with a harmless-looking extension.",
                original=a.raw_filename.encode("unicode_escape").decode())
        elif flags & {"control_characters", "path_components"}:
            add("ATT-005", Severity.MEDIUM, "Filename contains control characters or path components",
                "Unusual characters or path separators in a filename can be used for display spoofing or traversal.",
                flags=sorted(flags), original=a.raw_filename.encode("unicode_escape").decode())
        if "zip_encrypted_entries" in a.content_flags:
            add("ATT-006", Severity.MEDIUM, "Password-protected archive",
                "Encrypted archives cannot be scanned by mail gateways; attackers use them to deliver malware. "
                "Contents were not inspected.")
        elif family == "iso-image" or (ext in ARCHIVE_EXT and family in {"zip", "rar-archive", "7z-archive", "iso-image"} and ext in {"iso", "img"}):
            add("ATT-006", Severity.MEDIUM, "Disk image attachment",
                "Disk images can bypass some download protections when mounted. Contents were not inspected.")
        if {"office_vba_macros", "possible_vba_macros"} & set(a.content_flags) or ext in MACRO_EXT:
            add("ATT-007", Severity.MEDIUM, "Document may contain macros",
                "Macro-capable Office content is a common malware delivery method. The document was not opened.",
                flags=a.content_flags)
        if family == "html" or ext in HTML_EXT:
            sev = Severity.HIGH if "html_password_form" in a.content_flags else Severity.MEDIUM
            add("ATT-008", sev, "HTML attachment" + (" with a password form" if sev == Severity.HIGH else ""),
                "HTML attachments are widely used to host fake sign-in pages locally, bypassing URL reputation checks.",
                flags=a.content_flags)
        if {"pdf_javascript", "pdf_launch_action"} & set(a.content_flags):
            add("ATT-009", Severity.MEDIUM, "PDF contains active content markers",
                "The PDF contains JavaScript or launch-action markers. Presence is a lead, not proof (compressed objects may hide more).",
                flags=a.content_flags)
    return out
