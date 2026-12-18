"""Orchestrate attachment inspection for a parsed message and turn the results into findings."""
from __future__ import annotations

import re
from typing import Any, Callable

from engine.attachment_inspector import PDF_ACTIVE, InspectLimits
from engine.email_parser import ParsedMessage
from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.inspect_runner import failed, run_isolated, run_in_process

MAX_MEMBER_FINDINGS = 12
PDF_ACTIVE_LABELS = {"pdf_javascript": "JavaScript", "pdf_launch_action": "a launch action (can start a program)",
                     "pdf_submit_form": "a form that submits data to an address", "pdf_xfa": "an XFA form",
                     "pdf_embedded_file": "an embedded file", "pdf_open_action": "an action that runs on opening",
                     "pdf_obfuscated_names": "structure names disguised with escape codes",
                     "pdf_embedded_executable": "an embedded executable"}


def empty_inspection(enabled: bool = False) -> dict[str, Any]:
    return {"enabled": enabled, "results": {}}


def inspect_message(parsed: ParsedMessage, *, isolate: bool = True, limits: InspectLimits | None = None,
                    max_attachments: int = 5, runner: Callable[..., dict[str, Any]] | None = None) -> dict[str, Any]:
    """Inspect eligible attachments. Payload bytes are dropped afterwards so they are never stored."""
    limits = limits or InspectLimits()
    run = runner or (run_isolated if isolate else run_in_process)
    results: dict[str, Any] = {}
    done = 0
    for a in parsed.attachments:
        ref = f"attachment:{a.index}"
        if not (a.detected_type.startswith("zip") or a.detected_type == "pdf"):
            results[ref] = failed("skipped", f"Not inspected: the content type '{a.detected_type}' is not supported yet "
                                              "(only PDF, ZIP and ZIP-based files such as Office documents).", limits)
        elif not a.data:
            results[ref] = failed("skipped", "Not inspected: the attachment was too large to keep in memory for inspection "
                                              "or the inspection budget was used up.", limits)
        elif done >= max_attachments:
            results[ref] = failed("skipped", f"Not inspected: only the first {max_attachments} attachments are inspected.", limits)
        else:
            results[ref] = run(a.data, a.filename, limits)
            done += 1
        results[ref]["filename"] = a.filename
        results[ref]["attachment_sha256"] = a.sha256
        a.data = b""                                         # never keep payload bytes beyond this point
    return results


def _f(rule, sev, title, why, ref, status, evidence, group) -> Finding:
    return Finding(rule, Category.ATTACHMENT, sev, title, why, ref[:100], status, evidence, signal_group=group)


def inspection_findings(results: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    member_budget = MAX_MEMBER_FINDINGS
    for ref, r in results.items():
        n = ref.split(":")[1]
        grp = f"attachment:{n}:archive"
        base = {"attachment": r.get("filename", ""), "attachment_sha256": r.get("attachment_sha256", "")}
        if r["status"] in ("failed", "timeout", "partial"):
            out.append(_f("INS-009", Severity.INFO, "Attachment contents only partly inspected",
                          "The inspector could not examine everything (" + " ".join(r["notes"]) + ") so the contents are unknown, "
                          "not clean.", ref, EvidenceStatus.INCONCLUSIVE, {**base, "status": r["status"], "notes": r["notes"]}, None))
        if r["status"] in ("skipped",):
            continue
        flags = set(r["flags"])
        arch = r.get("archive", {})
        if "bomb_risk" in flags:
            out.append(_f("INS-001", Severity.MEDIUM, "Archive looks like a decompression bomb",
                          "A member expands to a vastly larger size than its compressed form (or the declared total is huge). "
                          "Such archives are used to exhaust memory or disk; the content was not fully read.",
                          ref, EvidenceStatus.VERIFIED, {**base, "max_ratio": arch.get("max_ratio"), "declared_total": arch.get("declared_total")}, grp))
        if "path_traversal" in flags:
            names = [m["path"] for m in r["members"] if {"path_traversal", "absolute_path"} & set(m["flags"])][:5]
            out.append(_f("INS-002", Severity.HIGH, "Archive contains path-traversal or absolute member names",
                          "Members named with '..' or absolute paths can overwrite files outside the extraction folder when "
                          "unpacked carelessly ('zip slip'). Nothing was extracted here.", ref, EvidenceStatus.VERIFIED,
                          {**base, "members": names}, grp))
        if arch.get("encrypted_members"):
            out.append(_f("INS-007", Severity.INFO, "Archive members are password-protected",
                          f"{arch['encrypted_members']} member(s) are encrypted, so their contents could not be examined. "
                          "That is unavailable evidence, not a clean result.", ref, EvidenceStatus.UNAVAILABLE,
                          {**base, "encrypted_members": arch["encrypted_members"]}, None))
        for i, m in enumerate(r["members"]):
            if member_budget <= 0:
                break
            mflags = set(m["flags"])
            mref = f"{ref}:{m['path']}"
            mgrp = f"{ref}:member:{i}"
            ev = {**base, "member": m["path"], "detected_type": m["detected_type"], "sha256": m["sha256"], "size": m["size"],
                  "flags": sorted(mflags | set(m["content_flags"]))}
            made = False
            if "executable_or_script" in mflags:
                out.append(_f("INS-003", Severity.HIGH, f"Archive contains an executable or script: {m['path']}",
                              "Runnable code (by file type or extension) was found inside the attachment. It was not extracted or run.",
                              mref, EvidenceStatus.VERIFIED, ev, mgrp)); made = True
            if "type_mismatch" in mflags:
                exe = bool(m["detected_type"]) and m["detected_type"].split()[0] in ("windows-executable", "elf-executable", "windows-shortcut", "script")
                out.append(_f("INS-004", Severity.HIGH if exe else Severity.MEDIUM,
                              f"Member's name does not match its content: {m['path']}",
                              f"The name says '.{m['ext']}' but the content is '{m['detected_type']}'. Disguising the real type is "
                              "a common evasion technique.", mref, EvidenceStatus.VERIFIED, ev, mgrp)); made = True
            if m["script_markers"]:
                out.append(_f("INS-006", Severity.MEDIUM, f"Script markers found in {m['path']}",
                              "The text contains patterns typical of malicious scripts (" + ", ".join(m["script_markers"]) + "). "
                              "These are leads, not proof.", mref, EvidenceStatus.VERIFIED, {**ev, "markers": m["script_markers"]}, mgrp)); made = True
            if "external_relationship" in mflags:
                out.append(_f("INS-005", Severity.HIGH, f"Office document loads remote content: {m['path']}",
                              "A relationship in the document points to an external web address. This is how 'remote template "
                              "injection' fetches malicious content when the document is opened.", mref, EvidenceStatus.VERIFIED,
                              {**ev, "targets": m["external_targets"]}, mgrp)); made = True
            if "vba_project" in mflags:
                out.append(_f("INS-008", Severity.MEDIUM, f"Embedded VBA macro project: {m['path']}",
                              "The document contains a VBA project. Macros are a common malware delivery method.",
                              mref, EvidenceStatus.VERIFIED, ev, mgrp)); made = True
            pdf_active = set(m["content_flags"]) & PDF_ACTIVE
            if pdf_active and (pdf_active - {"pdf_open_action"}):
                high = bool({"pdf_launch_action", "pdf_embedded_executable"} & pdf_active) or (
                    "pdf_javascript" in pdf_active and bool({"pdf_open_action", "pdf_obfuscated_names"} & pdf_active))
                low = pdf_active <= {"pdf_open_action", "pdf_obfuscated_names", "pdf_embedded_file"} and not high
                single = r.get("format") == "pdf"
                out.append(_f("INS-017", Severity.HIGH if high else Severity.LOW if low else Severity.MEDIUM,
                              f"PDF contains active content: {m['path']}",
                              "Parsing the PDF structure (including compressed objects) found: "
                              + ", ".join(PDF_ACTIVE_LABELS[x] for x in sorted(pdf_active)) + ". "
                              + ("JavaScript that runs on opening, or written with disguised names, is a classic exploit and "
                                 "dropper pattern. " if high and "pdf_javascript" in pdf_active else "")
                              + "Nothing was run.", mref, EvidenceStatus.VERIFIED,
                              {**ev, "active": sorted(pdf_active), "embedded": (m.get("pdf") or {}).get("embedded", [])},
                              f"attachment:{n}" if single else mgrp)); made = True
            member_budget -= 1 if made else 0
        office = r.get("office") or {}
        if office.get("very_hidden_sheets") or office.get("hidden_sheets"):
            very = office.get("very_hidden_sheets", [])
            out.append(_f("INS-013", Severity.MEDIUM if very else Severity.LOW,
                          "Workbook has " + ("very hidden" if very else "hidden") + " sheets",
                          ("'Very hidden' sheets cannot be unhidden from Excel's menus and are used to conceal macro or payload "
                           "content. " if very else "Hidden sheets are common in legitimate workbooks but can conceal content. ")
                          + "Sheets: " + ", ".join(very + office.get("hidden_sheets", [])) + ".",
                          ref, EvidenceStatus.VERIFIED, {**base, "hidden": office.get("hidden_sheets", []), "very_hidden": very}, grp + ":sheets"))
        if office.get("macro_sheets"):
            out.append(_f("INS-014", Severity.HIGH, "Workbook contains an Excel 4.0 (XLM) macro sheet",
                          "Excel 4.0 macro sheets run formula-based macros and are a long-standing malware technique that "
                          "VBA-focused scanners can miss. Nothing was run.", ref, EvidenceStatus.VERIFIED,
                          {**base, "macro_sheets": office["macro_sheets"]}, grp))
        risky = office.get("risky_formulas") or []
        links = office.get("external_links") or []
        if risky or links:
            from engine.office_content import HIGH_FUNCS
            high = any(f["function"] in HIGH_FUNCS for f in risky)
            funcs = sorted({f["function"] for f in risky})
            out.append(_f("INS-015", Severity.HIGH if high else Severity.MEDIUM,
                          "Workbook formulas or links reach outside the document",
                          ("Formulas call functions that can run commands or load code (" + ", ".join(funcs) + "). " if high else
                           ("Formulas use functions that contact the network (" + ", ".join(funcs) + "). " if funcs else ""))
                          + (f"The workbook links to {len(links)} external workbook(s). " if links else "")
                          + "Nothing was evaluated.", ref, EvidenceStatus.VERIFIED,
                          {**base, "formulas": risky[:10], "external_links": links[:10]}, grp + ":formulas"))
        hid = office.get("hidden_content") or []
        if hid:
            chars = sum(len(h["text"]) for h in hid)
            linky = any(re.search(r"(?i)https?://|www\.|@[a-z0-9-]+\.[a-z]{2,}|[A-Za-z0-9+/]{40,}", h["text"]) for h in hid)
            out.append(_f("INS-016", Severity.MEDIUM if (linky or chars >= 100) else Severity.LOW,
                          f"Document contains text a reader would not see ({len(hid)} place(s))",
                          "Techniques: " + ", ".join(sorted({t.strip() for h in hid for t in h["technique"].split(",")})) + ". "
                          "Hidden cells, runs and PDF text are used to conceal links, encoded payloads or instructions (including "
                          "instructions aimed at AI assistants that summarise the document); they can also "
                          "be legitimate working notes, so read the text. Hidden text is an indicator, not proof of malicious intent.", ref, EvidenceStatus.VERIFIED,
                          {**base, "places": [{k: h[k] for k in ("where", "technique")} for h in hid[:10]]}, grp + ":hidden"))
        dec = [(m["path"], d) for m in r["members"] for d in (m.get("decoded") or [])]
        if dec:
            exe = [d for _, d in dec if d["type"].split()[0] in ("windows-executable", "elf-executable", "windows-shortcut")]
            active = [d for _, d in dec if d["script_markers"] or d["indicators"] or d["type"].split()[0] in ("script", "html", "zip", "ole2", "pdf", "rtf")]
            if exe or active:
                sev = Severity.HIGH if exe else Severity.MEDIUM
                out.append(_f("INS-012", sev, "Encoded payload found inside the attachment",
                              "Base64-encoded content was decoded in memory: " + "; ".join(
                                  f"{p} -> {d['type']} ({d['size']} bytes)" + (f", markers: {', '.join(d['script_markers'])}" if d["script_markers"] else "")
                                  for p, d in dec[:5]) + ". Hiding code or addresses in encoded text is a common evasion technique. "
                              "Nothing was run, and the decoded text is not stored.", ref, EvidenceStatus.VERIFIED,
                              {**base, "decoded": [{"member": p, **d} for p, d in dec[:10]]}, grp + ":decoded"))
        iocs = r.get("iocs", {})
        if any(iocs.get(k) for k in ("urls", "ips", "domains")):
            out.append(_f("INS-011", Severity.INFO, "Indicators found inside the attachment",
                          f"{len(iocs.get('urls', []))} URL(s), {len(iocs.get('domains', []))} domain(s) and "
                          f"{len(iocs.get('ips', []))} public IP(s) were extracted from the contents.", ref, EvidenceStatus.VERIFIED,
                          {**base, "counts": {k: len(v) for k, v in iocs.items()}}, None))
    return out
