"""PDF investigation report (ReportLab, pure Python).

Safety properties
* Indicators are defanged by default; a deliberate raw view exists but is still plain text (never a link).
* Every email-derived string is XML-escaped before reaching ReportLab's markup parser.
* Characters outside Latin-1 are shown as <U+XXXX>, so homograph characters are visible rather than
  silently rendered (or dropped) by the font.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from config.user_config import UserConfig
from engine.defang import defang, defang_text
from engine.indicator_roles import ORDER, url_class, url_label
from engine.ip_intelligence import geo_text, row_network, row_place
from engine.risk_scoring import score_text
from engine.watchlist import build_watchlist
from integrations.findings import detection_text, freshness_summary, lookup_status_text, result_age

BAND_COLOURS = {"low": "#2e7d32", "medium": "#ef6c00", "high": "#c62828", "inconclusive": "#546e7a"}
SEV_COLOURS = {"high": "#c62828", "medium": "#ef6c00", "low": "#6d6d6d", "info": "#9e9e9e"}


def safe(text: Any, limit: int | None = None) -> str:
    """Escape for ReportLab markup and make characters outside the PDF font explicit.

    Latin-1 plus the typographic punctuation the standard PDF fonts can draw (curly quotes, dashes, ellipsis, euro,
    bullet) are shown as they are; anything else, including look-alike letters from other scripts and emoji, is
    written as <U+XXXX> so a homograph can never pass for a Latin letter in the report."""
    s = "" if text is None else str(text)
    if limit and len(s) > limit:
        s = s[:limit] + "..."
    s = "".join(ch if (ch in "\n\t" or 32 <= ord(ch) < 127 or 160 <= ord(ch) <= 255 or ch in TYPOGRAPHY)
                else f"<U+{ord(ch):04X}>" for ch in s)
    return escape(s)


TYPOGRAPHY = set("\u2018\u2019\u201c\u201d\u2013\u2014\u2026\u20ac\u2022")


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=base["Title"], fontSize=20, spaceAfter=4, alignment=0),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, spaceBefore=10, spaceAfter=4, keepWithNext=1),
        "body": ParagraphStyle("b", parent=base["BodyText"], fontSize=9, leading=12),
        "small": ParagraphStyle("s", parent=base["BodyText"], fontSize=8, leading=10, wordWrap="CJK"),
        "mono": ParagraphStyle("m", parent=base["Code"], fontName="Courier", fontSize=7.5, leading=9.5, wordWrap="CJK"),
        "cell": ParagraphStyle("c", parent=base["BodyText"], fontSize=7.5, leading=9.5, wordWrap="CJK"),
        "bullet": ParagraphStyle("bl", parent=base["BodyText"], fontSize=9, leading=12, leftIndent=10, bulletIndent=0),
    }


def _table(rows: list[list[Any]], widths: list[float], st: dict[str, ParagraphStyle], header: bool = True) -> Table:
    data = [[c if not isinstance(c, str) else Paragraph(c, st["cell"]) for c in row] for row in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#bdbdbd")),
             ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eceff1"))]
    t.setStyle(TableStyle(style))
    return t


def _hdr(cells: list[str], st) -> list[Paragraph]:
    return [Paragraph(f"<b>{safe(c)}</b>", st["cell"]) for c in cells]


def build_pdf(report: dict[str, Any], path: Path, *, raw_indicators: bool = False) -> Path:
    st = _styles()
    inv, msg, a = report["investigation"], report["message"], report.get("assessment", {})
    top = msg["messages"][0]
    redacted = bool(report.get("redacted"))
    ind = (lambda s: safe(s)) if raw_indicators else (lambda s: safe(defang(s)))
    W = A4[0] - 30 * mm

    story: list[Any] = [Paragraph("PhishTriage investigation report" + (" (REDACTED EXPORT)" if redacted else ""), st["title"])]
    meta = [
        ["Reference", safe(inv["reference"])], ["Generated", safe(inv.get("generated_at", ""))],
        ["Application / rules version", safe(f"{inv.get('app_version', '')} / {inv.get('rules_version', '')}")],
        ["Source file", safe(inv.get("source_filename", ""))],
        ["Message SHA-256", f'<font face="Courier">{safe(inv["message_sha256"])}</font>'],
    ]
    src = inv.get("source") or {}
    if src:
        fid = {"original": "original bytes", "converted": "converted, not the original bytes",
               "pasted": "pasted text, may differ from the original bytes"}.get(src.get("fidelity"), src.get("fidelity", ""))
        meta.append(["Input", safe(f"{src.get('label', '')} ({fid})" + (f", message {src['index']} of {src['total']}" if src.get("index") else ""))])
        if src.get("container_sha256") and src.get("container_sha256") != inv["message_sha256"]:
            meta.append([("Mailbox" if src.get("format") == "mbox" else "File") + " SHA-256",
                         f'<font face="Courier">{safe(src["container_sha256"])}</font>'])
    meta += [
        ["Indicators shown as", "raw text (analyst view; do not click or paste into a browser)" if raw_indicators else "defanged (hxxp, [.])"],
    ]
    story.append(_table([[Paragraph(f"<b>{k}</b>", st["cell"]), Paragraph(v, st["cell"])] for k, v in meta], [45 * mm, W - 45 * mm], st, header=False))
    for note in (src.get("notes") or [])[:10]:
        story.append(Paragraph(safe(note, 400), st["small"]))

    # --- assessment
    story.append(Paragraph("Assessment", st["h2"]))
    if a.get("status") == "assessed":
        band = a["risk_band"]
        chip = Table([[Paragraph(f'<font color="white"><b>RISK: {safe(band.upper())}</b>  ({safe(score_text(a))})</font>', st["body"]),
                       Paragraph(f"<b>Confidence: {safe(a['confidence'].upper())}</b>", st["body"])]], colWidths=[W * 0.6, W * 0.4])
        chip.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), colors.HexColor(BAND_COLOURS.get(band, "#546e7a"))),
                                  ("BOX", (0, 0), (-1, -1), 0.5, colors.grey), ("TOPPADDING", (0, 0), (-1, -1), 6),
                                  ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        story += [chip, Spacer(1, 4), Paragraph(safe(a["rationale"]), st["body"])]
        story.append(Paragraph("Why this confidence", st["h2"]))
        story += [Paragraph(safe(r), st["bullet"], bulletText="-") for r in a.get("confidence_reasons", [])]
        if a.get("contributions"):
            story.append(Paragraph("Score contributions", st["h2"]))
            titles = {(f["rule_id"], f["evidence_ref"]): f["title"] for f in report.get("findings", [])}
            url_by_ref = {x["ref"]: x["url"] for x in msg["urls"]}
            rows = [_hdr(["Rule", "Finding and evidence", "Weight", "Counted", "After caps", "How it was counted"], st)]
            for c in a["contributions"][:40]:
                rows.append([safe(c["rule_id"]),
                             safe(c.get("title") or titles.get((c["rule_id"], c["evidence_ref"]), ""), 120) + "<br/>" + ind(c["evidence_ref"])
                             + (" " + ind(url_by_ref[c["evidence_ref"]]) if c["evidence_ref"] in url_by_ref else ""),
                             f"{c['weight']:g}", f"{c['counted_points']:g}", f"{c.get('after_caps', c['counted_points']):g}",
                             safe(c.get("note", "")) or "-"])
            story.append(_table(rows, [16 * mm, 55 * mm, 13 * mm, 14 * mm, 17 * mm, W - 115 * mm], st))
            story.append(Paragraph("'After caps' is what each row finally adds; the rows add up to the score. Rows that "
                                   "share a signal group (for example, results for the same site) count once in full "
                                   "and then x0.25.", st["small"]))
            for line in a.get("caps_applied", []):
                story.append(Paragraph("Cap applied: " + safe(line), st["small"]))
        story.append(Paragraph("Recommended actions", st["h2"]))
        story += [Paragraph(safe(x), st["bullet"], bulletText="-") for x in a.get("recommended_actions", [])]
    else:
        story.append(Paragraph("Not assessed.", st["body"]))

    # --- findings
    story.append(Paragraph("Findings", st["h2"]))
    if report.get("findings"):
        rows = [_hdr(["Rule", "Severity", "Evidence", "Finding and rationale", "Ref"], st)]
        for f in report["findings"]:
            sev = f["severity"]
            rows.append([safe(f["rule_id"]), f'<font color="{SEV_COLOURS.get(sev, "#000")}"><b>{safe(sev)}</b></font>',
                         safe(f["evidence_status"]), f"<b>{safe(f['title'])}</b><br/>{safe(f['rationale'], 500)}", safe(f["evidence_ref"], 60)])
        story.append(_table(rows, [17 * mm, 17 * mm, 21 * mm, W - 78 * mm, 23 * mm], st))
    else:
        story.append(Paragraph("No findings recorded.", st["body"]))

    # --- authentication
    auth = report.get("authentication") or {}
    story.append(Paragraph("Authentication evidence", st["h2"]))
    rows = [_hdr(["Check", "Status", "Result", "Source"], st)]
    for m in ("spf", "dkim", "dmarc"):
        x = auth.get(m, {"status": "unavailable"})
        rows.append([m.upper(), safe(x.get("status")), safe(x.get("result") or "-"), safe(x.get("source") or "-")])
    dl = auth.get("dkim_local")
    if dl:
        rows.append(["DKIM (local)", safe(dl.get("status")), safe(", ".join(f"d={s['d']}:{s['result']}" for s in dl.get("signatures", [])) or "-"),
                     safe(dl.get("note") or "verified locally")])
    story.append(_table(rows, [28 * mm, 28 * mm, 45 * mm, W - 101 * mm], st))
    story.append(Paragraph("Only results tied to a trusted receiving system, or verified locally, are 'verified'. "
                           "Anything else is unverified and is not scored. " + "Even when verified, a pass only shows which systems sent the message and that the domain allowed them; it says nothing about whether the request or the links are legitimate (a hijacked account passes too).", st["small"]))
    if dl and dl.get("dns_queries"):
        story.append(Paragraph("DNS names queried for local DKIM verification: " + safe(", ".join(dl["dns_queries"])), st["small"]))

    # --- sender & headers
    story.append(Paragraph("Message metadata", st["h2"]))
    def addrs(k: str) -> str:
        return safe(", ".join(f"{x['display_name']} <{x['address']}>".strip() for x in top[k])) or "-"
    rows = [[Paragraph(f"<b>{k}</b>", st["cell"]), Paragraph(v, st["cell"])] for k, v in [
        ("Subject", safe(top["subject"]) or "-"), ("Date", safe(top["date"]) or "-"), ("Message-ID", safe(top["message_id"]) or "-"),
        ("From", addrs("from")), ("Reply-To", addrs("reply_to")), ("Return-Path", addrs("return_path")), ("To", addrs("to")),
        ("Received hops", str(len(top["received"]))), ("Nested messages", str(len(msg["messages"]) - 1)),
        ("Receiving filter (untrusted)", "; ".join(next((f["evidence"].get("verdicts", []) for f in report.get("findings", [])
                                                          if f["rule_id"] == "FLT-001"), [])) or "-")]]
    story.append(_table(rows, [30 * mm, W - 30 * mm], st, header=False))

    # --- indicators
    story.append(Paragraph("Extracted indicators", st["h2"]))
    if msg["urls"]:
        brands = {w.domain for w in build_watchlist(UserConfig()) if w.kind == "brand"}
        rows = [_hdr(["Ref", "URL", "Role in the message", "Found in", "Link text"], st)]
        for u in sorted(msg["urls"][:200], key=lambda u: ORDER.index(url_class(u, brands))):
            rows.append([safe(u["ref"]), ind(u["url"]), safe(url_label(u, brands), 100), safe(", ".join(u["sources"])),
                         safe(" | ".join(u["anchor_texts"]), 120)])
        story.append(_table(rows, [13 * mm, W - 113 * mm, 36 * mm, 28 * mm, 36 * mm], st))
        story.append(Paragraph("Sorted by role: links the reader is asked to follow first, then icons, email addresses "
                               "and images.", st["small"]))
    else:
        story.append(Paragraph("No URLs.", st["small"]))
    story.append(Spacer(1, 4))
    story.append(Paragraph("<b>Domains:</b> " + (", ".join(ind(d) for d in msg["domains"]) or "none"), st["small"]))
    story.append(Paragraph("<b>IP addresses:</b> " + (", ".join(f"{ind(i['ip'])} ({'public' if i['is_public'] else 'non-public'}{', ' + safe(geo_text(i.get('geo'))) if i.get('geo') else ''})" for i in msg["ips"]) or "none"), st["small"]))

    located = report.get("ip_locator") or []
    if located:
        story.append(Paragraph("IP addresses (located offline; context only, not scored)", st["h2"]))
        rows = [_hdr(["IP", "Scope", "Found in", "Country / AS", "Approx. place", "Note"], st)]
        for r in located[:100]:
            rows.append([ind(r["ip"]), safe(r["scope"]), safe(", ".join(r["found_in"]), 120), safe(row_network(r)),
                         safe(row_place(r)), safe(r["note"])])
        story.append(_table(rows, [30 * mm, 24 * mm, 36 * mm, 38 * mm, 25 * mm, W - 153 * mm], st))
    if msg.get("relays"):
        story.append(Paragraph("<b>Mail relays (hop 1 = most recent; as written in the Received headers, not verified):</b> "
                               + "; ".join(
            f"{r['hop']}: " + (ind(r["rdns"] or r["from_host"]) or "-") + (f" [{ind(r['ip'])}{', ' + safe(geo_text(r.get('geo'))) if r.get('geo') else ''}]" if r["ip"] else "")
            + (" &rarr; " + safe(r["by_host"]) if r["by_host"] else " (receiving system not named)") for r in msg["relays"]),
            st["small"]))

    hc = report.get("hidden_content") or {}
    if any(hc.get(k) for k in ("hidden_text", "invisible_chars", "decoded")):
        story.append(Paragraph("Hidden and encoded text in the message", st["h2"]))
        for h in hc.get("hidden_text", [])[:20]:
            story.append(Paragraph(f"<b>{safe(h['technique'])}</b> ({h['chars']} chars, {safe(h['where'])}): " + safe(defang_text(h["text"]), 300), st["small"]))
        for i in hc.get("invisible_chars", []):
            story.append(Paragraph(f"<b>Invisible characters in the {safe(i['where'])}:</b> " + safe(", ".join(f"{k} x{v}" for k, v in i["counts"].items())), st["small"]))
        for d in hc.get("decoded", [])[:10]:
            story.append(Paragraph(f"<b>Decoded ({safe(d['where'])}, {safe(d['type'])}, {d['size']} bytes):</b> " + safe(defang_text(d.get("text") or ""), 400), st["small"]))

    # --- attachments
    story.append(Paragraph("Attachments (metadata only; never opened or stored)", st["h2"]))
    if msg["attachments"]:
        rows = [_hdr(["Ref", "Name", "Declared / detected", "Size", "SHA-256", "Flags"], st)]
        for x in msg["attachments"]:
            rows.append([safe(x["ref"]), safe(x["filename"], 60), safe(f"{x['declared_mime']} / {x['detected_type']}"), safe(x["size"]),
                         f'<font face="Courier">{safe(x["sha256"])}</font>', safe(", ".join(x["filename_flags"] + x.get("content_flags", [])))])
        story.append(_table(rows, [12 * mm, 28 * mm, 34 * mm, 14 * mm, W - 112 * mm, 24 * mm], st))
    else:
        story.append(Paragraph("None.", st["small"]))

    # --- attachment contents (static inspection)
    ins = (report.get("inspection") or {})
    if ins.get("enabled"):
        story.append(Paragraph("Attachment contents (static inspection; nothing was extracted or run)", st["h2"]))
        for ref, r in (ins.get("results") or {}).items():
            story.append(Paragraph(f"<b>{safe(ref)}</b> {safe(r.get('filename', ''))}: {safe(r['status'])}", st["body"]))
            if r.get("isolation"):
                story.append(Paragraph("Isolation: " + safe(r["isolation"]), st["small"]))
            for n in r.get("notes", []):
                story.append(Paragraph(safe(n), st["small"]))
            if r.get("members"):
                rows = [_hdr(["Member", "Type", "Size", "Flags", "SHA-256"], st)]
                for m in r["members"][:60]:
                    rows.append([safe(m["path"], 70), safe(m.get("detected_type") or "-", 40), safe(m["size"]),
                                 safe(", ".join(m["flags"] + m["script_markers"] + m["content_flags"]), 80),
                                 f'<font face="Courier">{safe((m.get("sha256") or "-")[:16])}</font>'])
                story.append(_table(rows, [48 * mm, 30 * mm, 14 * mm, W - 124 * mm, 32 * mm], st))
                story.append(Paragraph("SHA-256 values in this table are shortened to their first 16 characters to fit the "
                                       "page. Full values are in the JSON export and in the app.", st["small"]))
                if len(r["members"]) > 60:
                    story.append(Paragraph(f"... {len(r['members']) - 60} more member(s) not shown.", st["small"]))
            for m in r.get("members") or []:
                pm = m.get("pdf")
                if pm:
                    bits = [f"{pm['pages']} page(s)"] + (["encrypted: text not examined"] if pm["encrypted"] else []) + (
                        [f"OCR text layer on page(s) {', '.join(map(str, pm['ocr_pages'][:10]))} (not counted as hidden)"] if pm["ocr_pages"] else []) + (
                        [f"{pm['unreadable_glyphs']} unreadable character(s)"] if pm["unreadable_glyphs"] else []) + [
                        f"embedded {e['type']} ({e['size']} bytes)" for e in pm["embedded"]]
                    story.append(Paragraph(f"<b>PDF {safe(m['path'], 60)}:</b> " + safe("; ".join(bits), 400), st["small"]))
            office = r.get("office") or {}
            md = office.get("metadata") or {}
            if md:
                story.append(Paragraph("<b>Document properties</b> (set by the file's creator; easily forged): " + "; ".join(
                    f"{safe(k.replace('_', ' '))}: {safe(v, 80)}" for k, v in md.items()), st["small"]))
            for label, key in (("Hidden sheets", "hidden_sheets"), ("Very hidden sheets", "very_hidden_sheets"),
                               ("Excel 4.0 macro sheets", "macro_sheets")):
                if office.get(key):
                    story.append(Paragraph(f"<b>{label}:</b> " + safe(", ".join(office[key]), 300), st["small"]))
            if office.get("external_links"):
                story.append(Paragraph("<b>External workbook links:</b> " + ", ".join(ind(u) for u in office["external_links"][:10]), st["small"]))
            for f in (office.get("risky_formulas") or [])[:10]:
                story.append(Paragraph(f"<b>Formula ({safe(f['function'])}):</b> " + safe(defang_text(f["formula"]), 200), st["small"]))
            for h in (office.get("hidden_content") or [])[:20]:
                story.append(Paragraph(f"<b>Hidden ({safe(h['technique'])}) at {safe(h['where'], 80)}:</b> "
                                       + safe(defang_text(h["text"]), 300), st["small"]))
            dec = [(m["path"], d) for m in r["members"] for d in (m.get("decoded") or [])]
            for p, d in dec[:10]:
                if d.get("text"):
                    story.append(Paragraph(f"<b>Decoded text ({safe(p, 60)}):</b> " + safe(defang_text(d["text"]), 400), st["small"]))
            if dec:
                story.append(Paragraph("<b>Encoded content decoded in memory:</b> " + "; ".join(
                    f"{safe(p, 60)} &rarr; {safe(d['type'])} ({d['size']} bytes" + (", " + safe(", ".join(d["script_markers"])) if d["script_markers"] else "") + ")"
                    for p, d in dec[:10]), st["small"]))
            io = r.get("iocs", {})
            if any(io.get(k) for k in io):
                story.append(Paragraph("<b>Indicators found inside:</b> " + "; ".join(
                    f"{k}: " + ", ".join(ind(v) for v in io[k][:20]) for k in ("urls", "domains", "ips", "emails") if io.get(k)), st["small"]))

    # --- provider results
    pr = report.get("provider_results") or []
    scanners = report.get("scanners") or {}
    if scanners:
        story.append(Paragraph("Local scanners", st["h2"]))
        labels = {"clamav": "ClamAV", "yara": "YARA"}
        for name, sec in scanners.items():
            if sec.get("status") == "unavailable":
                story.append(Paragraph(safe(f"{labels.get(name, name)}: not run. {sec.get('note', '')} Unknown, not clean.", 300), st["small"]))
                continue
            if not sec.get("results"):
                story.append(Paragraph(safe(f"{labels.get(name, name)}: nothing to scan "
                                            f"({'the message has no attachments' if name == 'clamav' else 'no content'})."),
                                       st["small"]))
                continue
            rows = [_hdr(["Scanner", "Target", "Result", "Found"], st)]
            for r in sec.get("results", []):
                found = (", ".join(r.get("signatures", [])) if name == "clamav"
                         else ", ".join(f"{m['rule']} ({m['severity']})" for m in r.get("matches", []))) or "-"
                rows.append([Paragraph(safe(labels.get(name, name)), st["cell"]), Paragraph(safe(f"{r['ref']} {r['name']}", 120), st["cell"]),
                             Paragraph(safe(r["status"].replace("_", " ") + (f" ({r['note']})" if r.get("note") else ""), 160), st["cell"]),
                             Paragraph(safe(found, 300), st["cell"])])
            story.append(_table(rows, [22 * mm, 55 * mm, 45 * mm, W - 122 * mm], st))
        story.append(Paragraph("'Clean' and 'no match' only mean nothing known was found; they are not proof that a file is safe.", st["small"]))

    story.append(Paragraph("Threat-intelligence results", st["h2"]))
    if pr:
        gen = inv.get("generated_at")
        story.append(Paragraph(safe("Freshness at report time: " + freshness_summary(pr, gen) + "."), st["small"]))
        rows = [_hdr(["Provider", "Indicator", "Verdict", "Detections", "Confidence", "Checked (UTC)", "Source / age"], st)]
        for o in pr:
            rows.append([safe(o["provider"]), ind(o["indicator"]), safe(o["verdict"]), safe(detection_text(o)),
                         safe(o.get("confidence") if o.get("confidence") is not None else "-"), safe(o.get("checked_at", ""))[:19],
                         safe(("cache" if o.get("cache_status") == "cache" else "live") + (", " + result_age(o.get("checked_at"), gen) + " old" if result_age(o.get("checked_at"), gen) else ""))])
        story.append(_table(rows, [20 * mm, W - 123 * mm, 20 * mm, 18 * mm, 20 * mm, 28 * mm, 17 * mm], st))
        story.append(Paragraph("'unknown' means the provider had no usable answer. It is not the same as clean.", st["small"]))
    else:
        story.append(Paragraph(lookup_status_text(inv), st["small"]))

    if msg.get("warnings"):
        story.append(Paragraph("Parsing limitations", st["h2"]))
        story += [Paragraph(safe(w), st["bullet"], bulletText="-") for w in msg["warnings"]]

    story.append(Paragraph("Limitations", st["h2"]))
    story += [Paragraph(safe(x), st["bullet"], bulletText="-") for x in report.get("limitations", [])]
    for n in report.get("redaction_notes", []):
        story.append(Paragraph(safe(n), st["small"]))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.grey)
        canvas.drawString(15 * mm, 8 * mm, f"PhishTriage {inv['reference']} - contains sensitive investigation data; handle accordingly.")
        canvas.drawRightString(A4[0] - 15 * mm, 8 * mm, f"Page {doc.page}")
        canvas.restoreState()

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".pdf.tmp")
    doc = SimpleDocTemplate(str(tmp), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm, bottomMargin=16 * mm,
                            title=f"PhishTriage {inv['reference']}", author="PhishTriage", creator="PhishTriage")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    tmp.replace(path)
    return path
