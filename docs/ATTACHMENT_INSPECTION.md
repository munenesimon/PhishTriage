# Static attachment inspection

Optional and **off by default** (Settings > "Inspect the contents of PDF and ZIP-type attachments"). It applies to messages you
analyse after switching it on. To inspect an earlier message, analyse the file again.

## What it does
Opens ZIP and ZIP-based files (Office documents) and PDFs **in memory** and reports, for every member: its path, size,
compression ratio, CRC, real file type (by content, not name), SHA-256 and static markers. It also extracts
indicators (URLs, public IPs, domains, emails) from text, scripts, Office relationship files and PDF links.

Findings (all explainable and scored through `config/scoring_rules.json`):
| Rule | Meaning |
|---|---|
| INS-001 | decompression-bomb pattern (huge ratio or declared size); the content was not fully read |
| INS-002 | path-traversal or absolute member names ("zip slip") |
| INS-003 | an executable, script or shortcut inside the archive |
| INS-004 | a member's name does not match its content (the "don't trust your eyes" case) |
| INS-005 | an Office document that loads remote content (remote template injection) |
| INS-006 | script markers (PowerShell, download calls, WScript...): a lead, not proof |
| INS-007 | password-protected members: unavailable evidence, never "clean" |
| INS-008 | embedded VBA macro project |
| INS-009 | inspection incomplete, failed or timed out: unknown, never "clean" |
| INS-011 | indicators found inside (informational) |
| INS-012 | an encoded (base64) payload decoded in memory: high if it is an executable, medium if it holds script markers or indicators |
| INS-013 | hidden worksheets (low) or "very hidden" worksheets (medium) |
| INS-014 | an Excel 4.0 (XLM) macro sheet |
| INS-016 | text a reader of the document would not see: Excel white/tiny font, ';;;' format, hidden rows or columns; Word hidden (vanish), white or tiny runs |
| INS-015 | formulas that run commands or contact the network (EXEC, CALL, REGISTER, WEBSERVICE, HYPERLINK...) or links to external workbooks |

## Office documents (added in 1.3)
* XML parts are read structurally. Namespace declarations, schema locations and relationship *types* are schema
  identifiers, not indicators, so `w3.org`, `schemas.openxmlformats.org` and similar never appear as findings.
* Worksheet cells, Word text and document properties (creator, last modified by, company, title) are read. Properties
  are shown as written by whoever made the file: they are easily forged, and redacted exports mask them.
* Relationships: an ordinary hyperlink becomes an indicator; only relationships that load content when the file is opened
  (attached templates, OLE objects, frames, sub-documents, external workbook links) are flagged as remote content.
* Any XML containing a DOCTYPE or ENTITY declaration is refused by the parser and scanned as plain text instead.
* Base64 runs of 40+ characters are decoded in memory (at most 10 per member, 2 MB in total, two levels deep). Tokens
  inside URLs, hex digests, repetitive runs, binary noise and embedded images are ignored. Results keep the decoded type,
  size, SHA-256, script markers, indicators and (since 1.4) a preview of up to 1,000 characters of readable text, shown
  defanged in the app and the PDF and removed from redacted exports.
* Hidden content (since 1.4): cells and runs a reader would not see are listed with where they are, the technique and the
  text (up to 300 characters each, 30 places). A white font is reported even though a cell fill could make it readable,
  so treat it as a lead.
* The generic "multiple extensions" flag on member names is replaced by `double_extension`, which only fires for a
  document-looking name ending in a runnable or archive extension (so `document.xml.rels` is no longer flagged).

## PDFs (added in 1.5)
PDF attachments, and PDFs inside archives, are parsed by `engine/pdf_content.py`, a small reader written for this tool
(no third-party PDF library). It reads every object, including ones packed in compressed object streams, decodes
content streams (Flate, ASCIIHex, ASCII85, RunLength) and interprets page and form drawing instructions without
rendering anything. From that it reports:
* **text**, scanned for indicators and for base64 payloads like any other text;
* **hidden text** (INS-016): invisible render modes 3 and 7, white text where nothing dark has been painted beneath it,
  text at 1pt or smaller (after scaling), text squeezed below 5% width, text placed outside the visible page, and text
  in layers that are switched off;
* **active content** (INS-017), found from the parsed structure, so compressed objects and names disguised with
  `#xx` escapes are not missed: JavaScript (its code is scanned for script markers and indicators, never run), launch
  actions, form submission, XFA forms, actions that run on opening, and embedded files (hashed and typed; an embedded
  executable is high severity). A plain "open at page 1" action on its own is not a finding;
* **link annotations**, wherever they sit in the structure.

Not counted as hidden: invisible text drawn over a page-sized image. That is how searchable scans (OCR) work, so those
pages are listed as "OCR text layer" instead. Encrypted PDFs are reported as unknown (`INS-009`): their text cannot be
read without decrypting, which this tool does not do. Fonts without a Unicode map are reported as "unreadable
characters" rather than guessed.

Limits inside the PDF reader: 20,000 objects, 8 MB per decoded stream and 48 MB per file, 400,000 drawing operations,
5,000 form drawings, forms nested 4 deep, 300 pages, plus the inspector's time budget. Reaching any of them makes the
result `partial`, never clean. It was tested against PDFs written by ReportLab, Chromium, LibreOffice and qpdf
(object streams, encryption) and against corrupted and deliberately hostile files.

## What it never does
* extract to disk, open with another program, preview, or run anything;
* store attachment bytes: they are held in memory only during analysis and dropped afterwards. Reports keep hashes,
  member names, flags, indicators and short previews of hidden or decoded text (removed from redacted exports);
* read a member that looks like a decompression bomb beyond a 4 KB sample, or read encrypted members;
* follow nested archives beyond depth 2, or read more than 20 MB in total.

## How it is contained
1. **Separate process.** The inspector runs as its own Python process (`python -I`, so environment variables and user
   site-packages are ignored) with a **hard timeout** (20 s). The child receives a minimal environment: no API keys,
   tokens or proxy settings. The process works in a throw-away empty directory.
2. **POSIX (Linux/macOS):** before parsing, the child sets limits on CPU time, address space and **file size (zero, so it
   cannot create or grow files)**.
3. **Windows:** the standard library has no equivalent of these limits, so on Windows containment is the hard
   timeout, the minimal environment, and the inspector's own byte, member, ratio and depth limits. A hard memory cap on
   Windows (a Job Object) is not implemented yet.
4. **Untrusted output.** The parent rebuilds the child's result from a whitelist of fields with bounded sizes, so even a
   compromised child cannot return oversized or malformed data.
5. **Failure is visible.** A crash, timeout or unreadable result becomes an `INS-009` finding (unknown), and the rest of
   the analysis carries on.

## Honest limits
* Static inspection finds structure and indicators. It does not run code, so it cannot see behaviour such as what a
  script downloads. For that, use a real isolated sandbox (the planned Windows Sandbox hand-off, or an online sandbox
  through an explicit-consent lookup).
* Only ZIP-format files and PDFs are opened. RAR, 7z, ISO and OLE2 (old .doc/.xls) are not parsed yet; they are listed
  as "not inspected", never as clean.
* PDF: text hidden *under* an opaque image or shape drawn later, text clipped away by a clipping path, white text on
  a dark image that is only partly behind it, and text drawn with LZW or image-type filters are not detected. Text in
  fonts without a Unicode map cannot be read. Annotation and form-field text (as opposed to page text) is not read.
* Only base64 is decoded. XOR, compression inside text, character-code tricks and steganography are not.
* Bare domain-looking text is matched conservatively (known public suffixes only), so unusual domains in plain text can
  be missed; hosts inside explicit URLs are always captured.
* Parsing hostile archives is itself a risk. That is why it is opt-in, bounded and out-of-process.
