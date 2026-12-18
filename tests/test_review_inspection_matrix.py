"""The inspection test matrix from the external review, one test per row, so each expectation is pinned down."""
import zipfile

import pytest

from engine.attachment_inspector import InspectLimits, inspect_archive
from engine.inspection import inspection_findings
from tests import office_fixtures as of
from tests.builders import analyse, ids, make
from tests.test_hidden_content import STYLES, cell, sheet
from tests.test_inspector import mark_first_encrypted, members, zbytes

BASE = [("From", "a@sender.example"), ("To", "me@corp.example"), ("Subject", "files")]


def rules(r, name="x.zip"):
    return {f.rule_id for f in inspection_findings({"attachment:1": {**r, "filename": name, "attachment_sha256": "a" * 64}})}


def white_book(text):
    return of.xlsx(extra={"xl/styles.xml": STYLES, "xl/worksheets/sheet1.xml": sheet('<row r="1">' + cell("C4", 1, text) + "</row>")})


def test_normal_workbook_has_no_hidden_text_alert():
    r = inspect_archive(of.xlsx(cells=["Region", "Total", "North", "1200"], extra={"xl/styles.xml": STYLES}))
    assert r["office"]["hidden_content"] == [] and not {"INS-016", "INS-012"} & rules(r)


def test_white_font_in_excel_is_a_hidden_text_finding():
    assert "INS-016" in rules(inspect_archive(white_book("look here")))


def test_base64_payload_in_a_workbook_is_an_encoded_content_finding():
    r = inspect_archive(of.xlsx(cells=["Notes", of.b64(of.PS_PAYLOAD)]))
    assert "INS-012" in rules(r)


@pytest.mark.parametrize("junk", [
    "QUJD" * 15 + "=",                      # wrong padding
    "QUJD" * 15 + "!!!!",                   # illegal characters after a valid run
    "====" * 20,                            # padding only
    "A" * 4001,                             # long, low-variety, not a multiple of 4
    "\u00ff\u00fe" + "QkFE" * 30 + "\x00",  # mixed with odd bytes
])
def test_invalid_base64_never_crashes_and_creates_no_finding(junk):
    r = inspect_archive(of.xlsx(cells=["Notes", junk.replace("\x00", "")]))
    assert r["status"] in ("inspected", "partial") and "INS-012" not in rules(r)


def test_zip_renamed_as_pdf_is_a_file_type_mismatch():
    z = zbytes([("invoice.txt", "hello")])
    _, out, _ = analyse(make(BASE, attachments=[(z, "application", "pdf", "invoice.pdf")]))
    assert "ATT-002" in ids(out.findings)


def test_nested_zip_containing_excel_is_inspected_recursively():
    inner = zbytes([("Money.xlsx", white_book("concealed at depth two"))], compression=zipfile.ZIP_STORED)
    r = inspect_archive(zbytes([("inner.zip", inner)]))
    hid = r["office"]["hidden_content"]
    assert [h["text"] for h in hid] == ["concealed at depth two"] and hid[0]["where"].startswith("inner.zip!/Money.xlsx")
    assert "INS-016" in rules(r)


def test_deeply_nested_archives_stop_at_the_depth_limit():
    z = zbytes([("payload.exe", b"MZ\x90\x00")])
    for i in range(6):
        z = zbytes([(f"l{i}.zip", z)])
    r = inspect_archive(z, limits=InspectLimits(max_depth=3))
    assert r["status"] == "partial" and not any(p.endswith("payload.exe") for p in members(r))
    assert any("depth limit" in n for n in r["notes"])


def test_password_protected_archive_is_reported_as_uninspectable():
    r = inspect_archive(mark_first_encrypted(zbytes([("Money.xlsx", white_book("secret"))])))
    assert members(r)["Money.xlsx"]["read"] == "encrypted" and "INS-007" in rules(r)
    assert r["office"]["hidden_content"] == []          # nothing was read, so nothing is claimed either way


def test_large_archive_respects_size_and_expansion_limits():
    bomb = zbytes([("big.txt", b"\x00" * 30_000_000)])
    r = inspect_archive(bomb, limits=InspectLimits())
    assert len(bomb) < 100_000 and r["status"] in ("partial", "inspected")
    assert "bomb_risk" in r["flags"] or any("ratio" in n or "budget" in n for n in r["notes"])


@pytest.mark.parametrize("cut", [30, 200, 0.5])
def test_malformed_office_document_fails_safely_with_a_reason(cut):
    book = white_book("x")
    data = book[: int(len(book) * cut)] if isinstance(cut, float) else book[:cut]
    r = inspect_archive(zbytes([("broken.xlsx", data)]))
    assert r["status"] == "partial"                       # incomplete, never reported as fully inspected
    assert members(r)["broken.xlsx"]["sha256"]            # still hashed and listed
    assert any(n.startswith("broken.xlsx: this Office document is damaged") and "not clean" in n for n in r["notes"])


def test_word_document_hidden_text_is_detected():
    w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    doc = (f'<?xml version="1.0"?><w:document xmlns:w="{w}"><w:body><w:p><w:r><w:t>Hello. </w:t></w:r>'
           '<w:r><w:rPr><w:vanish/></w:rPr><w:t>invisible instructions</w:t></w:r></w:p></w:body></w:document>')
    assert "INS-016" in rules(inspect_archive(of.docx(extra={"word/document.xml": doc})))
