"""Input formats: .eml, Outlook .msg, Apple Mail .emlx, mbox mailboxes and pasted source."""
import random
import struct

import pytest

from engine.email_parser import IngestError, parse_eml
from engine.ingest import MAX_BATCH, detect_format, from_paste, unpack
from engine.msg_reader import MsgError, convert_msg, decompress_rtf, rtf_to_html_or_text
from tests import msg_fixtures as mf
from tests.builders import make

EML = make([("From", "Billing <billing@invoice-portal.example>"), ("To", "me@corp.example"), ("Subject", "Invoice")],
           body="Please pay at https://pay.invoice-portal.example/x\n")


def emlx(raw: bytes) -> bytes:
    plist = b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>flags</key><integer>8590195713</integer></dict></plist>\n'
    return str(len(raw)).encode() + b"        \n" + raw + plist


def mbox(*msgs: bytes) -> bytes:
    return b"".join(b"From MAILER-DAEMON Fri Dec 18 08:12:44 2026\n" + m.rstrip(b"\n") + b"\n\n" for m in msgs)


# --------------------------------------------------------------------------------------------- detection
@pytest.mark.parametrize("data,name,fmt", [
    (EML, "a.eml", "eml"), (EML, "a.txt", "eml"), (mf.build_msg(headers=mf.HEADERS, body="x"), "a.msg", "msg"),
    (mf.build_msg(headers=mf.HEADERS, body="x"), "renamed.eml", "msg"), (emlx(EML), "1234.emlx", "emlx"),
    (mbox(EML, EML), "Inbox.mbox", "mbox"), (mbox(EML), "a.eml", "mbox"),
])
def test_format_is_detected_from_content_not_name(data, name, fmt):
    assert detect_format(data, name) == fmt


# --------------------------------------------------------------------------------------------- emlx
def test_emlx_wrapper_is_removed_and_bytes_are_original():
    u = unpack(emlx(EML), "77.emlx")
    assert u.format == "emlx" and u.messages[0].raw == EML and u.messages[0].source["fidelity"] == "original"


# --------------------------------------------------------------------------------------------- mbox
def test_mbox_is_split_and_from_quoting_is_undone():
    body_with_from = make([("From", "a@x.example"), ("To", "b@y.example"), ("Subject", "two")],
                          body="line one\n>From the start, this is body text\nFrom here too\n")
    u = unpack(mbox(EML, body_with_from, EML), "Inbox.mbox")
    assert len(u.messages) == 3 and [m.source["index"] for m in u.messages] == [1, 2, 3]
    second = parse_eml(u.messages[1].raw)
    assert "From the start, this is body text" in second.top.text_body          # >From unquoted
    assert "From here too" in second.top.text_body                               # not a separator (no blank line before)
    assert all(m.label.startswith("Inbox.mbox #") for m in u.messages)


def test_mbox_skips_non_messages_and_caps_the_batch():
    u = unpack(mbox(EML, b"just some text without headers"), "m.mbox")
    assert len(u.messages) == 1 and u.skipped == [("m.mbox #2", "no email headers found")]
    big = unpack(mbox(*([EML] * (MAX_BATCH + 5))), "big.mbox")
    assert len(big.messages) == MAX_BATCH and any("only the first" in n for n in big.notes)


def test_mbox_skips_messages_over_the_size_limit():
    from engine.email_parser import Limits
    big = make([("From", "a@x.example"), ("To", "b@y.example"), ("Subject", "big")], body="x" * 5000)
    u = unpack(mbox(EML, big), "m.mbox", Limits(max_eml_bytes=2000))
    assert len(u.messages) == 1 and u.skipped == [("m.mbox #2", "larger than the 1 KB message limit")]


def test_mbox_with_nothing_usable_is_rejected():
    with pytest.raises(IngestError):
        unpack(b"From x\nnot an email at all\n", "m.mbox")


# --------------------------------------------------------------------------------------------- pasted source
def test_paste_keeps_headers_and_is_marked_pasted():
    u = from_paste("\n\n  " + EML.decode())
    assert u.messages[0].source["fidelity"] == "pasted" and parse_eml(u.messages[0].raw).top.subject == "Invoice"


def test_paste_with_envelope_line_and_bad_pastes():
    assert parse_eml(from_paste("From MAILER-DAEMON Fri Dec 18\n" + EML.decode()).messages[0].raw).top.subject == "Invoice"
    with pytest.raises(IngestError, match="does not start with email headers"):
        from_paste("Hi team, please look at this email I got yesterday")
    with pytest.raises(IngestError, match="summary table"):
        from_paste("Original Message\nMessage ID <x@y>\nCreated at: ...")


# --------------------------------------------------------------------------------------------- Outlook .msg
def test_msg_keeps_transport_headers_bodies_and_attachments():
    data = mf.build_msg(headers=mf.HEADERS, subject="Overdue invoice", body="Pay at https://pay.invoice-portal.example/x",
                        html=b"<p>Pay <a href='https://pay.invoice-portal.example/x'>here</a></p>",
                        attachments=[{"name": "Invoice_2026.pdf", "mime": "application/pdf", "data": b"%PDF-1.4 " + b"x" * 6000},
                                     {"name": "note.txt", "data": b"hello"}])
    r = convert_msg(data)
    p = parse_eml(r.raw)
    assert r.has_transport_headers and len(p.top.received) == 2 and len(p.top.authentication_results) == 1
    assert p.top.subject == "Overdue invoice 2026-0457"                     # from the original headers
    assert "pay.invoice-portal.example" in p.top.text_body and "<a href" in p.top.html_source
    assert [(a.filename, a.detected_type, a.size) for a in p.attachments] == [
        ("Invoice_2026.pdf", "pdf", 6009), ("note.txt", "text", 5)]
    assert b"old-boundary" not in r.raw                                       # stale content headers are dropped


def test_msg_embedded_message_is_unwrapped():
    data = mf.build_msg(headers=mf.HEADERS, body="FYI, suspicious mail attached",
                        attachments=[{"name": "Suspicious", "method": 5, "embedded": {
                            "headers": "From: Bank <alerts@bank-secure.example>\r\nSubject: Verify your account\r\n",
                            "body": "Verify at https://bank-secure.example/login"}}])
    p = parse_eml(convert_msg(data).raw)
    assert [m.subject for m in p.messages] == ["Overdue invoice 2026-0457", "Verify your account"]
    assert p.messages[1].from_[0].address == "alerts@bank-secure.example"


def test_msg_without_transport_headers_is_rebuilt_and_says_so():
    data = mf.build_msg(subject="Draft", body="hello", sender=("Alex Example", "alex@corp.example"),
                        recipients=[("Sam", "sam@corp.example", 1), ("Kim", "kim@corp.example", 2)],
                        submit_filetime=133_788_000_000_000_000)
    r = convert_msg(data)
    p = parse_eml(r.raw)
    assert not r.has_transport_headers and "original headers" in r.notes[0]
    assert p.top.from_[0].address == "alex@corp.example" and [a.address for a in p.top.cc] == ["kim@corp.example"]
    assert p.top.subject == "Draft" and p.top.received == [] and p.top.date


def test_msg_string8_properties_use_the_message_codepage():
    data = mf.build_msg(headers=mf.HEADERS, string8={0x1000: "Caf\xe9 \u2013 r\xe9sum\xe9".encode("cp1252")}, codepage=1252)
    assert "Café – résumé" in parse_eml(convert_msg(data).raw).top.text_body


def test_compressed_rtf_with_back_references_and_html_inside():
    # a reference to the start of the built-in dictionary ("{\rtf1\ansi") then literals
    body = bytes([0b00000001]) + bytes([0x00, (11 - 2)]) + b" ok}"
    data = struct.pack("<IIII", len(body) + 12, 15, 0x75465A4C, 0) + body
    assert decompress_rtf(data) == b"{\\rtf1\\ansi ok}"
    html_rtf = (b"{\\rtf1\\ansi\\fromhtml1 {\\*\\htmltag19 <html>}{\\*\\htmltag <p>}Pay \\'e9 now"
                b"{\\*\\htmltag </p>}\\htmlrtf {\\fonttbl junk}\\htmlrtf0 {\\*\\htmltag </html>}}")
    kind, html = rtf_to_html_or_text(html_rtf)
    assert kind == "html" and html == "<html><p>Pay é now</p></html>"
    msg = mf.build_msg(headers=mf.HEADERS, body="plain", rtf=mf.rtf_literal(html_rtf))
    assert "<p>Pay é now</p>" in parse_eml(convert_msg(msg).raw).top.html_source


def test_rtf_decompression_is_bounded():
    endless = struct.pack("<IIII", 0, 0xFFFFFFFF, 0x75465A4C, 0) + bytes([0xFF, 0x00, 0x0F] * 2000)
    assert len(decompress_rtf(endless, limit=10_000)) <= 10_000


def test_not_a_msg_and_damaged_files_are_rejected_clearly():
    with pytest.raises(MsgError, match="not an Outlook"):
        convert_msg(b"hello")
    doc_like = mf.compound_file({"WordDocument": b"x" * 100, "1Table": b"y" * 10})
    with pytest.raises(MsgError, match="not an Outlook message"):
        convert_msg(doc_like)
    good = mf.build_msg(headers=mf.HEADERS, body="x")
    with pytest.raises(MsgError):
        convert_msg(good[:700])
    with pytest.raises(IngestError):                                         # same error through the front door
        unpack(doc_like, "old.doc.msg")


def test_msg_attachment_and_nesting_limits():
    many = mf.build_msg(headers=mf.HEADERS, body="x", attachments=[{"name": f"f{i}.txt", "data": b"a"} for i in range(55)])
    r = convert_msg(many)
    assert r.partial and any("only the first 50" in n for n in r.notes) and len(parse_eml(r.raw).attachments) == 50
    assert r.raw.count(b"Content-Disposition: attachment") == 50          # capped by the reader, not only the parser
    inner = {"headers": "From: d@x.example\r\nSubject: depth 4\r\n", "body": "deep"}
    for depth in (3, 2, 1):
        inner = {"headers": f"From: d{depth}@x.example\r\nSubject: depth {depth}\r\n", "body": "x",
                 "attachments": [{"name": "inner", "method": 5, "embedded": inner}]}
    r = convert_msg(mf.build_msg(headers=mf.HEADERS, body="top", attachments=[{"name": "e", "method": 5, "embedded": inner}]))
    assert any("deeper than 3" in n for n in r.notes)


def test_random_corruption_never_raises_anything_but_a_clear_error():
    seed = mf.build_msg(headers=mf.HEADERS, body="x" * 100, html=b"<p>x</p>",
                        attachments=[{"name": "a.txt", "data": b"a" * 5000}, {"name": "e", "method": 5, "embedded": {"body": "in"}}])
    rng = random.Random(42)
    for _ in range(300):
        d = bytearray(seed)
        for _ in range(rng.randint(1, 25)):
            k = rng.randrange(len(d))
            d[k] = rng.randrange(256)
        try:
            r = convert_msg(bytes(d))
            parse_eml(r.raw)
        except (MsgError, IngestError):
            pass


# --------------------------------------------------------------------------------------------- pipeline
def test_pipeline_records_source_and_does_not_reverify_dkim_on_converted_bytes(settings, repo):
    from config.user_config import UserConfig
    from engine.pipeline import analyze_upload
    msg = mf.build_msg(headers=mf.HEADERS, body="Pay at https://pay.invoice-portal.example/x")
    user = UserConfig(trusted_authserv_ids=["mx.corp.example", "mail.corp.example"], dns_lookups_enabled=True,
                      local_dkim_enabled=True)
    b = analyze_upload(msg, "suspicious.msg", settings, repo, user_config=user, dns_txt=lambda *a, **k: [])
    rep = repo.get_by_reference(b.results[0].reference)
    src = rep["investigation"]["source"]
    assert b.format == "msg" and src["fidelity"] == "converted" and "DKIM" in src["notes"][0]
    dk = {f["rule_id"]: f for f in rep["findings"]}["AUTH-012"]
    assert "converted from Outlook" in dk["rationale"]
    assert {"AUTH-003", "AUTH-005"} <= {f["rule_id"] for f in rep["findings"]}          # trusted headers still count


def test_pipeline_keeps_the_original_msg_as_evidence(settings, repo):
    import dataclasses
    from engine.pipeline import analyze_upload
    settings = dataclasses.replace(settings, retain_original_eml=True)
    msg = mf.build_msg(headers=mf.HEADERS, body="x")
    ref = analyze_upload(msg, "a.msg", settings, repo).results[0].reference
    assert (settings.evidence_dir / f"{ref}.msg").read_bytes() == msg


def test_pipeline_mailbox_batch_and_paste(settings, repo):
    from engine.pipeline import analyze_paste, analyze_upload
    b = analyze_upload(mbox(EML, b"nope", EML), "Inbox.mbox", settings, repo)
    assert b.format == "mbox" and len(b.results) == 2 and b.skipped == [("Inbox.mbox #2", "no email headers found")]
    srcs = [repo.get_by_reference(r.reference)["investigation"]["source"] for r in b.results]
    assert [(s["index"], s["total"]) for s in srcs] == [(1, 3), (3, 3)]
    p = analyze_paste(EML.decode(), settings, repo)
    assert repo.get_by_reference(p.results[0].reference)["investigation"]["source"]["fidelity"] == "pasted"


def test_redaction_masks_names_in_source_notes(settings, repo):
    from engine.pipeline import analyze_upload
    from engine.redaction import redact_report
    msg = mf.build_msg(headers=mf.HEADERS, body="x", attachments=[{"name": "for john.smith@corp.example", "method": 6}])
    rep = repo.get_by_reference(analyze_upload(msg, "a.msg", settings, repo).results[0].reference)
    assert "john.smith@corp.example" in str(rep["investigation"]["source"]["notes"])
    assert "john.smith@corp.example" not in str(redact_report(rep)["investigation"]["source"])


# --------------------------------------------------------------------------------------------- UI
def test_ui_batch_view_and_source_line(tmp_path, monkeypatch):
    import re as _re
    from pathlib import Path
    import streamlit as st
    from streamlit.testing.v1 import AppTest
    from config.settings import Settings
    from database.repository import Repository
    from engine.pipeline import analyze_upload
    st.cache_resource.clear()
    monkeypatch.setenv("PHISHTRIAGE_DATA_DIR", str(tmp_path / "ud"))
    s = Settings(data_dir=tmp_path / "ud")
    repo = Repository(s)
    evil = make([("From", "x@evil.example"), ("To", "me@corp.example"), ("Subject", "**bold** https://evil.example/login")],
                 body="hi\n")
    b = analyze_upload(mbox(EML, evil), "Inbox.mbox", s, repo)
    msg_ref = analyze_upload(mf.build_msg(headers=mf.HEADERS, body="x"), "a.msg", s, repo).results[0].reference
    repo.close()
    at = AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=60)
    at.session_state["batch"] = {"name": "Inbox.mbox", "format": "mbox", "refs": [r.reference for r in b.results],
                                 "skipped": [], "notes": []}
    at.run()
    assert not at.exception
    cells = [_re.sub(r"\\(.)", r"\1", str(v)) for el in at.table for v in el.value.to_numpy().ravel()]
    assert any("hxxps://evil[.]example/login" in c for c in cells) and not any("https://evil.example" in c for c in cells)
    assert any(sb.label == "Open a message" for sb in at.selectbox)
    at.session_state["batch"] = None
    at.session_state["current"] = msg_ref
    at.run()
    texts = [t.value for t in at.text]
    assert "Outlook message (.msg) (converted; not the original bytes)" in texts
    st.cache_resource.clear()
